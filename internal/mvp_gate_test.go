package integration_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/spool"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

func openTestStores(t *testing.T) []store.Store {
	t.Helper()
	ctx := context.Background()
	sqlitePath := filepath.Join(t.TempDir(), "exitward.db")
	st, err := factory.Open(ctx, config.DatabaseConfig{
		Driver:         "sqlite",
		DSN:            sqlitePath,
		SQLiteSyncMode: "FULL",
		MaxOpenConns:   8,
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	stores := []store.Store{st}

	if pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN"); pgDSN != "" {
		schema := "exitward_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
		adminConn, err := pgx.Connect(ctx, pgDSN)
		if err != nil {
			t.Fatalf("connect postgres admin: %v", err)
		}
		if _, err := adminConn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
			_ = adminConn.Close(ctx)
			t.Fatalf("create test schema: %v", err)
		}
		_ = adminConn.Close(ctx)

		scopedDSN := withPGSearchPath(pgDSN, schema)
		pg, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scopedDSN, MaxOpenConns: 8})
		if err != nil {
			t.Fatalf("open postgres: %v", err)
		}
		if err := pg.Migrate(ctx); err != nil {
			t.Fatalf("migrate postgres: %v", err)
		}
		t.Cleanup(func() {
			_ = pg.Close()
			if c, err := pgx.Connect(context.Background(), pgDSN); err == nil {
				_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
				_ = c.Close(context.Background())
			}
		})
		stores = append(stores, pg)
	}
	return stores
}

func withPGSearchPath(dsn, schema string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func TestPassiveMVPGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			runPassiveMVPGate(t, st)
		})
	}
}

func runPassiveMVPGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	var webhookHits atomic.Int32
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	cfg := &config.ServerConfig{
		TrustedOrigins: []string{"https://console.example.invalid"},
		Limits: config.LimitsConfig{
			MaxIngestBodyBytes:         4 << 20,
			MaxIngestDecompressedBytes: 16 << 20,
			MaxEventsPerBatch:          500,
			MaxDNSAnswersPerEvent:      64,
			MaxNewBaselinesPerHostHour: 10,
			MaxActiveReviewsPerHost:    8,
			DNSReconcileGraceSec:       2,
		},
		Networks: []config.NetworkConfig{
			{ID: "net-a", Name: "Segment A", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}},
			{ID: "net-b", Name: "Segment B", LocalCIDRs: []string{"198.51.100.0/24"}},
		},
		StaticHosts: []config.StaticHostConfig{
			{ID: "srv-a1", NetworkID: "net-a", DisplayName: "Server A1", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.10", "2001:db8:1::10"}},
			{ID: "srv-b1", NetworkID: "net-b", DisplayName: "Server B1", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"198.51.100.10"}},
		},
		Agents: []config.AgentCredConfig{
			{ID: "gw-a", NetworkID: "net-a", Name: "GW A", Role: "ingest_only", Token: "agent-a-secret"},
			{ID: "gw-b", NetworkID: "net-b", Name: "GW B", Role: "ingest_only", Token: "agent-b-secret"},
		},
		APITokens: []config.APITokenConfig{
			{ID: "tok-a-read", Principal: "reader-a", Token: "read-a-secret", NetworkIDs: []string{"net-a"}, Capabilities: []string{"read"}},
			{ID: "tok-a-triage", Principal: "triager-a", Token: "triage-a-secret", NetworkIDs: []string{"net-a"}, Capabilities: []string{"read", "triage"}},
			{ID: "tok-b-read", Principal: "reader-b", Token: "read-b-secret", NetworkIDs: []string{"net-b"}, Capabilities: []string{"read"}},
		},
		Notifications: config.NotificationsConfig{
			DedupWindowSec: 3600,
			MinSeverity:    "medium",
			Webhooks: []config.WebhookConfig{{
				Name:    "test-hook",
				Enabled: true,
				URL:     webhookSrv.URL,
			}},
		},
	}

	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	dispatcher := notify.NewDispatcher(st, cfg.Notifications)
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins)
	apiSrv := api.NewServer(cfg, st, auth, cor, mcpSrv)
	httpSrv := httptest.NewServer(apiSrv.Handler())
	defer httpSrv.Close()

	// 0. Concurrent upsert stress test (both baseline and active review on absent keys).
	{
		var wg sync.WaitGroup
		errCh := make(chan error, 16)
		ts := time.Now().UTC()
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if _, err := st.UpsertBaseline(ctx, store.BaselineRecord{
					NetworkID: "net-a", HostID: "srv-a1", TargetType: "domain", Target: "race.example.org",
					ETLDPlusOne: "example.org", L4Proto: "tcp", DstPort: 443, SignalSources: "tls_sni",
					FirstSeen: ts, LastSeen: ts, HitCount: 1, BytesOutTotal: 100,
				}); err != nil {
					errCh <- fmt.Errorf("baseline race %d: %w", idx, err)
				}
				if _, _, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{
					NetworkID: "net-a", HostID: "srv-a1", TargetType: "domain", Target: "race.example.org",
					L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, Status: "needs_human",
					RiskScore: 50, EvidenceDigest: "d1", EvidenceJSON: `{"k":"v"}`, CreatedAt: ts, UpdatedAt: ts,
				}); err != nil {
					errCh <- fmt.Errorf("review race %d: %w", idx, err)
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Fatalf("concurrent upsert race failed: %v", e)
		}
	}

	// 0b. Fixed-width microsecond timestamp ordering verification.
	{
		t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
		t100 := t0.Add(100 * time.Millisecond)
		t110 := t0.Add(110 * time.Millisecond)
		if !(store.FormatTime(t0) < store.FormatTime(t100) && store.FormatTime(t100) < store.FormatTime(t110)) {
			t.Fatalf("fixed-width timestamp sort broken: %s < %s < %s", store.FormatTime(t0), store.FormatTime(t100), store.FormatTime(t110))
		}
	}

	// 1. Spool + Replay idempotency + Tampered-payload rejection + Alert delivery.
	spDir := filepath.Join(t.TempDir(), "spool")
	sp, err := spool.Open(spDir, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	baseTime := time.Now().UTC().Add(-1 * time.Minute)
	evHardcodedIP := protocol.TelemetryEvent{
		Kind:             protocol.EventKindFlowSummary,
		EventID:          "ev-raw-1",
		SensorInstanceID: "suricata-a",
		SensorRunID:      "run-1",
		SensorFlowID:     "100001",
		ObservedAt:       baseTime,
		Flow: &protocol.FlowSummary{
			SrcIP: "192.0.2.10", DstIP: "203.0.113.72", DstPort: 443, L4Proto: "tcp", AppProto: "tls",
			BytesOut: 4096, BytesIn: 8192, DurationSec: 120, StartedAt: baseTime, EndedAt: baseTime.Add(2 * time.Minute), State: "closed",
		},
	}
	hasSNIFalse := false
	evNoSNI := protocol.TelemetryEvent{
		Kind:             protocol.EventKindL7Observation,
		EventID:          "ev-nosni-1",
		SensorInstanceID: "suricata-a",
		SensorRunID:      "run-1",
		SensorFlowID:     "100001",
		ObservedAt:       baseTime,
		L7: &protocol.L7Observation{
			SrcIP: "192.0.2.10", DstIP: "203.0.113.72", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "", HasSNI: &hasSNIFalse,
		},
	}
	cur1 := suricata.Cursor{Inode: 1, Offset: 100}
	batch1, err := sp.Append([]protocol.TelemetryEvent{evHardcodedIP, evNoSNI}, &protocol.AgentHealth{AgentVersion: "test", ReportedAt: time.Now().UTC()}, &cur1)
	if err != nil {
		t.Fatal(err)
	}

	resp1 := postIngest(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", batch1, http.StatusOK)
	if resp1.Duplicate || resp1.Processed != 2 || resp1.Dropped != 0 {
		t.Fatalf("unexpected first ingest response: %+v", resp1)
	}
	respDup := postIngest(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", batch1, http.StatusOK)
	if !respDup.Duplicate || respDup.Processed != 0 {
		t.Fatalf("expected idempotent duplicate response, got %+v", respDup)
	}
	tampered := *batch1
	tampered.Events = []protocol.TelemetryEvent{evHardcodedIP}
	tampered.PayloadSHA256, _ = protocol.ComputeEventsHash(tampered.Events)
	postIngestRaw(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", &tampered, http.StatusConflict)

	sent, err := dispatcher.RunOnce(ctx)
	if err != nil || sent == 0 || webhookHits.Load() != int32(sent) {
		t.Fatalf("expected exact webhook alert delivery, sent=%d hits=%d err=%v", sent, webhookHits.Load(), err)
	}

	// 2. Delayed DNS reconciliation MUST backfill flow_summaries.matched_domain as well as baseline!
	now := time.Now().UTC()
	delayedFlow := protocol.TelemetryEvent{
		Kind: protocol.EventKindFlowSummary, EventID: "ev-delayed-flow",
		SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "200001", ObservedAt: now,
		Flow: &protocol.FlowSummary{
			SrcIP: "192.0.2.10", DstIP: "203.0.113.99", DstPort: 443, L4Proto: "tcp",
			BytesOut: 512, StartedAt: now, EndedAt: now, State: "closed",
		},
	}
	delayedDNS := protocol.TelemetryEvent{
		Kind: protocol.EventKindDNSObservation, EventID: "ev-delayed-dns",
		SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(500 * time.Millisecond),
		DNS: &protocol.DNSObservation{
			ClientIP: "192.0.2.10", QName: "delayed.example.org", RRType: "A", RCode: "NOERROR",
			Answers: []protocol.DNSRR{{RRType: "A", RData: "203.0.113.99", TTLSec: 300}},
		},
	}
	b2, _ := sp.Append([]protocol.TelemetryEvent{delayedFlow}, nil, nil)
	postIngest(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", b2, http.StatusOK)
	b3, _ := sp.Append([]protocol.TelemetryEvent{delayedDNS}, nil, nil)
	postIngest(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", b3, http.StatusOK)
	if err := cor.ReconcilePending(ctx, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	revs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, TriggerReason: "raw_ip"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range revs {
		if r.Target == "203.0.113.99" {
			t.Fatalf("delayed DNS IP 203.0.113.99 should have reconciled to domain, not raw_ip")
		}
	}
	delayedFlows, err := st.ListFlowTimeline(ctx, store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: "delayed.example.org"})
	if err != nil || len(delayedFlows) != 1 || delayedFlows[0].SensorFlowID != "200001" {
		t.Fatalf("expected flow 200001 matched_domain backfilled to delayed.example.org, got %+v err=%v", delayedFlows, err)
	}

	// 3. IPv6 Lease Handoff + overlap rejection.
	t1 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if err := st.UpsertHost(ctx, store.HostRecord{ID: "laptop-1", NetworkID: "net-a", DisplayName: "Laptop 1", Role: "workstation", Mode: "observe"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHost(ctx, store.HostRecord{ID: "laptop-2", NetworkID: "net-a", DisplayName: "Laptop 2", Role: "workstation", Mode: "observe"}); err != nil {
		t.Fatal(err)
	}
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: "net-a", IP: "2001:db8:1::99", HostID: "laptop-1", Source: "observed", ValidFrom: t1}); err != nil {
		t.Fatalf("bind laptop-1: %v", err)
	}
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: "net-a", IP: "2001:db8:1::99", HostID: "laptop-2", Source: "observed", ValidFrom: t2}); err != nil {
		t.Fatalf("handoff to laptop-2: %v", err)
	}
	hAtT1, err := st.ResolveHostAt(ctx, "net-a", "2001:db8:1::99", t1.Add(30*time.Minute))
	if err != nil || hAtT1.ID != "laptop-1" {
		t.Fatalf("expected laptop-1 at t1+30m, got %+v err=%v", hAtT1, err)
	}
	hAtT2, err := st.ResolveHostAt(ctx, "net-a", "2001:db8:1::99", t2.Add(30*time.Minute))
	if err != nil || hAtT2.ID != "laptop-2" {
		t.Fatalf("expected laptop-2 at t2+30m, got %+v err=%v", hAtT2, err)
	}
	endOverlap := t2.Add(10 * time.Minute)
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: "net-a", IP: "2001:db8:1::99", HostID: "laptop-1", Source: "observed", ValidFrom: t1.Add(10 * time.Minute), ValidTo: &endOverlap}); err != store.ErrOverlapBinding {
		t.Fatalf("expected ErrOverlapBinding, got %v", err)
	}

	// 4. Suricata IDS alert on globally addressed IPv6 host + duplicate signal suppression.
	idsEv := protocol.TelemetryEvent{
		Kind: protocol.EventKindExternalSignal, EventID: "sig-v6-1", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: baseTime,
		Signal: &protocol.ExternalSignal{
			Source: "suricata", SignalType: "ids_alert", SrcIP: "2001:db8:1::10", DstIP: "203.0.113.200", DstPort: 443, L4Proto: "tcp",
			Indicator: "203.0.113.200", Severity: "critical", SignatureOrScenario: "SID:9001 Test C2", Category: "Malware",
		},
	}
	bIDS, _ := sp.Append([]protocol.TelemetryEvent{idsEv}, nil, nil)
	postIngest(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", bIDS, http.StatusOK)
	idsRevs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, TriggerReason: "ids_alert"})
	if err != nil || len(idsRevs) != 1 || idsRevs[0].HostID != "srv-a1" {
		t.Fatalf("expected IPv6 IDS alert attributed to srv-a1, got %+v err=%v", idsRevs, err)
	}

	// 5. DGA / Cardinality flood collapses into __cardinality_overflow__.
	floodEvents := make([]protocol.TelemetryEvent, 0, 25)
	for i := 0; i < 25; i++ {
		floodEvents = append(floodEvents, protocol.TelemetryEvent{
			Kind: protocol.EventKindL7Observation, EventID: fmt.Sprintf("dga-%d", i),
			SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now,
			L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.55", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: fmt.Sprintf("dga%03d.example.org", i)},
		})
	}
	bFlood, _ := sp.Append(floodEvents, nil, nil)
	postIngest(t, httpSrv.URL+"/api/v1/ingest", "agent-a-secret", bFlood, http.StatusOK)
	overflowRevs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, TriggerReason: "cardinality_overflow"})
	if err != nil || len(overflowRevs) != 1 {
		t.Fatalf("expected exactly 1 collapsed cardinality_overflow review item, got %d err=%v", len(overflowRevs), err)
	}

	// 6. REST + MCP Cross-Network Isolation, Protocol Header Validation & Evidence-Digest CAS.
	restReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/hosts/net-a/srv-a1/baselines", nil)
	restReq.Header.Set("Authorization", "Bearer read-b-secret")
	restRes, err := http.DefaultClient.Do(restReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = restRes.Body.Close()
	if restRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected REST 403 for cross-network baseline access, got %d", restRes.StatusCode)
	}

	// MCP initialize succeeds; unsupported MCP-Protocol-Version header returns 400.
	initResp := callMCPRaw(t, httpSrv.URL+"/mcp", "read-a-secret", "initialize", map[string]any{})
	if initResp["error"] != nil {
		t.Fatalf("mcp initialize failed: %+v", initResp)
	}
	badVerReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badVerReq.Header.Set("Authorization", "Bearer read-a-secret")
	badVerReq.Header.Set("MCP-Protocol-Version", "1999-01-01")
	badVerRes, err := http.DefaultClient.Do(badVerReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badVerRes.Body.Close()
	if badVerRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported MCP-Protocol-Version, got %d", badVerRes.StatusCode)
	}

	// Untrusted Origin returns 403.
	badOriginReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	badOriginReq.Header.Set("Authorization", "Bearer read-a-secret")
	badOriginReq.Header.Set("Origin", "https://evil.example.invalid")
	badOriginRes, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badOriginRes.Body.Close()
	if badOriginRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted MCP Origin, got %d", badOriginRes.StatusCode)
	}

	// net-b token cannot see net-a hosts or reviews.
	netBHosts := callMCPTool(t, httpSrv.URL+"/mcp", "read-b-secret", "list_hosts", map[string]any{})
	if bytes.Contains([]byte(netBHosts), []byte("srv-a1")) {
		t.Fatalf("cross-network leak: net-b token saw net-a host srv-a1")
	}

	// Stale expected_evidence_digest on submit_triage_note MUST be rejected; matching digest succeeds.
	allNetARevs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, Limit: 10})
	if err != nil || len(allNetARevs) == 0 {
		t.Fatalf("expected net-a reviews")
	}
	targetRev := allNetARevs[0]
	staleTriage := callMCPRaw(t, httpSrv.URL+"/mcp", "triage-a-secret", "tools/call", map[string]any{
		"name": "submit_triage_note",
		"arguments": map[string]any{
			"review_item_id":           targetRev.ID,
			"expected_evidence_digest": "wrong-digest",
			"recommended_action":       "escalate",
			"risk_score":               90,
			"confidence":               0.9,
			"reasoning":                "stale test",
		},
	})
	if staleTriage["error"] == nil {
		t.Fatalf("expected stale evidence_digest to be rejected")
	}
	triageOK := callMCPRaw(t, httpSrv.URL+"/mcp", "triage-a-secret", "tools/call", map[string]any{
		"name": "submit_triage_note",
		"arguments": map[string]any{
			"review_item_id":           targetRev.ID,
			"expected_evidence_digest": targetRev.EvidenceDigest,
			"recommended_action":       "escalate",
			"risk_score":               90,
			"confidence":               0.92,
			"reasoning":                "Verified anomaly against matching evidence digest.",
		},
	})
	if triageOK["error"] != nil {
		t.Fatalf("expected valid triage note to succeed, got %+v", triageOK)
	}
}

func TestNoiseReductionAndNeighborSync(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			cfg := &config.ServerConfig{
				Limits: config.LimitsConfig{
					MaxEventsPerBatch:          500,
					MaxDNSAnswersPerEvent:      64,
					MaxNewBaselinesPerHostHour: 50,
					MaxActiveReviewsPerHost:    50,
					DNSReconcileGraceSec:       0,
				},
				Networks: []config.NetworkConfig{
					{ID: "net-a", Name: "LAN", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}},
				},
				StaticHosts: []config.StaticHostConfig{
					{ID: "ws-1", NetworkID: "net-a", DisplayName: "Workstation 1", Role: "workstation", Mode: "observe", Protected: false, AgentAutonomy: "suggest_only", MAC: "aa:bb:cc:dd:ee:01", IPs: []string{"192.0.2.50", "2001:db8:1::50"}},
					{ID: "p2p-srv", NetworkID: "net-a", DisplayName: "P2P Node", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.13"}},
				},
				Agents: []config.AgentCredConfig{
					{ID: "gw-a", NetworkID: "net-a", Name: "GW A", Role: "ingest_only", Token: "tok-a"},
				},
				Triage: config.TriageConfig{
					IgnoreAlertSIDs:        []int{3300298},
					SuppressZeroReplyRawIP: true,
					RawIPLowRiskPorts: []config.PortRule{
						{Proto: "udp", DstPort: 123},
						{Proto: "icmp", DstPort: 0},
					},
					ExemptFlows: []config.FlowExemptRule{
						{NetworkID: "net-a", HostID: "p2p-srv", Proto: "udp", SrcPorts: []int{4929}, Reason: "P2P UDP discovery"},
						{NetworkID: "net-a", HostID: "p2p-srv", Proto: "tcp", DstPorts: []int{30303}, Reason: "P2P TCP peers"},
					},
				},
			}
			cor := correlator.New(st, cfg)
			if err := cor.SeedStaticInventory(ctx); err != nil {
				t.Fatal(err)
			}

			now := time.Now().UTC()
			principal := &authz.AgentPrincipal{AgentID: "gw-a", NetworkID: "net-a", Name: "GW A", Role: "ingest_only"}
			events := []protocol.TelemetryEvent{
				// 1. Neighbor table binds rotating IPv6 privacy address to ws-1 via MAC.
				{
					Kind: protocol.EventKindHostBinding, EventID: "nb-1", SensorInstanceID: "s1", ObservedAt: now.Add(-1 * time.Minute),
					HostBinding: &protocol.HostBindingObservation{IP: "2001:db8:1:0:1234:5678:9abc:def0", MAC: "AA:BB:CC:DD:EE:01", Interface: "lan0", State: "REACHABLE"},
				},
				// Flow from that privacy IPv6 must resolve to ws-1, not unknown-2001_...
				{
					Kind: protocol.EventKindL7Observation, EventID: "l7-v6", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f1", ObservedAt: now,
					L7: &protocol.L7Observation{SrcIP: "2001:db8:1:0:1234:5678:9abc:def0", DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "privacy.example.org"},
				},
				// 2. Exempt P2P UDP (src_port=4929) & TCP (dst_port=30303) on p2p-srv must not create reviews or baselines.
				{
					Kind: protocol.EventKindFlowSummary, EventID: "p2p-udp", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f2", ObservedAt: now,
					Flow: &protocol.FlowSummary{SrcIP: "192.0.2.13", SrcPort: 4929, DstIP: "203.0.113.20", DstPort: 40416, L4Proto: "udp", BytesOut: 200, BytesIn: 100, StartedAt: now, EndedAt: now, State: "closed"},
				},
				{
					Kind: protocol.EventKindFlowSummary, EventID: "p2p-tcp", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f3", ObservedAt: now,
					Flow: &protocol.FlowSummary{SrcIP: "192.0.2.13", SrcPort: 51111, DstIP: "203.0.113.21", DstPort: 30303, L4Proto: "tcp", BytesOut: 1200, BytesIn: 900, StartedAt: now, EndedAt: now, State: "closed"},
				},
				// 3. Unanswered TCP SYN-only flow (bytes_in=0, duration=0) must be suppressed.
				{
					Kind: protocol.EventKindFlowSummary, EventID: "syn-only", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f4", ObservedAt: now,
					Flow: &protocol.FlowSummary{SrcIP: "192.0.2.13", SrcPort: 52222, DstIP: "203.0.113.22", DstPort: 443, L4Proto: "tcp", BytesOut: 272, BytesIn: 0, DurationSec: 0, StartedAt: now, EndedAt: now, State: "closed"},
				},
				// 4. Low-risk NTP udp/123 must record baseline without creating any review (even on protected host).
				{
					Kind: protocol.EventKindFlowSummary, EventID: "ntp-1", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f5", ObservedAt: now,
					Flow: &protocol.FlowSummary{SrcIP: "192.0.2.13", SrcPort: 53333, DstIP: "203.0.113.23", DstPort: 123, L4Proto: "udp", BytesOut: 90, BytesIn: 90, DurationSec: 0, StartedAt: now, EndedAt: now, State: "closed"},
				},
				// 5. Ignored SID 3300298 and east-west indicator 192.0.2.13 must NOT create reviews; real SID 999001 MUST create review.
				{
					Kind: protocol.EventKindExternalSignal, EventID: "sig-ign", SensorInstanceID: "s1", SensorRunID: "r1", ObservedAt: now,
					Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.13", DstIP: "203.0.113.30", DstPort: 5223, L4Proto: "tcp", Indicator: "203.0.113.30", Severity: "critical", SignatureOrScenario: "SID:3300298 Noisy", Metadata: map[string]string{"sid": "3300298"}},
				},
				{
					Kind: protocol.EventKindExternalSignal, EventID: "sig-ew", SensorInstanceID: "s1", SensorRunID: "r1", ObservedAt: now,
					Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.50", DstIP: "192.0.2.13", DstPort: 6443, L4Proto: "tcp", Indicator: "192.0.2.13", Severity: "critical", SignatureOrScenario: "SID:999002 EastWest"},
				},
				{
					Kind: protocol.EventKindExternalSignal, EventID: "sig-real", SensorInstanceID: "s1", SensorRunID: "r1", ObservedAt: now,
					Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.13", DstIP: "203.0.113.99", DstPort: 443, L4Proto: "tcp", Indicator: "203.0.113.99", Severity: "critical", SignatureOrScenario: "SID:999001 Real C2", Metadata: map[string]string{"sid": "999001"}},
				},
			}
			hash, _ := protocol.ComputeEventsHash(events)
			batch := &protocol.IngestBatch{
				SchemaVersion: protocol.SchemaVersionV1,
				BootEpoch:     "ep-1",
				BatchSeq:      1,
				PayloadSHA256: hash,
				SentAt:        now,
				Events:        events,
			}
			if _, err := cor.ProcessBatch(ctx, principal, batch); err != nil {
				t.Fatalf("ProcessBatch: %v", err)
			}

			// Verify ws-1 got the privacy.example.org baseline (not an unknown host).
			wsBases, err := st.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-a"}, HostID: "ws-1", Limit: 10})
			if err != nil || len(wsBases) != 1 || wsBases[0].Target != "privacy.example.org" {
				t.Fatalf("expected privacy.example.org attributed to ws-1, got %+v err=%v", wsBases, err)
			}
			// Verify p2p-srv has only the NTP baseline (P2P and SYN-only skipped).
			p2pBases, err := st.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-a"}, HostID: "p2p-srv", Limit: 10})
			if err != nil || len(p2pBases) != 1 || p2pBases[0].Target != "203.0.113.23" {
				t.Fatalf("expected only NTP baseline on p2p-srv, got %+v err=%v", p2pBases, err)
			}
			// Verify ONLY the real C2 SID 999001 raised a review!
			revs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, Limit: 20})
			if err != nil || len(revs) != 1 || revs[0].Target != "203.0.113.99" {
				t.Fatalf("expected exactly 1 review (203.0.113.99), got %+v err=%v", revs, err)
			}

			// Paired L7 + sub-second 0-reply closed TCP summary must close the active flow and account bytes.
			pairEvents := []protocol.TelemetryEvent{
				{
					Kind: protocol.EventKindL7Observation, EventID: "pair-l7", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f-pair", ObservedAt: now,
					L7: &protocol.L7Observation{SrcIP: "192.0.2.13", SrcPort: 54000, DstIP: "203.0.113.77", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "paired.example.org"},
				},
				{
					Kind: protocol.EventKindFlowSummary, EventID: "pair-close", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "f-pair", ObservedAt: now.Add(500 * time.Millisecond),
					Flow: &protocol.FlowSummary{SrcIP: "192.0.2.13", SrcPort: 54000, DstIP: "203.0.113.77", DstPort: 443, L4Proto: "tcp", AppProto: "", BytesOut: 512, BytesIn: 0, DurationSec: 0, StartedAt: now, EndedAt: now.Add(500 * time.Millisecond), State: "closed"},
				},
			}
			pairHash, _ := protocol.ComputeEventsHash(pairEvents)
			if _, err := cor.ProcessBatch(ctx, principal, &protocol.IngestBatch{
				SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-1", BatchSeq: 2, PayloadSHA256: pairHash, SentAt: now, Events: pairEvents,
			}); err != nil {
				t.Fatalf("ProcessBatch paired L7/close: %v", err)
			}
			pairFlows, err := st.ListFlowTimeline(ctx, store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, HostID: "p2p-srv", Target: "paired.example.org"})
			if err != nil || len(pairFlows) != 1 || pairFlows[0].State != "closed" || pairFlows[0].BytesOut != 512 {
				t.Fatalf("expected paired L7 flow closed with 512 bytes out, got %+v err=%v", pairFlows, err)
			}
		})
	}
}

func TestStorageOptimizationAndRetention(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			now := t0.Add(15 * time.Minute)

			if err := st.UpsertHost(ctx, store.HostRecord{
				ID: "srv-1", NetworkID: "net-s", DisplayName: "Srv 1", Role: "server", Mode: "observe",
			}); err != nil {
				t.Fatal(err)
			}

			// 1a. DNS validity gap accuracy: two 1s-TTL answers at T and T+540s MUST NOT
			// fabricate a match in the dead gap at T+240s.
			for _, rec := range []store.DNSObservationRecord{
				{AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1", QName: "gap.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.10", DNSTTLSec: 1, ObservedAt: t0, ExpiresAt: t0.Add(time.Second)},
				{AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1", QName: "gap.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.10", DNSTTLSec: 1, ObservedAt: t0.Add(540 * time.Second), ExpiresAt: t0.Add(541 * time.Second)},
			} {
				if err := st.InsertDNSObservation(ctx, rec); err != nil {
					t.Fatalf("InsertDNSObservation gap: %v", err)
				}
			}
			gapRecs, err := st.LookupRecentDNS(ctx, "net-s", "srv-1", "203.0.113.10", t0.Add(240*time.Second), 2*time.Hour)
			if err != nil || len(gapRecs) != 0 {
				t.Fatalf("expected 0 matches inside DNS validity gap at T+240s, got %+v err=%v", gapRecs, err)
			}

			// 1b. Shared-IP historical ranking: A@T, B@+120s, A@+180s, A@+540s (all TTL 600s);
			// lookup at T+200s MUST still pick A (from +180s), not regress to B (+120s).
			for _, rec := range []store.DNSObservationRecord{
				{AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1", QName: "a.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.11", DNSTTLSec: 600, ObservedAt: t0, ExpiresAt: t0.Add(600 * time.Second)},
				{AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1", QName: "b.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.11", DNSTTLSec: 600, ObservedAt: t0.Add(120 * time.Second), ExpiresAt: t0.Add(720 * time.Second)},
				{AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1", QName: "a.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.11", DNSTTLSec: 600, ObservedAt: t0.Add(180 * time.Second), ExpiresAt: t0.Add(780 * time.Second)},
				{AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1", QName: "a.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.11", DNSTTLSec: 600, ObservedAt: t0.Add(540 * time.Second), ExpiresAt: t0.Add(1140 * time.Second)},
			} {
				if err := st.InsertDNSObservation(ctx, rec); err != nil {
					t.Fatalf("InsertDNSObservation rank: %v", err)
				}
			}
			rankRecs, err := st.LookupRecentDNS(ctx, "net-s", "srv-1", "203.0.113.11", t0.Add(200*time.Second), 2*time.Hour)
			if err != nil || len(rankRecs) == 0 || rankRecs[0].QName != "a.example.org" {
				t.Fatalf("expected a.example.org ranked first at T+200s, got %+v err=%v", rankRecs, err)
			}

			// 1c. Sub-day DNSHours retention: 8h-old DNS row is pruned when DNSHours=6 while recent rows survive.
			if err := st.InsertDNSObservation(ctx, store.DNSObservationRecord{
				AgentID: "a1", NetworkID: "net-s", HostID: "srv-1", ClientIP: "192.0.2.10", SensorSource: "s1",
				QName: "old8h.example.org", RRType: "A", RCode: "NOERROR", ResolvedIP: "203.0.113.99",
				DNSTTLSec: 60, ObservedAt: now.Add(-8 * time.Hour), ExpiresAt: now.Add(-8*time.Hour + time.Minute),
			}); err != nil {
				t.Fatal(err)
			}

			// 2. Policy idempotency_ledger MUST survive retention pruning (replay & conflict preserved).
			signer, err := policy.GenerateSigner()
			if err != nil {
				t.Fatal(err)
			}
			policyCfg := config.PolicyConfig{}.WithDefaults()
			polSvc := policy.NewService(st, signer, policyCfg)
			curClock := now
			polSvc.SetClock(func() time.Time { return curClock })
			admin := &authz.Principal{
				TokenID:      "tok-admin",
				Name:         "admin",
				NetworkIDs:   map[string]struct{}{"net-s": {}},
				Capabilities: map[authz.Capability]struct{}{authz.CapRead: {}, authz.CapGrantTemp: {}, authz.CapPolicyAdmin: {}},
			}
			grantReq := policy.Request{
				Operation:      policy.OpGrantTemp,
				NetworkID:      "net-s",
				IdempotencyKey: "retain-idem-1",
				Reason:         "retention regression",
				Rule: &policy.RuleSpec{
					ScopeType: "host", ScopeID: "srv-1", Action: "allow",
					MatchType: "exact_domain", Pattern: "temp.example.org", L4Proto: "tcp", DstPort: 443, TTLSec: 600,
				},
			}
			res1, err := polSvc.Apply(ctx, admin, grantReq)
			if err != nil || res1.Replayed || res1.Revision != 1 {
				t.Fatalf("first temp grant failed: %+v err=%v", res1, err)
			}

			// 3. Seed old/fresh telemetry, active vs closed flows, alerts, nonces, and ingest batches.
			oldTime := now.AddDate(0, 0, -45)
			midAge := now.AddDate(0, 0, -20)
			for _, fl := range []store.FlowSummaryRecord{
				// Closed 20d old (> flowDays=14): must be pruned.
				{AgentID: "a1", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "old-closed", NetworkID: "net-s", HostID: "srv-1", SrcIP: "192.0.2.10", DstIP: "203.0.113.99", L4Proto: "tcp", DstPort: 443, StartedAt: midAge, EndedAt: midAge, State: "closed"},
				// Active 20d old (< staleActive=30d): must SURVIVE.
				{AgentID: "a1", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "mid-active", NetworkID: "net-s", HostID: "srv-1", SrcIP: "192.0.2.10", DstIP: "203.0.113.98", L4Proto: "tcp", DstPort: 443, StartedAt: midAge, EndedAt: midAge, State: "active"},
				// Abandoned active 45d old (> staleActive=30d): must be pruned.
				{AgentID: "a1", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "abandoned-active", NetworkID: "net-s", HostID: "srv-1", SrcIP: "192.0.2.10", DstIP: "203.0.113.97", L4Proto: "tcp", DstPort: 443, StartedAt: oldTime, EndedAt: oldTime, State: "active"},
				// Fresh closed flow: must SURVIVE.
				{AgentID: "a1", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "fresh-flow", NetworkID: "net-s", HostID: "srv-1", SrcIP: "192.0.2.10", DstIP: "203.0.113.10", L4Proto: "tcp", DstPort: 443, StartedAt: t0, EndedAt: t0, State: "closed"},
			} {
				if _, err := st.UpsertFlowSummary(ctx, fl); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.InsertExternalSignal(ctx, store.ExternalSignalRecord{
				AgentID: "a1", SensorInstanceID: "s1", SensorRunID: "r1", SourceEventID: "old-sig",
				NetworkID: "net-s", HostID: "srv-1", Source: "suricata", SignalType: "ids_alert",
				Indicator: "203.0.113.99", Severity: "high", SignatureOrScenario: "OLD", ObservedAt: oldTime,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.EnqueueAlert(ctx, store.AlertOutboxRecord{
				NetworkID: "net-s", ReviewItemID: "rev-pending", DedupKey: "dk-pending",
				Severity: "high", Title: "Pending", Body: "keep", NextAttempt: now, CreatedAt: oldTime,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				return tx.ConsumeNonce(ctx, "old-nonce", "admin", "net-s", oldTime.Add(5*time.Minute), oldTime)
			}); err != nil {
				t.Fatal(err)
			}

			// Commit ingest batches 1 & 2 on ep-wm, plus 25 blocked epochs (seq=1 in_progress,
			// seq=2 committed) sorting BEFORE ep-wm to verify blocked epochs never starve eligible cleanup.
			for i := 0; i < 25; i++ {
				ep := fmt.Sprintf("ep-blk-%02d", i)
				if _, err := st.BeginIngestBatch(ctx, "a1", ep, 1, "blk-1", 1); err != nil {
					t.Fatal(err)
				}
				if _, err := st.BeginIngestBatch(ctx, "a1", ep, 2, "blk-2", 1); err != nil {
					t.Fatal(err)
				}
				if err := st.CommitIngestBatch(ctx, "a1", ep, 2); err != nil {
					t.Fatal(err)
				}
			}
			for _, seq := range []int64{1, 2} {
				dup, err := st.BeginIngestBatch(ctx, "a1", "ep-wm", seq, fmt.Sprintf("hash-%d", seq), 1)
				if err != nil || dup {
					t.Fatalf("BeginIngestBatch seq=%d: dup=%v err=%v", seq, dup, err)
				}
				if err := st.CommitIngestBatch(ctx, "a1", "ep-wm", seq); err != nil {
					t.Fatal(err)
				}
			}

			// Prune at `now` with DNSHours=6 (prunes 8h-old DNS row, closed/abandoned flows, signals, nonces).
			stats, err := st.PruneRetention(ctx, config.RetentionConfig{
				DNSHours:            6,
				FlowDays:            14,
				ExternalSignalsDays: 30,
				ResolvedReviewsDays: 90,
			}, time.Hour, now)
			if err != nil {
				t.Fatalf("PruneRetention: %v", err)
			}
			if stats.DNSDeleted != 1 || stats.FlowsDeleted != 2 || stats.ExternalSignalsDeleted != 1 || stats.NoncesDeleted != 1 {
				t.Fatalf("unexpected retention stats: %+v", stats)
			}
			flows, err := st.ListFlowTimeline(ctx, store.FlowTimelineQuery{NetworkIDs: []string{"net-s"}, HostID: "srv-1", Limit: 10})
			if err != nil || len(flows) != 2 {
				t.Fatalf("expected fresh-flow + mid-active to survive prune, got %+v err=%v", flows, err)
			}
			pendingAlerts, err := st.ClaimPendingAlerts(ctx, 10, now.Add(time.Minute), time.Minute)
			if err != nil || len(pendingAlerts) != 1 || pendingAlerts[0].DedupKey != "dk-pending" {
				t.Fatalf("expected pending alert preserved, got %+v err=%v", pendingAlerts, err)
			}

			// Advance clock 40 days, run PruneRetention, then verify:
			// (a) Policy idempotency key STILL replays without issuing revision 2 AND rejects changed digest!
			// (b) ep-wm batches 1 & 2 are pruned; ep-blocked seq=2 is NOT pruned (blocked by seq=1 in_progress)!
			// (c) Pruned batch_seq=2 rejects BOTH same-digest and changed-digest replays with ErrBatchPruned!
			// (d) Delayed first delivery of batch_seq=3 STILL succeeds!
			futureNow := time.Now().UTC().AddDate(0, 0, 40)
			curClock = futureNow
			statsFuture, err := st.PruneRetention(ctx, config.RetentionConfig{
				DNSDays:             7,
				FlowDays:            14,
				ExternalSignalsDays: 30,
				ResolvedReviewsDays: 90,
			}, time.Hour, futureNow)
			if err != nil {
				t.Fatalf("future PruneRetention: %v", err)
			}
			if statsFuture.IngestBatchesDeleted != 2 {
				t.Fatalf("expected exactly 2 old committed ingest batches pruned (ep-blocked skipped), got %+v", statsFuture)
			}

			// (a) Policy retry after pruning must replay revision 1, not issue revision 2.
			resReplay, err := polSvc.Apply(ctx, admin, grantReq)
			if err != nil || !resReplay.Replayed || resReplay.Revision != 1 {
				t.Fatalf("expected durable idempotency replay after prune, got %+v err=%v", resReplay, err)
			}
			changedReq := grantReq
			changedRule := *grantReq.Rule
			changedRule.Pattern = "other.example.org"
			changedReq.Rule = &changedRule
			if _, err := polSvc.Apply(ctx, admin, changedReq); !errors.Is(err, store.ErrIdempotencyConflict) {
				t.Fatalf("expected ErrIdempotencyConflict for changed digest after prune, got %v", err)
			}

			// (b) ep-blk-00 seq=2 must still report duplicate=true (not pruned past in_progress seq=1).
			dupBlk, err := st.BeginIngestBatch(ctx, "a1", "ep-blk-00", 2, "blk-2", 1)
			if err != nil || !dupBlk {
				t.Fatalf("expected ep-blk-00 seq=2 preserved as duplicate=true, dup=%v err=%v", dupBlk, err)
			}

			// (c) Pruned batch_seq=2 must reject same and changed digests with ErrBatchPruned.
			if _, err := st.BeginIngestBatch(ctx, "a1", "ep-wm", 2, "hash-2", 1); !errors.Is(err, store.ErrBatchPruned) {
				t.Fatalf("expected ErrBatchPruned on same-digest replay of pruned batch, got %v", err)
			}
			if _, err := st.BeginIngestBatch(ctx, "a1", "ep-wm", 2, "tampered-hash", 1); !errors.Is(err, store.ErrBatchPruned) {
				t.Fatalf("expected ErrBatchPruned on changed-digest replay of pruned batch, got %v", err)
			}
			// (d) Delayed first delivery of batch_seq=3 (> watermark 2) must succeed.
			dup3, err := st.BeginIngestBatch(ctx, "a1", "ep-wm", 3, "hash-3", 1)
			if err != nil || dup3 {
				t.Fatalf("expected delayed first delivery of batch_seq=3 to succeed, dup=%v err=%v", dup3, err)
			}
		})
	}
}

func postIngest(t *testing.T, url, token string, batch *protocol.IngestBatch, wantStatus int) protocol.IngestResponse {
	t.Helper()
	raw := postIngestRaw(t, url, token, batch, wantStatus)
	var resp protocol.IngestResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode ingest resp: %v", err)
	}
	return resp
}

func postIngestRaw(t *testing.T, url, token string, batch *protocol.IngestBatch, wantStatus int) []byte {
	t.Helper()
	b, _ := json.Marshal(batch)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(b)
	_ = gz.Close()

	req, _ := http.NewRequest(http.MethodPost, url, &gzBuf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("ingest HTTP %d (want %d): %s", resp.StatusCode, wantStatus, out.String())
	}
	return out.Bytes()
}

func callMCPRaw(t *testing.T, url, token, method string, params any) map[string]any {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://console.example.invalid")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode mcp resp: %v", err)
	}
	return out
}

func callMCPTool(t *testing.T, url, token, name string, args any) string {
	t.Helper()
	out := callMCPRaw(t, url, token, "tools/call", map[string]any{"name": name, "arguments": args})
	if out["error"] != nil {
		t.Fatalf("mcp tool %s error: %+v", name, out["error"])
	}
	b, _ := json.Marshal(out["result"])
	return string(b)
}
