package integration_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func TestSignalDomainAttributionPriorityAndAPI(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			runSignalDomainAttributionTest(t, st)
		})
	}
}

func runSignalDomainAttributionTest(t *testing.T, st store.Store) {
	ctx := context.Background()

	// Verify re-running migrations (0001 -> 0002 -> 0003 -> 0004) is idempotent.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("idempotent re-migrate failed: %v", err)
	}

	cfg := &config.ServerConfig{
		TrustedOrigins: []string{"https://console.example.invalid"},
		Limits: config.LimitsConfig{
			MaxIngestBodyBytes:         4 << 20,
			MaxIngestDecompressedBytes: 16 << 20,
			MaxEventsPerBatch:          500,
			MaxDNSAnswersPerEvent:      64,
			MaxNewBaselinesPerHostHour: 100,
			MaxActiveReviewsPerHost:    50,
			DNSReconcileGraceSec:       0,
		},
		Networks: []config.NetworkConfig{
			{ID: "net-a", Name: "Segment A", LocalCIDRs: []string{"192.0.2.0/24"}},
		},
		StaticHosts: []config.StaticHostConfig{
			{ID: "srv-a1", NetworkID: "net-a", DisplayName: "Server A1", Role: "server", Mode: "observe", Protected: false, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.10"}},
		},
		Agents: []config.AgentCredConfig{
			{ID: "gw-a", NetworkID: "net-a", Name: "GW A", Role: "ingest_only", Token: "agent-a-secret"},
		},
		APITokens: []config.APITokenConfig{
			{ID: "tok-a-read", Principal: "reader-a", Token: "read-a-secret", NetworkIDs: []string{"net-a"}, Capabilities: []string{"read"}},
		},
		Notifications: config.NotificationsConfig{
			DedupWindowSec: 3600,
			MinSeverity:    "high",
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
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins)
	apiSrv := api.NewServer(cfg, st, auth, cor, mcpSrv)
	httpSrv := httptest.NewServer(apiSrv.Handler())
	defer httpSrv.Close()

	principal := &authz.AgentPrincipal{AgentID: "gw-a", NetworkID: "net-a", Name: "GW A", Role: "ingest_only"}
	now := time.Now().UTC().Truncate(time.Second)

	sendBatch := func(seq int64, events []protocol.TelemetryEvent) {
		t.Helper()
		hash, err := protocol.ComputeEventsHash(events)
		if err != nil {
			t.Fatal(err)
		}
		batch := &protocol.IngestBatch{
			SchemaVersion: protocol.SchemaVersionV1,
			BootEpoch:     "ep-sigdom",
			BatchSeq:      seq,
			PayloadSHA256: hash,
			SentAt:        now,
			Events:        events,
		}
		if _, err := cor.ProcessBatch(ctx, principal, batch); err != nil {
			t.Fatalf("ProcessBatch seq=%d: %v", seq, err)
		}
	}

	// Seed DNS records and prior flows for priority testing:
	// - 198.51.100.30 has DNS ("dns-loses-30.example.com") + flow ("flow-loses-30.example.com")
	// - 198.51.100.20 has DNS ("dns-loses-20.example.com") + flow ("flow-wins-20.example.com")
	// - 198.51.100.10 has DNS ("dns-wins-10.example.com") only
	// - 203.0.113.42 has neither flow nor DNS (raw IP fallback)
	sendBatch(1, []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindDNSObservation, EventID: "dns-30", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(-2 * time.Minute),
			DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: "dns-loses-30.example.com", RRType: "A", RCode: "NOERROR", Answers: []protocol.DNSRR{{RRType: "A", RData: "198.51.100.30", TTLSec: 600}}},
		},
		{
			Kind: protocol.EventKindDNSObservation, EventID: "dns-20", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(-2 * time.Minute),
			DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: "dns-loses-20.example.com", RRType: "A", RCode: "NOERROR", Answers: []protocol.DNSRR{{RRType: "A", RData: "198.51.100.20", TTLSec: 600}}},
		},
		{
			Kind: protocol.EventKindDNSObservation, EventID: "dns-10", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(-2 * time.Minute),
			DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: "dns-wins-10.example.com", RRType: "A", RCode: "NOERROR", Answers: []protocol.DNSRR{{RRType: "A", RData: "198.51.100.10", TTLSec: 600}}},
		},
		{
			Kind: protocol.EventKindL7Observation, EventID: "l7-30", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-30", ObservedAt: now.Add(-1 * time.Minute),
			L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "198.51.100.30", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "flow-loses-30.example.com"},
		},
		{
			Kind: protocol.EventKindL7Observation, EventID: "l7-20", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-20", ObservedAt: now.Add(-1 * time.Minute),
			L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "198.51.100.20", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "flow-wins-20.example.com"},
		},
	})

	// Direct LookupFlowDomain checks (including non-existent flow).
	gotFlowDom, err := st.LookupFlowDomain(ctx, "net-a", "gw-a", "suricata-a", "run-1", "flow-20")
	if err != nil || gotFlowDom != "flow-wins-20.example.com" {
		t.Fatalf("LookupFlowDomain(flow-20) = %q, err=%v", gotFlowDom, err)
	}
	gotMissing, err := st.LookupFlowDomain(ctx, "net-a", "gw-a", "suricata-a", "run-1", "flow-missing")
	if err != nil || gotMissing != "" {
		t.Fatalf("LookupFlowDomain(flow-missing) = %q, err=%v; want empty, nil", gotMissing, err)
	}

	// Send external signals covering every priority tier + same-batch flow lookup.
	sendBatch(2, []protocol.TelemetryEvent{
		// Tier 1a: Direct L7 SNI beats same-flow and recent DNS.
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-direct-sni", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-30", ObservedAt: now,
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.30", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.30", Domain: "Direct-L7.Example.COM.", DomainSource: "tls_sni",
				Severity: "high", SignatureOrScenario: "SID:3301086 TLS Alert", Category: "Policy",
			},
		},
		// Tier 1b: Direct domain without explicit DomainSource defaults to "signal_l7".
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-direct-default", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(1 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "generic", SignalType: "ioc", SrcIP: "192.0.2.10", DstIP: "198.51.100.31", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.31", Domain: "Default-Src.Example.ORG",
				Severity: "high", SignatureOrScenario: "IOC:test", Category: "Policy",
			},
		},
		// Tier 2a: Same-flow matched domain beats recent DNS.
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-flow-wins", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-20", ObservedAt: now.Add(2 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.20", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.20",
				Severity:  "high", SignatureOrScenario: "SID:3312700 Flow Alert", Category: "Policy",
			},
		},
		// Tier 2b: Same-batch L7 + Alert on the same flow (verifies SQLite WithBatchTx read-your-writes).
		{
			Kind: protocol.EventKindL7Observation, EventID: "l7-same-batch", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-same-batch", ObservedAt: now.Add(3 * time.Second),
			L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "198.51.100.25", DstPort: 443, L4Proto: "udp", AppProto: "quic", SNI: "same-batch.example.net"},
		},
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-same-batch", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-same-batch", ObservedAt: now.Add(3 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.25", DstPort: 443, L4Proto: "udp",
				Indicator: "198.51.100.25",
				Severity:  "high", SignatureOrScenario: "SID:3312701 Same Batch Alert", Category: "Policy",
			},
		},
		// Tier 3: Recent DNS fallback when signal has no L7 domain and no matching flow.
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-dns-wins", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-no-l7", ObservedAt: now.Add(4 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.10", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.10",
				Severity:  "high", SignatureOrScenario: "SID:3312702 DNS Fallback Alert", Category: "Policy",
			},
		},
		// Tier 4: Raw IP fallback when no L7, no flow domain, and no recent DNS exist.
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-raw-ip", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-raw", ObservedAt: now.Add(5 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "203.0.113.42", DstPort: 443, L4Proto: "tcp",
				Indicator: "203.0.113.42",
				Severity:  "critical", SignatureOrScenario: "SID:900999 Raw IP Alert", Category: "Malware",
			},
		},
	})

	// 1. Verify persisted ExternalSignalRecord domain + domain_source values.
	sigs, err := st.ListExternalSignalsForHost(ctx, "net-a", "srv-a1", 20, true)
	if err != nil {
		t.Fatalf("ListExternalSignalsForHost: %v", err)
	}
	sigByEvent := make(map[string]store.ExternalSignalRecord, len(sigs))
	for _, s := range sigs {
		sigByEvent[s.SourceEventID] = s
	}
	wantSigs := map[string]struct{ domain, src string }{
		"sig-direct-sni":     {"direct-l7.example.com", "tls_sni"},
		"sig-direct-default": {"default-src.example.org", "signal_l7"},
		"sig-flow-wins":      {"flow-wins-20.example.com", "flow"},
		"sig-same-batch":     {"same-batch.example.net", "flow"},
		"sig-dns-wins":       {"dns-wins-10.example.com", "dns"},
		"sig-raw-ip":         {"", ""},
	}
	for evID, want := range wantSigs {
		got, ok := sigByEvent[evID]
		if !ok {
			t.Fatalf("missing persisted external signal %q", evID)
		}
		if got.Domain != want.domain || got.DomainSource != want.src {
			t.Errorf("signal %s: got domain=%q source=%q, want domain=%q source=%q", evID, got.Domain, got.DomainSource, want.domain, want.src)
		}
	}

	// 2. Verify ReviewItemRecord targets and preserved evidence fields.
	revs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, TriggerReason: "ids_alert", Limit: 20})
	if err != nil {
		t.Fatalf("ListReviewItems: %v", err)
	}
	revByTarget := make(map[string]store.ReviewItemRecord, len(revs))
	for _, r := range revs {
		revByTarget[r.Target] = r
	}
	wantReviews := []struct {
		target     string
		targetType string
		ind        string
		domSrc     string
	}{
		{"direct-l7.example.com", "domain", "198.51.100.30", "tls_sni"},
		{"default-src.example.org", "domain", "198.51.100.31", "signal_l7"},
		{"flow-wins-20.example.com", "domain", "198.51.100.20", "flow"},
		{"same-batch.example.net", "domain", "198.51.100.25", "flow"},
		{"dns-wins-10.example.com", "domain", "198.51.100.10", "dns"},
		{"203.0.113.42", "raw_ip", "", ""},
	}
	for _, wr := range wantReviews {
		r, ok := revByTarget[wr.target]
		if !ok {
			t.Fatalf("missing review for target %q (have %+v)", wr.target, revByTarget)
		}
		if r.TargetType != wr.targetType {
			t.Errorf("review %q target_type = %q, want %q", wr.target, r.TargetType, wr.targetType)
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(r.EvidenceJSON), &ev); err != nil {
			t.Fatalf("unmarshal evidence for %q: %v", wr.target, err)
		}
		if wr.targetType == "domain" {
			if ev["domain_source"] != wr.domSrc {
				t.Errorf("review %q evidence.domain_source = %v, want %q", wr.target, ev["domain_source"], wr.domSrc)
			}
			if ev["indicator"] != wr.ind {
				t.Errorf("review %q evidence.indicator = %v, want %q", wr.target, ev["indicator"], wr.ind)
			}
			if ev["dst_ip"] != wr.ind {
				t.Errorf("review %q evidence.dst_ip = %v, want %q", wr.target, ev["dst_ip"], wr.ind)
			}
		}
	}

	// 3. Verify REST GET /api/v1/reviews/{id} and MCP get_review_detail serialize domain + domain_source.
	directRev := revByTarget["direct-l7.example.com"]
	req, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/reviews/"+directRev.ID, nil)
	req.Header.Set("Authorization", "Bearer read-a-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/reviews/%s status=%d", directRev.ID, resp.StatusCode)
	}
	var detail store.ReviewDetail
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("decode review detail: %v", err)
	}
	foundInREST := false
	for _, s := range detail.ExternalSignals {
		if s.SourceEventID == "sig-direct-sni" && s.Domain == "direct-l7.example.com" && s.DomainSource == "tls_sni" {
			foundInREST = true
		}
	}
	if !foundInREST {
		t.Fatalf("REST review detail missing domain/domain_source on external_signals: %+v", detail.ExternalSignals)
	}

	mcpOut := callMCPTool(t, httpSrv.URL+"/mcp", "read-a-secret", "get_review_detail", map[string]any{
		"review_item_id": directRev.ID,
	})
	if !strings.Contains(mcpOut, `\"direct-l7.example.com\"`) || !strings.Contains(mcpOut, `\"tls_sni\"`) {
		t.Fatalf("MCP get_review_detail missing domain/domain_source: %s", mcpOut)
	}

	// 4. Shared-IP flow: L7Observation SNI followed by newer DNS + FlowSummary
	// overwriting matched_domain must still attribute to the same-flow L7 SNI.
	sendBatch(3, []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindL7Observation, EventID: "l7-shared-40", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-shared-40", ObservedAt: now.Add(10 * time.Second),
			L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "198.51.100.40", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "l7-sni-shared.example.com"},
		},
		{
			Kind: protocol.EventKindDNSObservation, EventID: "dns-shared-40-newer", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(11 * time.Second),
			DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: "newer-dns-shared.example.com", RRType: "A", RCode: "NOERROR", Answers: []protocol.DNSRR{{RRType: "A", RData: "198.51.100.40", TTLSec: 600}}},
		},
		{
			Kind: protocol.EventKindFlowSummary, EventID: "flow-shared-40-close", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-shared-40", ObservedAt: now.Add(12 * time.Second),
			Flow: &protocol.FlowSummary{SrcIP: "192.0.2.10", DstIP: "198.51.100.40", DstPort: 443, L4Proto: "tcp", AppProto: "tls", BytesOut: 1024, BytesIn: 2048, DurationSec: 2, StartedAt: now.Add(12 * time.Second), EndedAt: now.Add(14 * time.Second), State: "closed"},
		},
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-shared-40", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-shared-40", ObservedAt: now.Add(13 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.40", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.40", Severity: "high", SignatureOrScenario: "SID:3312800 Shared IP Flow Alert", Category: "Policy",
			},
		},
	})

	sharedFlowDom, err := st.LookupFlowDomain(ctx, "net-a", "gw-a", "suricata-a", "run-1", "flow-shared-40")
	if err != nil || sharedFlowDom != "l7-sni-shared.example.com" {
		t.Fatalf("LookupFlowDomain(flow-shared-40) = %q, err=%v; want l7-sni-shared.example.com", sharedFlowDom, err)
	}

	// Verify LookupFlowDomain skips IP-literal SNI and malformed HTTP Host to valid lower-priority candidates.
	if _, err := st.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
		AgentID: "gw-a", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-ip-sni-http",
		NetworkID: "net-a", HostID: "srv-a1", SrcIP: "192.0.2.10", DstIP: "198.51.100.41", L4Proto: "tcp", DstPort: 8443,
		SNI: "198.51.100.41", HTTPHost: "HTTP-Fallback.Example.COM:8443", MatchedDomain: "matched-ignored.example.com",
		StartedAt: now, EndedAt: now, State: "closed",
	}); err != nil {
		t.Fatalf("UpsertFlowSummary(flow-ip-sni-http): %v", err)
	}
	if got, err := st.LookupFlowDomain(ctx, "net-a", "gw-a", "suricata-a", "run-1", "flow-ip-sni-http"); err != nil || got != "http-fallback.example.com" {
		t.Fatalf("LookupFlowDomain(flow-ip-sni-http) = %q, err=%v; want http-fallback.example.com", got, err)
	}
	if _, err := st.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
		AgentID: "gw-a", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-bad-http-matched",
		NetworkID: "net-a", HostID: "srv-a1", SrcIP: "192.0.2.10", DstIP: "198.51.100.42", L4Proto: "tcp", DstPort: 80,
		SNI: "198.51.100.42", HTTPHost: "http://evil.example.com", MatchedDomain: "matched-fallback.example.com",
		StartedAt: now, EndedAt: now, State: "closed",
	}); err != nil {
		t.Fatalf("UpsertFlowSummary(flow-bad-http-matched): %v", err)
	}
	if got, err := st.LookupFlowDomain(ctx, "net-a", "gw-a", "suricata-a", "run-1", "flow-bad-http-matched"); err != nil || got != "matched-fallback.example.com" {
		t.Fatalf("LookupFlowDomain(flow-bad-http-matched) = %q, err=%v; want matched-fallback.example.com", got, err)
	}

	// 5. Edge cases:
	// - host == nil signal persistence (neither SrcIP nor DstIP in local_cidrs or bindings)
	// - invalid / IP-literal ev.Signal.Domain falling through to flow and DNS
	// - domain-valued ev.Signal.Indicator populating external_signals.domain with domain_source="indicator"
	sendBatch(4, []protocol.TelemetryEvent{
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-nil-host", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(20 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "203.0.113.70", DstIP: "203.0.113.71", DstPort: 443, L4Proto: "tcp",
				Indicator: "203.0.113.71", Domain: "Unmapped-Host.Example.ORG.", DomainSource: "tls_sni",
				Severity: "high", SignatureOrScenario: "SID:3312801 Nil Host Alert", Category: "Policy",
			},
		},
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-invalid-dom-to-flow", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-20", ObservedAt: now.Add(21 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.20", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.20", Domain: "198.51.100.20", DomainSource: "tls_sni",
				Severity: "high", SignatureOrScenario: "SID:3312802 IP Domain Fallthrough Flow", Category: "Policy",
			},
		},
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-invalid-dom-to-dns", SensorInstanceID: "suricata-a", SensorRunID: "run-1", SensorFlowID: "flow-no-l7", ObservedAt: now.Add(22 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.10", DstIP: "198.51.100.10", DstPort: 443, L4Proto: "tcp",
				Indicator: "198.51.100.10", Domain: "http://invalid.example.com", DomainSource: "http_host",
				Severity: "high", SignatureOrScenario: "SID:3312803 Malformed Domain Fallthrough DNS", Category: "Policy",
			},
		},
		{
			Kind: protocol.EventKindExternalSignal, EventID: "sig-domain-indicator", SensorInstanceID: "suricata-a", SensorRunID: "run-1", ObservedAt: now.Add(23 * time.Second),
			Signal: &protocol.ExternalSignal{
				Source: "generic", SignalType: "ioc", SrcIP: "192.0.2.10", DstIP: "198.51.100.55", DstPort: 443, L4Proto: "tcp",
				Indicator: "IOC-Bad.Example.NET.",
				Severity:  "high", SignatureOrScenario: "IOC:domain-indicator", Category: "ThreatIntel",
			},
		},
	})

	// Verify srv-a1 signals for batches 3 & 4.
	sigsAll, err := st.ListExternalSignalsForHost(ctx, "net-a", "srv-a1", 50, true)
	if err != nil {
		t.Fatalf("ListExternalSignalsForHost(srv-a1): %v", err)
	}
	sigByEventAll := make(map[string]store.ExternalSignalRecord, len(sigsAll))
	for _, s := range sigsAll {
		sigByEventAll[s.SourceEventID] = s
	}
	wantExtraSigs := map[string]struct{ domain, src string }{
		"sig-shared-40":           {"l7-sni-shared.example.com", "flow"},
		"sig-invalid-dom-to-flow": {"flow-wins-20.example.com", "flow"},
		"sig-invalid-dom-to-dns":  {"dns-wins-10.example.com", "dns"},
		"sig-domain-indicator":    {"ioc-bad.example.net", "indicator"},
	}
	for evID, want := range wantExtraSigs {
		got, ok := sigByEventAll[evID]
		if !ok {
			t.Fatalf("missing persisted external signal %q", evID)
		}
		if got.Domain != want.domain || got.DomainSource != want.src {
			t.Errorf("signal %s: got domain=%q source=%q, want domain=%q source=%q", evID, got.Domain, got.DomainSource, want.domain, want.src)
		}
	}

	// Verify host == nil signal persisted with host_id == "" and domain/domain_source intact, and no review raised.
	nilHostSigs, err := st.ListExternalSignalsForHost(ctx, "net-a", "", 10, true)
	if err != nil {
		t.Fatalf("ListExternalSignalsForHost(empty host): %v", err)
	}
	if len(nilHostSigs) != 1 || nilHostSigs[0].SourceEventID != "sig-nil-host" || nilHostSigs[0].Domain != "unmapped-host.example.org" || nilHostSigs[0].DomainSource != "tls_sni" {
		t.Fatalf("expected persisted nil-host signal with domain/source, got %+v", nilHostSigs)
	}

	// Verify reviews for shared-IP L7 SNI, domain-valued indicator, and absence of nil-host review.
	revsAll, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-a"}, TriggerReason: "ids_alert", Limit: 50})
	if err != nil {
		t.Fatalf("ListReviewItems(all): %v", err)
	}
	revByTargetAll := make(map[string]store.ReviewItemRecord, len(revsAll))
	for _, r := range revsAll {
		revByTargetAll[r.Target] = r
	}
	if _, exists := revByTargetAll["unmapped-host.example.org"]; exists {
		t.Fatalf("unexpected review raised for nil-host signal")
	}
	if _, exists := revByTargetAll["newer-dns-shared.example.com"]; exists {
		t.Fatalf("shared-IP flow signal misattributed to DNS overwrite newer-dns-shared.example.com")
	}
	if r, ok := revByTargetAll["l7-sni-shared.example.com"]; !ok || r.TargetType != "domain" {
		t.Fatalf("expected domain review for l7-sni-shared.example.com, got %+v", r)
	}
	iocRev, ok := revByTargetAll["ioc-bad.example.net"]
	if !ok || iocRev.TargetType != "domain" {
		t.Fatalf("expected domain review for ioc-bad.example.net, got %+v", iocRev)
	}
	var iocEv map[string]any
	if err := json.Unmarshal([]byte(iocRev.EvidenceJSON), &iocEv); err != nil {
		t.Fatalf("unmarshal ioc evidence: %v", err)
	}
	if iocEv["domain_source"] != "indicator" || iocEv["indicator"] != "IOC-Bad.Example.NET." {
		t.Fatalf("unexpected ioc evidence: %+v", iocEv)
	}
}
