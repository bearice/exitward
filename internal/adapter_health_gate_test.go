package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/gatewayhealth"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// TestAdapterHealthGate covers gateway health end to end: unhealthy
// transitions alert once through the alert outbox, the reason reaches REST
// and MCP, agent revisions are mirrored into the gateway record, and health
// from an older agent (no reason fields) keeps working.
func TestAdapterHealthGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runAdapterHealthGate(t, st) })
	}
}

func healthBatch(t *testing.T, seq int64, h *protocol.AgentHealth) *protocol.IngestBatch {
	t.Helper()
	hash, err := protocol.ComputeEventsHash([]protocol.TelemetryEvent{})
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "boot-health", BatchSeq: seq,
		PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: []protocol.TelemetryEvent{}, Health: h}
}

func dnstapHealth(at time.Time, status, reason string) *protocol.AgentHealth {
	zero := 0
	return &protocol.AgentHealth{AgentVersion: "test", ReportedAt: at, PolicyStatus: "ok", PolicyRevision: 87,
		InstalledRevision: 87, AckedRevision: 87,
		AdapterStatuses: []protocol.Adapter{
			{Name: "dnstap", Status: status, Reason: reason, Clients: &zero},
			{Name: "neighbors_netlink", Status: "ok", EventsRead: 3},
		}}
}

func claimHealthAlerts(t *testing.T, st store.Store) []store.AlertOutboxRecord {
	t.Helper()
	all, err := st.ClaimPendingAlerts(context.Background(), 100, time.Now().UTC().Add(time.Minute), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AlertOutboxRecord
	for _, a := range all {
		if strings.HasPrefix(a.DedupKey, "agent_health:") {
			out = append(out, a)
		}
	}
	return out
}

func runAdapterHealthGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := &config.ServerConfig{
		TrustedOrigins: []string{"https://console.example.invalid"},
		Limits: config.LimitsConfig{MaxIngestBodyBytes: 4 << 20, MaxIngestDecompressedBytes: 16 << 20, MaxEventsPerBatch: 500,
			MaxDNSAnswersPerEvent: 64, MaxNewBaselinesPerHostHour: 10, MaxActiveReviewsPerHost: 8, DNSReconcileGraceSec: 2},
		Networks:      []config.NetworkConfig{{ID: "net-a", Name: "A", LocalCIDRs: []string{"192.0.2.0/24"}}},
		Agents:        []config.AgentCredConfig{{ID: "gw-a", NetworkID: "net-a", Name: "lynx", Role: "enforcer", Token: "agent-a-secret"}},
		APITokens:     []config.APITokenConfig{{ID: "tok-read", Principal: "reader", Token: "read-secret", NetworkIDs: []string{"net-a"}, Capabilities: []string{"read"}}},
		Notifications: config.NotificationsConfig{DedupWindowSec: 3600, MinSeverity: "medium"},
	}
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	newServer := func() *httptest.Server {
		cor := correlator.New(st, cfg)
		mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins)
		return httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcpSrv).Handler())
	}
	srv := newServer()
	defer srv.Close()
	ingest := srv.URL + "/api/v1/ingest"
	now := time.Now().UTC()

	// The network's latest signed revision is the desired revision.
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.InsertRevision(ctx, store.PolicyRevisionRecord{NetworkID: "net-a", Revision: 87, StateVersion: 1,
			ContentSHA256: "c", SHA256: "s", SignatureEd25519: "sig", KeyID: "k", PayloadJSON: "{}", IssuedAt: now, ValidUntil: now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}

	seq := int64(0)
	send := func(h *protocol.AgentHealth) {
		t.Helper()
		seq++
		postIngest(t, ingest, "agent-a-secret", healthBatch(t, seq, h), http.StatusOK)
	}
	const silent = "no data received since start 7h0m0s ago; no producer connected"

	// 1. Degraded for less than the alert delay: no alert yet.
	send(dnstapHealth(now.Add(-10*time.Minute), "degraded", silent))
	if got := claimHealthAlerts(t, st); len(got) != 0 {
		t.Fatalf("alert before delay: %+v", got)
	}
	// 2. Still degraded 3 minutes later: exactly one medium alert with the reason.
	send(dnstapHealth(now.Add(-7*time.Minute), "degraded", silent))
	got := claimHealthAlerts(t, st)
	if len(got) != 1 || got[0].Severity != "medium" || !strings.Contains(got[0].Title, "lynx: dnstap is degraded") ||
		!strings.Contains(got[0].Body, "Reason: "+silent) || !strings.Contains(got[0].Body, "Last event: none reported") {
		t.Fatalf("degraded alert: %+v", got)
	}
	// 3. Still degraded: no repeat.
	send(dnstapHealth(now.Add(-6*time.Minute), "degraded", silent))
	if got := claimHealthAlerts(t, st); len(got) != 0 {
		t.Fatalf("repeat alert: %+v", got)
	}
	// 4. Escalation to error alerts again (high) once it persists.
	send(dnstapHealth(now.Add(-5*time.Minute), "error", "listener not bound"))
	send(dnstapHealth(now.Add(-2*time.Minute), "error", "listener not bound"))
	if got := claimHealthAlerts(t, st); len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Title, "dnstap is error") {
		t.Fatalf("escalation alert: %+v", got)
	}

	// REST and MCP carry the reason and the mirrored revisions.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/gateways", nil)
	req.Header.Set("Authorization", "Bearer read-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Agents []gatewayhealth.Gateway `json:"agents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(out.Agents) != 1 {
		t.Fatalf("gateways: %+v", out)
	}
	g := out.Agents[0]
	if g.DesiredRevision != 87 || g.InstalledRevision != 87 || g.AckedRevision != 87 || g.Role != "enforcer" {
		t.Fatalf("revisions/role not mirrored: %+v", g.AgentRecord)
	}
	if g.HealthSummary.Status != "error" || len(g.HealthSummary.Reasons) != 1 || g.HealthSummary.Reasons[0] != "dnstap error: listener not bound" {
		t.Fatalf("summary: %+v", g.HealthSummary)
	}
	mcpOut := callMCPTool(t, srv.URL+"/mcp", "read-secret", "get_gateway_health", map[string]any{})
	if !strings.Contains(mcpOut, "health_summary") || !strings.Contains(mcpOut, "dnstap error: listener not bound") {
		t.Fatalf("mcp output lacks reason: %s", mcpOut)
	}

	// 5. A server restart seeds from the stored health: the adapter that
	// already alerted does not alert again.
	srv.Close()
	srv = newServer()
	ingest = srv.URL + "/api/v1/ingest"
	send(dnstapHealth(now.Add(-150*time.Second), "error", "listener not bound"))
	send(dnstapHealth(now.Add(-140*time.Second), "error", "listener not bound"))
	send(dnstapHealth(now.Add(-10*time.Second), "error", "listener not bound"))
	if got := claimHealthAlerts(t, st); len(got) != 0 {
		t.Fatalf("re-alert after server restart: %+v", got)
	}
	// (Re-arming after recovery is covered by correlator unit tests; here
	// it would collide with the hourly dedup bucket of step 2.)

	// 6. Spool backlog replays (old relative to the agent's fresh reports)
	// never alert.
	srv.Close()
	srv = newServer()
	ingest = srv.URL + "/api/v1/ingest"
	send(dnstapHealth(time.Now().UTC(), "ok", ""))
	send(dnstapHealth(now.Add(-2*time.Hour), "ok", ""))
	send(dnstapHealth(now.Add(-2*time.Hour+time.Second), "error", "x"))
	send(dnstapHealth(now.Add(-time.Hour), "error", "x"))
	if got := claimHealthAlerts(t, st); len(got) != 0 {
		t.Fatalf("backlog alert: %+v", got)
	}

	// 7. Health from an agent that predates reasons (raw v0.12 JSON) is
	// accepted and summarized from last_error.
	seq++
	legacy := healthBatch(t, seq, nil)
	raw, _ := json.Marshal(legacy)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["health"] = map[string]any{"agent_version": "0.12.0", "spool_bytes": 1, "spool_evictions": 0, "quarantined_batches": 0,
		"parse_errors": 0, "capture_drops": 10630, "collector_lag_ms": 0, "reported_at": time.Now().UTC().Format(time.RFC3339Nano),
		"adapters": []map[string]any{{"name": "suricata_eve", "status": "degraded", "events_read": 5}, {"name": "dnstap", "status": "ok", "events_read": 0}}}
	var legacyBatch protocol.IngestBatch
	raw, _ = json.Marshal(m)
	if err := json.Unmarshal(raw, &legacyBatch); err != nil {
		t.Fatal(err)
	}
	postIngest(t, ingest, "agent-a-secret", &legacyBatch, http.StatusOK)
	agents, err := st.ListAgents(ctx, []string{"net-a"})
	if err != nil || len(agents) != 1 {
		t.Fatalf("list agents: %v %+v", err, agents)
	}
	sum := gatewayhealth.Summarize(agents[0], time.Now().UTC())
	if sum.Status != "degraded" || fmt.Sprint(sum.Reasons) != "[suricata_eve degraded: no reason reported]" || sum.Capture != nil {
		t.Fatalf("legacy summary: %+v", sum)
	}
	srv.Close()
}
