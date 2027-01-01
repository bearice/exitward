package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/gatewayhealth"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// TestAgentLivenessGate covers server-side gateway liveness alerts end to
// end on every store: one alert per outage and one recovery notice, no
// alert for an ordinary agent restart, server restarts (no false alert from
// server downtime, no duplicate, no lost outage), receive-time freshness,
// unenrolled/revoked gateways, min_severity, REST/MCP visibility, and
// delivery to a local fake webhook.
func TestAgentLivenessGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runAgentLivenessGate(t, st) })
	}
}

func livenessAlerts(t *testing.T, st store.Store) []store.AlertOutboxRecord {
	t.Helper()
	all, err := st.ClaimPendingAlerts(context.Background(), 100, time.Now().UTC().Add(24*time.Hour), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AlertOutboxRecord
	for _, a := range all {
		if strings.HasPrefix(a.DedupKey, "agent_lost:") || strings.HasPrefix(a.DedupKey, "agent_recovered:") {
			out = append(out, a)
		}
	}
	return out
}

func runAgentLivenessGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := &config.ServerConfig{
		TrustedOrigins: []string{"https://console.example.invalid"},
		Limits: config.LimitsConfig{MaxIngestBodyBytes: 4 << 20, MaxIngestDecompressedBytes: 16 << 20, MaxEventsPerBatch: 500,
			MaxDNSAnswersPerEvent: 64, MaxNewBaselinesPerHostHour: 10, MaxActiveReviewsPerHost: 8, DNSReconcileGraceSec: 2},
		Networks: []config.NetworkConfig{{ID: "net-a", Name: "A", LocalCIDRs: []string{"192.0.2.0/24"}}},
		Agents: []config.AgentCredConfig{
			{ID: "gw-a", NetworkID: "net-a", Name: "lynx", Role: "enforcer", Token: "agent-a-secret"},
			{ID: "gw-b", NetworkID: "net-a", Name: "spare", Role: "ingest_only", Token: "agent-b-secret"},
			{ID: "gw-never", NetworkID: "net-a", Name: "never", Role: "ingest_only", Token: "agent-never-secret"},
		},
		APITokens:     []config.APITokenConfig{{ID: "tok-read", Principal: "reader", Token: "read-secret", NetworkIDs: []string{"net-a"}, Capabilities: []string{"read"}}},
		Notifications: config.NotificationsConfig{DedupWindowSec: 3600, MinSeverity: "medium"},
	}
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	srv := httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcp.NewServer(st, auth, cfg.TrustedOrigins)).Handler())
	defer srv.Close()
	ingest := srv.URL + "/api/v1/ingest"
	seqs := map[string]int64{}
	send := func(token string, reportedAt time.Time) {
		t.Helper()
		seqs[token]++
		h := &protocol.AgentHealth{AgentVersion: "test", ReportedAt: reportedAt,
			AdapterStatuses: []protocol.Adapter{{Name: "suricata_eve", Status: "ok", EventsRead: 9}, {Name: "dnstap", Status: "ok"}}}
		postIngest(t, ingest, token, healthBatch(t, seqs[token], h), http.StatusOK)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	monitor := func(startedAt time.Time) *gatewayhealth.LivenessMonitor {
		return &gatewayhealth.LivenessMonitor{Store: st, Agents: auth, MinSeverity: cfg.Notifications.MinSeverity,
			LostAfter: gatewayhealth.LostAfter, StartedAt: startedAt, Logger: logger}
	}
	check := func(m *gatewayhealth.LivenessMonitor, at time.Time, wantLost, wantRecovered int) {
		t.Helper()
		lost, rec, err := m.Check(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		if lost != wantLost || rec != wantRecovered {
			t.Fatalf("check at %s: lost=%d recovered=%d, want %d/%d", at, lost, rec, wantLost, wantRecovered)
		}
	}
	gateway := func(id string) gatewayhealth.Gateway {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/gateways", nil)
		req.Header.Set("Authorization", "Bearer read-secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Agents []gatewayhealth.Gateway `json:"agents"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		for _, g := range out.Agents {
			if g.ID == id {
				return g
			}
		}
		t.Fatalf("gateway %s missing: %+v", id, out.Agents)
		return gatewayhealth.Gateway{}
	}

	// The server process started an hour ago (startup grace long over).
	base := time.Now().UTC()
	m := monitor(base.Add(-time.Hour))

	// 1. Fresh heartbeats: nothing. A gateway enrolled but never seen
	// (gw-never) never alerts.
	send("agent-a-secret", base)
	send("agent-b-secret", base)
	check(m, base.Add(time.Minute), 0, 0)
	check(m, base.Add(time.Hour), 2, 0) // gw-a and gw-b only
	if got := livenessAlerts(t, st); len(got) != 2 {
		t.Fatalf("want 2 lost alerts, got %+v", got)
	}
	// Reset: both report again and recover.
	send("agent-a-secret", time.Now().UTC())
	send("agent-b-secret", time.Now().UTC())
	check(m, time.Now().UTC(), 0, 2)
	if got := livenessAlerts(t, st); len(got) != 2 || got[0].Severity != gatewayhealth.RecoveredSeverity || !strings.Contains(got[0].Title, "RESOLVED") {
		t.Fatalf("want 2 recovery notices, got %+v", got)
	}
	// Retire gw-b for the rest of the test by revoking it (checked below).

	// 2. An ordinary agent restart / deploy (a couple of minutes without a
	// heartbeat) does not alert.
	t0 := time.Now().UTC()
	send("agent-a-secret", t0)
	send("agent-b-secret", t0)
	check(m, t0.Add(2*time.Minute), 0, 0)
	check(m, t0.Add(gatewayhealth.LostAfter-time.Second), 0, 0)

	// 3. Revoked and unenrolled gateways never alert.
	auth.RevokeAgent("gw-b")
	if err := st.UpsertAgentHeartbeat(ctx, store.AgentRecord{ID: "gw-gone", NetworkID: "net-a", Name: "removed", Role: "ingest_only", LastHeartbeatAt: t0.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}

	// 4. Silent past the threshold: exactly one high alert for gw-a.
	lostAt := t0.Add(gatewayhealth.LostAfter + time.Second)
	check(m, lostAt, 1, 0)
	got := livenessAlerts(t, st)
	if len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Title, "gateway lynx lost: no heartbeat for") ||
		!strings.Contains(got[0].Body, "Gateway: lynx (gw-a)") || !strings.Contains(got[0].Body, "suricata_eve: ok") ||
		!strings.Contains(got[0].Body, "internet router") {
		t.Fatalf("lost alert: %+v", got)
	}
	// Still silent: no repeat, however often the check runs.
	check(m, lostAt.Add(time.Minute), 0, 0)
	check(m, lostAt.Add(3*time.Hour), 0, 0)
	if got := livenessAlerts(t, st); len(got) != 0 {
		t.Fatalf("duplicate lost alert: %+v", got)
	}

	// 5. REST and MCP show the lost state, last-seen time and adapters
	// that no longer read as ok (the request runs at real time, so the
	// heartbeat age is small; lost comes from the persisted state).
	g := gateway("gw-a")
	if !g.HealthSummary.Lost || g.HealthSummary.LastSeenAt == nil || g.HealthSummary.LostSince == nil || g.HealthSummary.LostDeclaredAt == nil ||
		g.HealthSummary.Status != "error" || !strings.Contains(g.HealthSummary.Reasons[0], "gateway lost") {
		t.Fatalf("lost summary: %+v", g.HealthSummary)
	}
	for _, ad := range g.HealthSummary.Adapters {
		if ad.Status != "unknown" || ad.ReportedStatus != "ok" {
			t.Fatalf("adapter of a lost gateway reads as current: %+v", ad)
		}
	}
	if g.LostAt == nil || g.LostLastHeartbeatAt == nil {
		t.Fatalf("raw lost fields: %+v", g.AgentRecord)
	}
	if gb := gateway("gw-b"); gb.HealthSummary.Lost {
		t.Fatalf("revoked gateway marked lost: %+v", gb.HealthSummary)
	}
	if gg := gateway("gw-gone"); gg.HealthSummary.Lost {
		t.Fatalf("unenrolled gateway marked lost: %+v", gg.HealthSummary)
	}
	mcpOut := callMCPTool(t, srv.URL+"/mcp", "read-secret", "get_gateway_health", map[string]any{})
	if !strings.Contains(mcpOut, `\"lost\":true`) && !strings.Contains(mcpOut, `"lost":true`) {
		t.Fatalf("mcp output lacks lost: %s", mcpOut)
	}
	if !strings.Contains(mcpOut, "last_seen_at") || !strings.Contains(mcpOut, "reported_status") {
		t.Fatalf("mcp output lacks last_seen_at/reported_status: %s", mcpOut)
	}

	// 6. Server restart while the outage continues: no duplicate alert,
	// neither during nor after the new process's startup grace.
	m = monitor(lostAt.Add(4 * time.Hour))
	check(m, lostAt.Add(4*time.Hour+time.Minute), 0, 0)
	check(m, lostAt.Add(5*time.Hour), 0, 0)
	if got := livenessAlerts(t, st); len(got) != 0 {
		t.Fatalf("duplicate after server restart: %+v", got)
	}

	// 7. Recovery: the next heartbeat yields one recovery notice and the
	// lost state clears; later checks stay quiet.
	send("agent-a-secret", time.Now().UTC())
	if g := gateway("gw-a"); g.HealthSummary.Lost {
		t.Fatalf("lost after a heartbeat: %+v", g.HealthSummary)
	}
	check(m, time.Now().UTC(), 0, 1)
	check(m, time.Now().UTC().Add(time.Minute), 0, 0)
	got = livenessAlerts(t, st)
	if len(got) != 1 || got[0].Severity != "info" || !strings.Contains(got[0].Title, "[RESOLVED] gateway lynx is reporting again") ||
		!strings.Contains(got[0].Body, "Last heartbeat before the outage") || !strings.Contains(got[0].Body, "Declared lost at") {
		t.Fatalf("recovery notice: %+v", got)
	}
	if g := gateway("gw-a"); g.LostAt != nil || g.HealthSummary.Lost {
		t.Fatalf("lost state not cleared: %+v", g)
	}

	// 8. Server down for longer than the threshold: the restarted server
	// does not count its own downtime as agent silence (no alert during
	// the startup grace even though last_heartbeat_at is old) ...
	t1 := time.Now().UTC()
	send("agent-a-secret", t1)
	restart := t1.Add(2 * time.Hour)
	m = monitor(restart)
	check(m, restart.Add(time.Second), 0, 0)
	check(m, restart.Add(gatewayhealth.LostAfter-time.Second), 0, 0)
	// ... but an outage that really continues is not lost: once the
	// server has been up for the threshold, it alerts.
	check(m, restart.Add(gatewayhealth.LostAfter), 1, 0)
	if got := livenessAlerts(t, st); len(got) != 1 || !strings.HasPrefix(got[0].DedupKey, "agent_lost:") {
		t.Fatalf("outage across restart: %+v", got)
	}

	// 9. Recovery that happened while the server was down is announced by
	// the restarted server right away (no grace needed for recovery).
	send("agent-a-secret", time.Now().UTC())
	m = monitor(time.Now().UTC())
	check(m, time.Now().UTC(), 0, 1)
	if got := livenessAlerts(t, st); len(got) != 1 || !strings.HasPrefix(got[0].DedupKey, "agent_recovered:") {
		t.Fatalf("recovery across restart: %+v", got)
	}

	// 10. Freshness is the server receive time: a replayed spool batch whose
	// reported_at is a day old still counts as contact, and one claiming a
	// future reported_at does not extend the deadline.
	t2 := time.Now().UTC()
	send("agent-a-secret", t2.Add(-24*time.Hour))
	if g := gateway("gw-a"); g.LastHeartbeatAt.Before(t2.Add(-time.Minute)) {
		t.Fatalf("last_heartbeat_at is not the receive time: %s", g.LastHeartbeatAt)
	}
	check(m, t2.Add(gatewayhealth.LostAfter-2*time.Second), 0, 0)
	send("agent-a-secret", t2.Add(24*time.Hour))
	check(m, time.Now().UTC().Add(gatewayhealth.LostAfter+time.Second), 1, 0)
	_ = livenessAlerts(t, st)
	send("agent-a-secret", time.Now().UTC())
	check(m, time.Now().UTC(), 0, 1)
	_ = livenessAlerts(t, st)

	// 11. A previously lost gateway that is then unenrolled is cleared
	// silently, and gw-gone / revoked gw-b never alerted above.
	if err := st.UpsertAgentHeartbeat(ctx, store.AgentRecord{ID: "gw-gone", NetworkID: "net-a", Name: "removed", Role: "ingest_only", LastHeartbeatAt: t0.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.MarkAgentLost(ctx, "gw-gone", time.Now().UTC(), time.Now().UTC()); err != nil || !ok {
		t.Fatalf("mark gw-gone: %v %v", ok, err)
	}
	check(m, time.Now().UTC(), 0, 0)
	if gg := gateway("gw-gone"); gg.LostAt != nil {
		t.Fatalf("unenrolled lost mark kept: %+v", gg.AgentRecord)
	}
	if got := livenessAlerts(t, st); len(got) != 0 {
		t.Fatalf("unenrolled/revoked alerts: %+v", got)
	}

	// 12. min_severity above high: state is tracked but nothing is sent,
	// neither the lost alert nor its recovery.
	quiet := monitor(time.Now().UTC().Add(-time.Hour))
	quiet.MinSeverity = "critical"
	t3 := time.Now().UTC()
	send("agent-a-secret", t3)
	check(quiet, t3.Add(gatewayhealth.LostAfter+time.Second), 1, 0)
	if g := gateway("gw-a"); !g.HealthSummary.Lost {
		t.Fatal("lost state not tracked under min_severity critical")
	}
	send("agent-a-secret", time.Now().UTC())
	check(quiet, time.Now().UTC(), 0, 1)
	if got := livenessAlerts(t, st); len(got) != 0 {
		t.Fatalf("alerts despite min_severity critical: %+v", got)
	}

	// 13. Delivery through the existing outbox to a local fake webhook
	// (never a real endpoint). The fake fails while "down" is set.
	var mu sync.Mutex
	var delivered []string
	down := false
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		defer mu.Unlock()
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if s, _ := p["title"].(string); strings.Contains(s, "gateway lynx") {
			delivered = append(delivered, s+"|"+p["severity"].(string))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fake.Close()
	d := notify.NewDispatcher(st, config.NotificationsConfig{MinSeverity: "medium",
		Webhooks: []config.WebhookConfig{{Name: "fake", Enabled: true, URL: fake.URL}}})
	dispatch := func() []string {
		t.Helper()
		for i := 0; i < 3; i++ {
			if _, err := d.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		out := delivered
		delivered = nil
		return out
	}
	// Notices from the steps above were never dispatched; record them as
	// delivered, since the dispatcher holds a gateway's newer notice while
	// an older one about it is still pending.
	leftover, err := st.ClaimPendingAlerts(ctx, 100, time.Now().UTC().Add(365*24*time.Hour), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range leftover {
		if err := st.MarkAlertResult(ctx, a.ID, true, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	t4 := time.Now().UTC()
	send("agent-a-secret", t4)
	check(m, t4.Add(gatewayhealth.LostAfter+time.Second), 1, 0)
	if got := dispatch(); len(got) != 1 || !strings.Contains(got[0], "lost") || !strings.HasSuffix(got[0], "|high") {
		t.Fatalf("lost delivery: %q", got)
	}
	send("agent-a-secret", time.Now().UTC())
	check(m, time.Now().UTC(), 0, 1)
	if got := dispatch(); len(got) != 1 || !strings.Contains(got[0], "RESOLVED") || !strings.HasSuffix(got[0], "|info") {
		t.Fatalf("recovery delivery: %q", got)
	}

	// 14. The internet is down: the lost alert fails and waits to retry
	// when the gateway recovers. The lost alert is superseded in the
	// recovery transaction and never arrives after (or at all); only the
	// recovery notice is delivered.
	claimAt := func(at time.Time) []store.AlertOutboxRecord {
		t.Helper()
		all, err := st.ClaimPendingAlerts(ctx, 100, at, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	t5 := time.Now().UTC()
	send("agent-a-secret", t5)
	check(m, t5.Add(gatewayhealth.LostAfter+time.Second), 1, 0)
	mu.Lock()
	down = true
	mu.Unlock()
	if got := dispatch(); len(got) != 0 {
		t.Fatalf("delivered while down: %q", got)
	}
	send("agent-a-secret", time.Now().UTC())
	check(m, time.Now().UTC(), 0, 1)
	// Due within the claim lease at most, and only the recovery.
	got = claimAt(time.Now().UTC().Add(notify.ClaimLease + time.Second))
	if len(got) != 1 || !strings.HasPrefix(got[0].DedupKey, "agent_recovered:") || !strings.Contains(got[0].Body, "Silent for about") {
		t.Fatalf("after superseding the failed lost alert: %+v", got)
	}
	// Long after any retry time, the lost alert never comes back.
	if got := claimAt(time.Now().UTC().Add(time.Hour)); len(got) != 0 {
		t.Fatalf("superseded lost alert still deliverable: %+v", got)
	}

	// 15. The lost alert is being sent (claimed, lease held) at the moment
	// the gateway recovers: the recovery waits for the lease so it cannot
	// overtake it; the in-flight result is still accepted.
	t6 := time.Now().UTC()
	send("agent-a-secret", t6)
	check(m, t6.Add(gatewayhealth.LostAfter+time.Second), 1, 0)
	inflight, err := st.ClaimPendingAlerts(ctx, 100, time.Now().UTC(), notify.ClaimLease)
	if err != nil || len(inflight) != 1 || !strings.HasPrefix(inflight[0].DedupKey, "agent_lost:") {
		t.Fatalf("claim lost: %v %+v", err, inflight)
	}
	send("agent-a-secret", time.Now().UTC())
	check(m, time.Now().UTC(), 0, 1)
	if got := claimAt(time.Now().UTC().Add(notify.ClaimLease - 10*time.Second)); len(got) != 0 {
		t.Fatalf("recovery claimable while the lost alert may be in flight: %+v", got)
	}
	if err := st.MarkAlertResult(ctx, inflight[0].ID, true, "", nil); err != nil {
		t.Fatal(err)
	}
	if got := claimAt(time.Now().UTC().Add(notify.ClaimLease + time.Second)); len(got) != 1 || !strings.HasPrefix(got[0].DedupKey, "agent_recovered:") {
		t.Fatalf("recovery after the lease: %+v", got)
	}
	mu.Lock()
	down = false
	mu.Unlock()
	_ = claimAt(time.Now().UTC().Add(24 * time.Hour))

	// 16. Server wall clock steps forward by 10 minutes while the agent is
	// healthy: the step restarts the grace instead of raising a false
	// lost alert; a gateway that really stays silent is still alerted once
	// the restarted grace is over. Uptime is monotonic.
	t7 := time.Now().UTC()
	send("agent-a-secret", t7)
	cm := monitor(t7.Add(-time.Hour))
	checkAt := func(wall time.Time, uptime time.Duration, wantLost, wantRecovered int) {
		t.Helper()
		lost, rec, err := cm.CheckAt(ctx, wall, uptime)
		if err != nil {
			t.Fatal(err)
		}
		if lost != wantLost || rec != wantRecovered {
			t.Fatalf("checkAt %s / %s: lost=%d recovered=%d, want %d/%d", wall, uptime, lost, rec, wantLost, wantRecovered)
		}
	}
	up := time.Hour
	checkAt(t7.Add(30*time.Second), up+30*time.Second, 0, 0)
	checkAt(t7.Add(11*time.Minute), up+time.Minute, 0, 0) // +10m step
	checkAt(t7.Add(15*time.Minute), up+5*time.Minute, 0, 0)
	checkAt(t7.Add(16*time.Minute), up+6*time.Minute, 1, 0) // grace restarted at up+1m
	if got := livenessAlerts(t, st); len(got) != 1 {
		t.Fatalf("lost after forward step: %+v", got)
	}
	// The startup grace is on uptime, not wall time: a fresh process whose
	// wall clock is far ahead of StartedAt does not alert either.
	fresh := monitor(t7)
	if lost, _, err := fresh.CheckAt(ctx, t7.Add(time.Hour), time.Minute); err != nil || lost != 0 {
		t.Fatalf("fresh process after step: lost=%d err=%v", lost, err)
	}

	// 17. Server wall clock steps backward while the gateway is lost: the
	// next heartbeat is stamped earlier than the one before the outage, but
	// it still ends the outage (heartbeat count, not time).
	if err := st.UpsertAgentHeartbeat(ctx, store.AgentRecord{ID: "gw-a", NetworkID: "net-a", Name: "lynx", Role: "enforcer",
		LastHeartbeatAt: t7.Add(-2 * time.Hour), HealthJSON: "{}"}); err != nil {
		t.Fatal(err)
	}
	if g := gateway("gw-a"); g.HealthSummary.Lost {
		t.Fatalf("still lost after a heartbeat stamped before the outage: %+v", g.HealthSummary)
	}
	checkAt(t7.Add(-2*time.Hour+time.Minute), up+7*time.Minute, 0, 1)
	if got := livenessAlerts(t, st); len(got) != 1 || !strings.HasPrefix(got[0].DedupKey, "agent_recovered:") {
		t.Fatalf("recovery after backward step: %+v", got)
	}
}
