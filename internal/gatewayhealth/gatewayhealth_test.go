package gatewayhealth

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

func TestSummarize(t *testing.T) {
	now := time.Now().UTC()
	h := `{"capture_drops":10630,"capture":{"known":true,"window_sec":300,"window_packets":1000,"window_drops":0,"window_drop_ratio":0,"kernel_packets":159492739,"kernel_drops":10630},
	"adapters":[{"name":"suricata_eve","status":"ok","events_read":9},
	{"name":"dnstap","status":"degraded","events_read":0,"reason":"no data received since start 7h0m0s ago; no producer connected","clients":0},
	{"name":"nft_helper","status":"error","last_error":"dial unix: no such file"}]}`
	sum := Summarize(store.AgentRecord{ID: "gw", LastHeartbeatAt: now.Add(-30 * time.Second), HealthJSON: h}, now)
	if sum.Status != "error" || len(sum.Reasons) != 2 || sum.HeartbeatAgeSec != 30 {
		t.Fatalf("summary: %+v", sum)
	}
	if sum.Reasons[0] != "dnstap degraded: no data received since start 7h0m0s ago; no producer connected" ||
		sum.Reasons[1] != "nft_helper error: dial unix: no such file" {
		t.Fatalf("reasons: %q", sum.Reasons)
	}
	if sum.Capture == nil || sum.Capture.KernelDrops != 10630 || len(sum.Adapters) != 3 || sum.Adapters[1].Clients == nil {
		t.Fatalf("details: %+v", sum)
	}

	// Heartbeat freshness.
	ok := `{"adapters":[{"name":"dnstap","status":"ok"}]}`
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now.Add(-5 * time.Minute), HealthJSON: ok}, now); s.Status != "degraded" || !strings.Contains(s.Reasons[0], "no heartbeat for 5m0s") {
		t.Fatalf("stale: %+v", s)
	}
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now.Add(-time.Hour), HealthJSON: ok}, now); s.Status != "error" {
		t.Fatalf("offline: %+v", s)
	}
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now, HealthJSON: "{}"}, now); s.Status != "ok" || len(s.Reasons) != 0 {
		t.Fatalf("empty: %+v", s)
	}

	// The wrapper keeps every stored field and adds health_summary.
	raw, _ := json.Marshal(List([]store.AgentRecord{{ID: "gw", DesiredRevision: 87, HealthJSON: ok, LastHeartbeatAt: now}}, now))
	for _, want := range []string{`"id":"gw"`, `"desired_revision":87`, `"health_json":`, `"health_summary":{"status":"ok"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %s in %s", want, raw)
		}
	}

	// Clock skew / backlog: reported_at far from the receipt time.
	at := now.Add(-time.Hour).Format(time.RFC3339Nano)
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now, HealthJSON: `{"reported_at":"` + at + `"}`}, now); s.Status != "degraded" || !strings.Contains(s.Reasons[0], "1h0m0s older than its receipt") {
		t.Fatalf("behind: %+v", s)
	}
	ahead := now.Add(20 * time.Minute).Format(time.RFC3339Nano)
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now, HealthJSON: `{"reported_at":"` + ahead + `"}`}, now); s.Status != "degraded" || !strings.Contains(s.Reasons[0], "agent clock is 20m0s ahead") {
		t.Fatalf("ahead: %+v", s)
	}
	fresh := now.Add(-5 * time.Second).Format(time.RFC3339Nano)
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now, HealthJSON: `{"reported_at":"` + fresh + `"}`}, now); s.Status != "ok" {
		t.Fatalf("fresh: %+v", s)
	}
}
