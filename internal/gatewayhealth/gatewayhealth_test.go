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

	// Policy signature posture counters pass through to the summary.
	ps := `{"adapters":[{"name":"policy_sync","status":"ok","counters":{"signature_requires_mldsa65":1,"signature_mldsa65_verified":1}}]}`
	if s := Summarize(store.AgentRecord{LastHeartbeatAt: now, HealthJSON: ps}, now); len(s.Adapters) != 1 || s.Adapters[0].Counters["signature_requires_mldsa65"] != 1 {
		t.Fatalf("counters: %+v", s.Adapters)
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

func TestSummarizeLostAndStaleAdapters(t *testing.T) {
	now := time.Now().UTC()
	h := `{"adapters":[{"name":"suricata_eve","status":"ok"},{"name":"dnstap","status":"degraded","reason":"no producer"}]}`

	// Fresh: adapters read as reported, last_seen_at is the receive time.
	fresh := Summarize(store.AgentRecord{LastHeartbeatAt: now.Add(-10 * time.Second), HealthJSON: h}, now)
	if fresh.Lost || fresh.LastSeenAt == nil || fresh.Adapters[0].Status != "ok" || fresh.Adapters[0].ReportedStatus != "" {
		t.Fatalf("fresh: %+v", fresh)
	}

	// Stale heartbeat: last reported statuses are no longer current.
	stale := Summarize(store.AgentRecord{LastHeartbeatAt: now.Add(-3 * time.Minute), HealthJSON: h}, now)
	if stale.Lost || stale.Status != "degraded" {
		t.Fatalf("stale: %+v", stale)
	}
	if a := stale.Adapters[0]; a.Status != "unknown" || a.ReportedStatus != "ok" || !strings.Contains(a.Reason, "last reported ok") {
		t.Fatalf("stale adapter reads as current: %+v", a)
	}
	if a := stale.Adapters[1]; a.Status != "unknown" || a.ReportedStatus != "degraded" || !strings.Contains(a.Reason, "no producer") {
		t.Fatalf("stale degraded adapter: %+v", a)
	}
	if !strings.Contains(strings.Join(stale.Reasons, "|"), "dnstap degraded (last reported 3m0s ago): no producer") {
		t.Fatalf("stale reasons: %q", stale.Reasons)
	}

	// Lost (declared by the monitor, no heartbeat since).
	before := now.Add(-20 * time.Minute)
	declared := now.Add(-15 * time.Minute)
	seq := int64(7)
	lostRec := store.AgentRecord{LastHeartbeatAt: before, HealthJSON: h, LostAt: &declared, LostLastHeartbeatAt: &before,
		HeartbeatSeq: seq, LostHeartbeatSeq: &seq}
	lost := Summarize(lostRec, now)
	if !lost.Lost || lost.Status != "error" || lost.LostSince == nil || !lost.LostSince.Equal(before) ||
		lost.LostDeclaredAt == nil || !strings.HasPrefix(lost.Reasons[0], "gateway lost: no heartbeat received since") {
		t.Fatalf("lost: %+v", lost)
	}
	for _, a := range lost.Adapters {
		if a.Status != "unknown" {
			t.Fatalf("lost adapter: %+v", a)
		}
	}
	if !IsLost(lostRec) {
		t.Fatal("IsLost")
	}
	// Any heartbeat after the outage was declared means not lost, even
	// before the monitor clears lost_at, and even when the server clock
	// stepped back so its receive time is earlier than the old one.
	lostRec.HeartbeatSeq++
	lostRec.LastHeartbeatAt = before.Add(-time.Hour)
	if IsLost(lostRec) || Summarize(lostRec, now).Lost {
		t.Fatal("recovered gateway still lost")
	}
	// JSON is additive.
	b, _ := json.Marshal(lost)
	for _, k := range []string{`"lost":true`, `"last_seen_at"`, `"lost_since"`, `"lost_declared_at"`, `"reported_status":"ok"`} {
		if !strings.Contains(string(b), k) {
			t.Fatalf("json lacks %s: %s", k, b)
		}
	}
}
