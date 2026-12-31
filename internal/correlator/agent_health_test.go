package correlator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

type healthStubStore struct {
	store.Store
	agents []store.AgentRecord
	alerts []store.AlertOutboxRecord
	keys   map[string]bool
}

func (s *healthStubStore) ListAgents(context.Context, []string) ([]store.AgentRecord, error) {
	return s.agents, nil
}

func (s *healthStubStore) EnqueueAlert(_ context.Context, a store.AlertOutboxRecord) (bool, error) {
	if s.keys == nil {
		s.keys = map[string]bool{}
	}
	if s.keys[a.DedupKey] {
		return false, nil
	}
	s.keys[a.DedupKey] = true
	s.alerts = append(s.alerts, a)
	return true, nil
}

func healthReport(at time.Time, statuses ...string) *protocol.AgentHealth {
	h := &protocol.AgentHealth{ReportedAt: at}
	names := []string{"dnstap", "suricata_eve"}
	for i, s := range statuses {
		h.AdapterStatuses = append(h.AdapterStatuses, protocol.Adapter{Name: names[i], Status: s, Reason: "r-" + s})
	}
	return h
}

func TestTrackAgentHealthStateMachine(t *testing.T) {
	st := &healthStubStore{}
	e := &Engine{store: st, cfg: &config.ServerConfig{Notifications: config.NotificationsConfig{MinSeverity: "medium", DedupWindowSec: 60}}}
	ag := &authz.AgentPrincipal{AgentID: "gw", NetworkID: "net", Name: "lynx"}
	ctx := context.Background()
	t0 := time.Now().UTC().Add(-10 * time.Hour).Truncate(time.Hour)
	step := func(now time.Time, statuses ...string) int {
		t.Helper()
		before := len(st.alerts)
		p, err := e.trackAgentHealth(ctx, ag, healthReport(now, statuses...), now)
		if err != nil {
			t.Fatal(err)
		}
		e.publishHealthState(p)
		return len(st.alerts) - before
	}
	if n := step(t0, "ok", "ok"); n != 0 {
		t.Fatal("ok must not alert")
	}
	if n := step(t0.Add(time.Minute), "degraded", "ok"); n != 0 {
		t.Fatal("must wait for the alert delay")
	}
	if n := step(t0.Add(2*time.Minute), "degraded", "ok"); n != 0 {
		t.Fatal("60s unhealthy is below the delay")
	}
	if n := step(t0.Add(3*time.Minute), "degraded", "ok"); n != 1 {
		t.Fatalf("2m unhealthy must alert once, got %d", n)
	}
	a := st.alerts[0]
	if a.Severity != "medium" || !strings.Contains(a.Title, "lynx: dnstap is degraded") || !strings.Contains(a.Body, "Reason: r-degraded") {
		t.Fatalf("alert: %+v", a)
	}
	if n := step(t0.Add(10*time.Minute), "degraded", "ok"); n != 0 {
		t.Fatal("no repeat while still degraded")
	}
	// Escalation alerts again after its own delay; de-escalation does not.
	if n := step(t0.Add(11*time.Minute), "error", "ok"); n != 0 {
		t.Fatal("escalation waits for the delay")
	}
	if n := step(t0.Add(14*time.Minute), "error", "ok"); n != 1 || st.alerts[1].Severity != "high" {
		t.Fatalf("escalation alert: %d %+v", n, st.alerts)
	}
	if n := step(t0.Add(20*time.Minute), "degraded", "ok"); n != 0 {
		t.Fatal("de-escalation must not alert")
	}
	// Recovery re-arms.
	step(t0.Add(30*time.Minute), "ok", "ok")
	step(t0.Add(31*time.Minute), "degraded", "ok")
	if n := step(t0.Add(34*time.Minute), "degraded", "ok"); n != 1 {
		t.Fatalf("re-armed alert: %d", n)
	}
	// Independent adapters are tracked separately.
	step(t0.Add(40*time.Minute), "degraded", "degraded")
	if n := step(t0.Add(43*time.Minute), "degraded", "degraded"); n != 1 || !strings.Contains(st.alerts[len(st.alerts)-1].Title, "suricata_eve") {
		t.Fatalf("second adapter: %d", n)
	}
	// Stale reports (spool backlog) never alert.
	step(t0.Add(50*time.Minute), "ok", "ok")
	now := t0.Add(2 * time.Hour)
	if n := step2(t, e, ag, now.Add(-time.Hour), now, "error"); n != 0 {
		t.Fatal("stale report alerted")
	}
	// min_severity high suppresses degraded alerts.
	e.cfg.Notifications.MinSeverity = "high"
	step(t0.Add(3*time.Hour), "ok", "ok")
	step(t0.Add(3*time.Hour+time.Minute), "ok", "degraded")
	if n := step(t0.Add(3*time.Hour+5*time.Minute), "ok", "degraded"); n != 0 {
		t.Fatal("min_severity must filter degraded alerts")
	}
}

func step2(t *testing.T, e *Engine, ag *authz.AgentPrincipal, at, now time.Time, status string) int {
	t.Helper()
	st := e.store.(*healthStubStore)
	before := len(st.alerts)
	for _, off := range []time.Duration{0, 5 * time.Minute} {
		p, err := e.trackAgentHealth(context.Background(), ag, healthReport(at.Add(off), status), now)
		if err != nil {
			t.Fatal(err)
		}
		e.publishHealthState(p)
	}
	return len(st.alerts) - before
}

func TestTrackAgentHealthSeedsFromStoreAfterRestart(t *testing.T) {
	last := time.Now().UTC().Add(-time.Minute)
	st := &healthStubStore{agents: []store.AgentRecord{{ID: "gw", NetworkID: "net", LastHeartbeatAt: last,
		HealthJSON: `{"adapters":[{"name":"dnstap","status":"degraded","events_read":0}]}`}}}
	e := &Engine{store: st, cfg: &config.ServerConfig{Notifications: config.NotificationsConfig{MinSeverity: "medium"}}}
	ag := &authz.AgentPrincipal{AgentID: "gw", NetworkID: "net"}
	now := time.Now().UTC()
	p, err := e.trackAgentHealth(context.Background(), ag, healthReport(now, "degraded"), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.alerts) != 0 || !p.state["dnstap"].Alerted {
		t.Fatalf("seeded unhealthy adapter must count as alerted: %+v %+v", st.alerts, p.state)
	}
}

func TestTrackAgentHealthClockSkewAndBacklog(t *testing.T) {
	ctx := context.Background()
	newEngine := func() (*Engine, *healthStubStore) {
		st := &healthStubStore{}
		return &Engine{store: st, cfg: &config.ServerConfig{Notifications: config.NotificationsConfig{MinSeverity: "medium", DedupWindowSec: 60}}}, st
	}
	ag := &authz.AgentPrincipal{AgentID: "gw", NetworkID: "net"}
	send := func(e *Engine, at, now time.Time, status string) {
		t.Helper()
		p, err := e.trackAgentHealth(ctx, ag, healthReport(at, status), now)
		if err != nil {
			t.Fatal(err)
		}
		e.publishHealthState(p)
	}
	srv := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	for _, offset := range []time.Duration{-time.Hour, time.Hour, -20 * time.Minute} {
		e, st := newEngine()
		agentNow := func(d time.Duration) time.Time { return srv.Add(d).Add(offset) }
		send(e, agentNow(0), srv, "ok")
		send(e, agentNow(time.Minute), srv.Add(time.Minute), "degraded")
		send(e, agentNow(4*time.Minute), srv.Add(4*time.Minute), "degraded")
		if len(st.alerts) != 1 {
			t.Fatalf("agent clock offset %s: alerts=%d", offset, len(st.alerts))
		}
	}

	// Outage then spool replay: the backlog reports are old relative to the
	// agent's usual offset and never alert, even though the agent clock is
	// 20 minutes behind the server.
	e, st := newEngine()
	lag := -20 * time.Minute
	send(e, srv.Add(lag), srv, "ok")
	replay := srv.Add(3 * time.Hour)
	send(e, srv.Add(time.Hour+lag), replay, "error")
	send(e, srv.Add(time.Hour+10*time.Minute+lag), replay.Add(time.Second), "error")
	if len(st.alerts) != 0 {
		t.Fatalf("backlog replay alerted: %+v", st.alerts)
	}
	// Fresh reports after the replay alert normally.
	send(e, replay.Add(time.Minute+lag), replay.Add(time.Minute), "ok")
	send(e, replay.Add(2*time.Minute+lag), replay.Add(2*time.Minute), "error")
	send(e, replay.Add(5*time.Minute+lag), replay.Add(5*time.Minute), "error")
	if len(st.alerts) != 1 {
		t.Fatalf("fresh reports after replay: %d", len(st.alerts))
	}

	// The agent clock steps back an hour: reports look old until the
	// estimate catches up after 30 minutes of consistent offsets.
	e, st = newEngine()
	send(e, srv, srv, "ok")
	back := -time.Hour
	for m := 1; m <= 40; m++ {
		status := "ok"
		if m >= 35 {
			status = "degraded"
		}
		send(e, srv.Add(time.Duration(m)*time.Minute+back), srv.Add(time.Duration(m)*time.Minute), status)
	}
	if len(st.alerts) != 1 {
		t.Fatalf("after clock step: alerts=%d", len(st.alerts))
	}
}
