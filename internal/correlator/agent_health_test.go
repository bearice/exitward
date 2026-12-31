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

func TestTrackAgentHealthReplaysNeverAlert(t *testing.T) {
	ctx := context.Background()
	ag := &authz.AgentPrincipal{AgentID: "gw", NetworkID: "net"}
	srv := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	send := func(e *Engine, at, now time.Time, status string) {
		t.Helper()
		p, err := e.trackAgentHealth(ctx, ag, healthReport(at, status), now)
		if err != nil {
			t.Fatal(err)
		}
		e.publishHealthState(p)
	}
	newEngine := func() (*Engine, *healthStubStore) {
		st := &healthStubStore{}
		return &Engine{store: st, cfg: &config.ServerConfig{Notifications: config.NotificationsConfig{MinSeverity: "medium", DedupWindowSec: 60}}}, st
	}

	// A server that just restarted receives the replay of a 3-hour outage
	// (one report every 30 s). Reports older than 15 minutes never alert;
	// the replay's last, recent reports do.
	e, st := newEngine()
	outage := srv.Add(-3 * time.Hour)
	recv := srv
	for i := 0; i < 360; i++ {
		at := outage.Add(time.Duration(i) * 30 * time.Second)
		status := "ok"
		if i >= 10 {
			status = "error"
		}
		send(e, at, recv, status)
		if recv.Sub(at) > 15*time.Minute && len(st.alerts) != 0 {
			t.Fatalf("replayed report %d (%s old) alerted", i, recv.Sub(at))
		}
		recv = recv.Add(50 * time.Millisecond)
	}
	if len(st.alerts) != 1 {
		t.Fatalf("recent reports at the end of the replay: %d alerts", len(st.alerts))
	}

	// A replay that takes longer than 30 minutes of server time: reports
	// older than 15 minutes stay suppressed throughout.
	e, st = newEngine()
	send(e, srv, srv, "ok")
	for i := 0; i < 120; i++ {
		now := srv.Add(time.Hour + time.Duration(i)*20*time.Second) // 40 minutes of replay
		send(e, srv.Add(time.Duration(i)*30*time.Second), now, "degraded")
	}
	if len(st.alerts) != 0 {
		t.Fatalf("long replay alerted %d times", len(st.alerts))
	}
}
