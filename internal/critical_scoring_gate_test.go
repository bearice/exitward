package integration_test

// Critical scoring gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// what may still be mailed at once under the daily digest, and what no
// longer scores critical.

import (
	"strconv"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

func (e *avEnv) idsCat(at time.Time, src, dst string, port, sid int, severity, category string) protocol.TelemetryEvent {
	ev := e.ids(at, src, dst, port, sid, severity)
	ev.Signal.Category = category
	ev.Signal.SignatureOrScenario = "SID:" + strconv.Itoa(sid) + " test " + category
	return ev
}

func TestCriticalScoringGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runCriticalScoring(t, st) })
	}
}

func runCriticalScoring(t *testing.T, st store.Store) {
	const privacy = "Potential Corporate Privacy Violation"
	e := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.Triage.IDSNonCriticalCategories = []string{"potential corporate privacy violation"}
	})
	e.epoch = "ep-crit"
	e.drain()

	// IDS: a policy-style category is capped at high, except on protected
	// hosts; other categories keep critical.
	e.send(e.idsCat(e.at(0), "192.0.2.40", "47.246.177.34", 443, 3300244, "critical", privacy))
	e.expectAlerts("privacy-violation SID on a phone", 1, "high")
	e.send(e.idsCat(e.at(0), "192.0.2.46", "47.246.177.36", 443, 3300244, "critical", privacy))
	e.expectAlerts("privacy-violation SID on a protected host", 1, "critical")
	e.send(e.idsCat(e.at(0), "192.0.2.40", "198.51.100.80", 443, 2030100, "critical", "A Network Trojan was detected"))
	e.expectAlerts("trojan SID on a phone", 1, "critical")
	eOff := newAVEnv(t, st, nil)
	eOff.epoch = "ep-crit-off"
	eOff.send(eOff.idsCat(eOff.at(0), "192.0.2.40", "47.246.177.37", 443, 3300244, "critical", privacy))
	eOff.expectAlerts("privacy-violation SID without the setting", 1, "critical")

	// Broadcast, multicast and link-local destinations are not egress.
	bc := e.udpFlow(e.at(time.Minute), "192.0.2.45", "255.255.255.255", 68, 300)
	mc := e.udpFlow(e.at(time.Minute), "192.0.2.43", "239.255.255.250", 1900, 300)
	ll := e.udpFlow(e.at(time.Minute), "192.0.2.43", "169.254.1.1", 5353, 300)
	e.send(bc, mc, ll)
	e.expectAlerts("broadcast/multicast/link-local", 0, "")
	if e.review("nas", "255.255.255.255") != nil || e.review("plug", "239.255.255.250") != nil {
		t.Fatal("no review for non-routable destinations")
	}

	// Large upload to a destination new to the host: critical on any host.
	e.send(e.flow(e.at(2*time.Minute), "192.0.2.41", "198.51.100.81", 443, 60<<20))
	got := e.drain()
	crit := 0
	for _, a := range got {
		if a.Severity == "critical" {
			crit++
		}
	}
	if crit != 1 {
		t.Fatalf("large upload to a new raw IP: want one critical, got %+v", got)
	}
	// ... also when a long connection crosses the threshold later.
	e.send(e.longFlow(e.at(3*time.Minute), "up", "192.0.2.41", "198.51.100.82", 443, time.Minute))
	e.drain()
	ev := e.longFlow(e.at(3*time.Minute), "up", "192.0.2.41", "198.51.100.82", 443, 10*time.Minute)
	ev.Flow.BytesOut = 80 << 20
	e.send(ev)
	// (The raw_ip finding is no longer demoted either: it mails high.)
	n := 0
	for _, a := range e.drain() {
		if a.Severity == "critical" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("long upload crossing the threshold: want one critical, got %d", n)
	}
	// A destination the host used before: no large_upload.
	e.send(e.flow(e.at(4*time.Minute), "192.0.2.44", "203.0.113.83", 443, 4000))
	e.drain()
	e.send(e.flow(e.at(5*time.Minute), "192.0.2.44", "203.0.113.83", 443, 60<<20))
	for _, a := range e.drain() {
		if a.Severity == "critical" {
			t.Fatalf("known destination must not raise large_upload: %s", a.Title)
		}
	}

	// raw_ip_critical_roles without iot: IoT raw_ip is high (digest), a
	// protected camera stays critical.
	roles := []string{"server", "infra"}
	e3 := newAVEnv(t, st, func(c *config.ServerConfig) { c.Triage.RawIPCriticalRoles = &roles })
	e3.epoch = "ep-crit-roles"
	e3.send(e3.flow(e3.at(0), "192.0.2.43", "198.51.100.84", 443, 4000))
	e3.expectAlerts("iot raw_ip without iot in raw_ip_critical_roles", 1, "high")
	e3.send(e3.flow(e3.at(0), "192.0.2.42", "198.51.100.85", 443, 4000))
	e3.expectAlerts("protected camera", 1, "critical")
}
