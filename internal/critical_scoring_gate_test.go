package integration_test

// Critical scoring gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// what may still be mailed at once under the daily digest, and what no
// longer scores critical.

import (
	"context"
	"strconv"
	"strings"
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
		c.Triage.IDSNonCriticalSIDs = []config.IDSSIDRule{
			{SID: 3300244, Roles: []string{"mobile"}, Note: "SSLv2 probe of a shopping app"},
			{SID: 3300053, Note: "Apple connectivity check"},
		}
	})
	e.epoch = "ep-crit"
	e.drain()

	// IDS: a listed SID is capped at high on its roles only, never on a
	// protected host; an unlisted SID of the same category (rclone, a 100 MB
	// upload) keeps critical everywhere.
	e.send(e.idsCat(e.at(0), "192.0.2.40", "47.246.177.34", 443, 3300244, "critical", privacy))
	e.expectAlerts("listed SID on a phone", 1, "high")
	e.send(e.idsCat(e.at(0), "192.0.2.41", "47.246.177.35", 443, 3300244, "critical", privacy))
	e.expectAlerts("listed SID on a role it is not listed for", 1, "critical")
	e.send(e.idsCat(e.at(0), "192.0.2.41", "17.253.1.1", 80, 3300053, "critical", privacy))
	e.expectAlerts("SID listed for every role", 1, "high")
	e.send(e.idsCat(e.at(0), "192.0.2.46", "47.246.177.36", 443, 3300244, "critical", privacy))
	e.expectAlerts("listed SID on a protected host", 1, "critical")
	e.send(e.idsCat(e.at(0), "192.0.2.40", "198.51.100.79", 443, 3321420, "critical", privacy))
	e.expectAlerts("rclone SID in the same category", 1, "critical")
	e.send(e.idsCat(e.at(0), "192.0.2.44", "198.51.100.78", 443, 3306863, "critical", privacy))
	e.expectAlerts("100 MB upload SID in the same category", 1, "critical")
	e.send(e.idsCat(e.at(0), "192.0.2.40", "198.51.100.80", 443, 2030100, "critical", "A Network Trojan was detected"))
	e.expectAlerts("trojan SID on a phone", 1, "critical")
	eOff := newAVEnv(t, st, nil)
	eOff.epoch = "ep-crit-off"
	eOff.send(eOff.idsCat(eOff.at(0), "192.0.2.40", "47.246.177.37", 443, 3300244, "critical", privacy))
	eOff.expectAlerts("listed SID without the setting", 1, "critical")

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

	// raw_ip_critical_roles without iot: IoT raw_ip on a web port is high
	// (digest); on any other port it stays critical (raw_ip_high_ports); a
	// protected camera stays critical.
	roles := []string{"server", "infra"}
	e3 := newAVEnv(t, st, func(c *config.ServerConfig) { c.Triage.RawIPCriticalRoles = &roles })
	e3.epoch = "ep-crit-roles"
	e3.send(e3.flow(e3.at(0), "192.0.2.43", "198.51.100.84", 443, 4000))
	e3.expectAlerts("iot raw_ip on tcp/443 without iot in raw_ip_critical_roles", 1, "high")
	e3.send(e3.udpFlow(e3.at(0), "192.0.2.43", "198.51.100.86", 80, 4000))
	e3.expectAlerts("iot raw_ip on udp/80", 1, "high")
	e3.send(e3.flow(e3.at(0), "192.0.2.43", "198.51.100.87", 23, 4000))
	e3.expectAlerts("iot raw_ip on telnet", 1, "critical")
	e3.send(e3.flow(e3.at(0), "192.0.2.43", "198.51.100.88", 3333, 4000))
	e3.expectAlerts("iot raw_ip on a stratum port", 1, "critical")
	e3.send(e3.flow(e3.at(0), "192.0.2.42", "198.51.100.85", 443, 4000))
	e3.expectAlerts("protected camera", 1, "critical")

	// Threat intelligence: critical on a laptop and a phone, high on an
	// unprotected container (P2P peers are on blocklists by design).
	e4 := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.CrowdSecLAPI.Enabled, c.CrowdSecLAPI.NetworkID = true, avNet
	})
	e4.epoch = "ep-crit-ti"
	now := time.Now().UTC()
	var decs []store.ExternalDecisionRecord
	for i, ip := range []string{"203.0.113.91", "203.0.113.92", "203.0.113.93"} {
		decs = append(decs, store.ExternalDecisionRecord{DecisionID: "ti-" + strconv.Itoa(i), Origin: "lists", Scope: "ip", Value: ip, Scenario: "lists:c2", ExpiresAt: now.Add(time.Hour)})
	}
	if err := st.ApplyExternalDecisionDelta(context.Background(), "ti-crit", avNet, decs, nil, true, 1, now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src, dst, want string
	}{
		{"192.0.2.41", "203.0.113.91", "critical"}, // laptop
		{"192.0.2.40", "203.0.113.92", "critical"}, // phone
		{"192.0.2.44", "203.0.113.93", "high"},     // container
	} {
		e4.send(e4.flow(e4.at(0), c.src, c.dst, 443, 4000))
		var ti *store.AlertOutboxRecord
		for _, a := range e4.drain() {
			if strings.Contains(a.Title, "ti_hit") {
				a := a
				ti = &a
			}
		}
		if ti == nil || ti.Severity != c.want {
			t.Fatalf("ti_hit %s -> %s: want %s, got %+v", c.src, c.dst, c.want, ti)
		}
	}

	// Large upload under the new-destination cap: a host that has just hit
	// max_new_baselines_per_host_hour still raises large_upload.
	e5 := newAVEnv(t, st, func(c *config.ServerConfig) { c.Limits.MaxNewBaselinesPerHostHour = 3 })
	e5.epoch = "ep-crit-cap"
	e5.base = time.Now().UTC().Add(-10 * time.Minute) // the cap counts first_seen in the last hour
	for i := 0; i < 4; i++ {
		e5.send(e5.flow(e5.at(time.Duration(i)*time.Second), "192.0.2.41", "198.51.100."+strconv.Itoa(150+i), 443, 4000))
	}
	e5.drain()
	e5.send(e5.flow(e5.at(time.Minute), "192.0.2.41", "198.51.100.170", 443, 60<<20))
	up := 0
	for _, a := range e5.drain() {
		if strings.Contains(a.Title, "large_upload") && a.Severity == "critical" {
			up++
		}
	}
	if up != 1 {
		t.Fatal("large upload to a new destination after the new-destination cap: want one critical large_upload")
	}
}
