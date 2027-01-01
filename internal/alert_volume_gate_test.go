package integration_test

// Alert-volume gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN): the three
// noise controls that cut review mail on a home network, and the alerts
// they must never swallow.
//
//   - triage.dns_stale_attribution_sec: an expired DNS answer of the same
//     host is only a hint on a raw_ip flow (evidence and mail); the flow stays
//     raw_ip for target, baseline, suppressions and allow rules.
//   - triage.raw_ip_demote_roles / raw_ip_demote_ports: raw-IP-only findings
//     on mobile/workstation hosts to ordinary ports are medium (below
//     min_severity high), except protected hosts and large uploads.
//   - notifications.review_realert_sec: one alert per review, severity and
//     strong signal per window instead of one per hour.
//
// Must still alert: a first IDS hit, a new IDS SID on the same review, large
// uploads, protected hosts, IoT to a new address, containers and servers to
// a new raw IP, and every first critical.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

const avNet = "net-av"

func alertVolumeConfig() *config.ServerConfig {
	cfg := phase2Config()
	cfg.Networks = []config.NetworkConfig{{ID: avNet, Name: "Home", LocalCIDRs: []string{"192.0.2.0/24"}}}
	host := func(id, role string, ip string, protected bool) config.StaticHostConfig {
		return config.StaticHostConfig{ID: id, NetworkID: avNet, DisplayName: id, Role: role, Mode: "observe", Protected: protected,
			AgentAutonomy: "suggest_only", IPs: []string{ip}}
	}
	cfg.StaticHosts = []config.StaticHostConfig{
		host("phone", "mobile", "192.0.2.40", false),
		host("laptop", "workstation", "192.0.2.41", false),
		host("camera", "iot", "192.0.2.42", true),
		host("plug", "iot", "192.0.2.43", false),
		host("pod", "container", "192.0.2.44", false),
		host("nas", "server", "192.0.2.45", false),
		host("exec-laptop", "workstation", "192.0.2.46", true),
		host("fort", "workstation", "192.0.2.47", false),
	}
	cfg.StaticHosts[len(cfg.StaticHosts)-1].Mode = "warn"
	cfg.Agents = []config.AgentCredConfig{{ID: "gw-av", NetworkID: avNet, Name: "GW", Role: "ingest_only", Token: "agent-av-secret"}}
	cfg.APITokens = nil
	cfg.Notifications.MinSeverity = "high"
	cfg.Notifications.DedupWindowSec = 3600
	return cfg
}

type avEnv struct {
	t      *testing.T
	st     store.Store
	cor    *correlator.Engine
	seq    int64
	n      int
	base   time.Time
	agent  *authz.AgentPrincipal
	epoch  string
	alerts []store.AlertOutboxRecord
}

func newAVEnv(t *testing.T, st store.Store, mutate func(*config.ServerConfig)) *avEnv {
	t.Helper()
	cfg := alertVolumeConfig()
	if mutate != nil {
		mutate(cfg)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &avEnv{t: t, st: st, cor: cor, epoch: "ep-av",
		base:  time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Hour),
		agent: &authz.AgentPrincipal{AgentID: "gw-av", NetworkID: avNet, Name: "GW", Role: "ingest_only"}}
}

func (e *avEnv) at(d time.Duration) time.Time { return e.base.Add(d) }

func (e *avEnv) send(events ...protocol.TelemetryEvent) {
	e.t.Helper()
	e.seq++
	hash, err := protocol.ComputeEventsHash(events)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.cor.ProcessBatch(context.Background(), e.agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1,
		BootEpoch: e.epoch, BatchSeq: e.seq, PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: events}); err != nil {
		e.t.Fatalf("ProcessBatch seq=%d: %v", e.seq, err)
	}
}

func (e *avEnv) dns(at time.Time, client, qname, ip string, ttl int) protocol.TelemetryEvent {
	e.n++
	return protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, EventID: fmt.Sprintf("%s-dns-%d", e.epoch, e.n), SensorInstanceID: "s", SensorRunID: "r", ObservedAt: at,
		DNS: &protocol.DNSObservation{ClientIP: client, ResolverIP: "192.0.2.1", QName: qname, RRType: "A", RCode: "NOERROR",
			Answers: []protocol.DNSRR{{Owner: qname, RRType: "A", RData: ip, TTLSec: ttl}}}}
}

func (e *avEnv) flow(at time.Time, src, dst string, port int, bytesOut int64) protocol.TelemetryEvent {
	e.n++
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: fmt.Sprintf("%s-fl-%d", e.epoch, e.n), SensorInstanceID: "s", SensorRunID: "r",
		SensorFlowID: fmt.Sprintf("%s-flow-%d", e.epoch, e.n), ObservedAt: at,
		Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: 40000 + e.n, DstIP: dst, DstPort: port, L4Proto: "tcp", BytesOut: bytesOut, BytesIn: 9000,
			DurationSec: 5, StartedAt: at, EndedAt: at.Add(5 * time.Second), State: "closed"}}
}

func (e *avEnv) udpFlow(at time.Time, src, dst string, port int, bytesOut int64) protocol.TelemetryEvent {
	ev := e.flow(at, src, dst, port, bytesOut)
	ev.Flow.L4Proto = "udp"
	return ev
}

// longFlow is one sighting of the long-lived connection flowID, open for dur.
func (e *avEnv) longFlow(start time.Time, flowID, src, dst string, port int, dur time.Duration) protocol.TelemetryEvent {
	e.n++
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: fmt.Sprintf("%s-lf-%d", e.epoch, e.n), SensorInstanceID: "s", SensorRunID: "r",
		SensorFlowID: e.epoch + "-" + flowID, ObservedAt: start.Add(dur),
		Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: 45000, DstIP: dst, DstPort: port, L4Proto: "tcp", BytesOut: 4000, BytesIn: 9000,
			DurationSec: int(dur / time.Second), StartedAt: start, State: "active"}}
}

func (e *avEnv) ids(at time.Time, src, dst string, port, sid int, severity string) protocol.TelemetryEvent {
	e.n++
	return protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: fmt.Sprintf("%s-sig-%d", e.epoch, e.n), SensorInstanceID: "suricata", SensorRunID: "r",
		ObservedAt: at, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: src, DstIP: dst, DstPort: port,
			L4Proto: "tcp", Indicator: dst, Severity: severity,
			SignatureOrScenario: "SID:" + strconv.Itoa(sid) + " ET MALWARE test C2 checkin", Category: "A Network Trojan was detected"}}
}

func (e *avEnv) httpToIP(at time.Time, src, dst string) protocol.TelemetryEvent {
	e.n++
	return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: fmt.Sprintf("%s-l7-%d", e.epoch, e.n), SensorInstanceID: "s", SensorRunID: "r",
		SensorFlowID: fmt.Sprintf("%s-l7f-%d", e.epoch, e.n), ObservedAt: at,
		L7: &protocol.L7Observation{SrcIP: src, SrcPort: 41000 + e.n, DstIP: dst, DstPort: 80, L4Proto: "tcp", AppProto: "http", HTTPHost: dst}}
}

// drain returns the alerts queued since the previous drain.
func (e *avEnv) drain() []store.AlertOutboxRecord {
	e.t.Helper()
	ctx := context.Background()
	got, err := e.st.ClaimPendingAlerts(ctx, 500, time.Now().UTC().Add(time.Hour), time.Minute)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, a := range got {
		if err := e.st.MarkAlertResult(ctx, a.ID, true, "", nil); err != nil {
			e.t.Fatal(err)
		}
	}
	e.alerts = append(e.alerts, got...)
	return got
}

func (e *avEnv) expectAlerts(what string, n int, severity string) []store.AlertOutboxRecord {
	e.t.Helper()
	got := e.drain()
	if len(got) != n {
		titles := make([]string, 0, len(got))
		for _, a := range got {
			titles = append(titles, a.Title+" key="+a.DedupKey)
		}
		e.t.Fatalf("%s: got %d alerts, want %d: %s", what, len(got), n, strings.Join(titles, " | "))
	}
	for _, a := range got {
		if severity != "" && a.Severity != severity {
			e.t.Fatalf("%s: alert %q severity %s, want %s", what, a.Title, a.Severity, severity)
		}
	}
	return got
}

func (e *avEnv) review(host, target string) *store.ReviewItemRecord {
	e.t.Helper()
	items, err := e.st.ListReviewItems(context.Background(), store.ReviewQuery{NetworkIDs: []string{avNet}, HostID: host, Target: target, ActiveOnly: true, Limit: 10})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(items) == 0 {
		return nil
	}
	return &items[0]
}

func evidenceOf(t *testing.T, r *store.ReviewItemRecord) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(r.EvidenceJSON), &m); err != nil {
		t.Fatalf("evidence %q: %v", r.EvidenceJSON, err)
	}
	return m
}

func TestAlertVolumeGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			t.Run("demotion", func(t *testing.T) { runAVDemotion(t, st) })
			t.Run("realert", func(t *testing.T) { runAVRealert(t, st) })
			t.Run("stale_dns", func(t *testing.T) { runAVStaleDNS(t, st) })
			t.Run("legacy", func(t *testing.T) { runAVLegacy(t, st) })
		})
	}
}

// Each subtest uses its own hosts' targets so the shared store stays independent.
func runAVDemotion(t *testing.T, st store.Store) {
	e := newAVEnv(t, st, nil)
	e.epoch = "ep-av-demote"
	e.drain()

	// Ordinary phone/laptop raw_ip to web ports: reviewed (medium, risk 60)
	// but not mailed. A phone's UDP to a random high port (voice/video) too.
	e.send(e.flow(e.at(0), "192.0.2.40", "203.0.113.10", 443, 4000), e.flow(e.at(0), "192.0.2.41", "203.0.113.11", 443, 4000),
		e.udpFlow(e.at(0), "192.0.2.40", "203.0.113.19", 50123, 4000))
	e.expectAlerts("phone/laptop raw_ip to ordinary ports", 0, "")
	if r := e.review("phone", "203.0.113.10"); r == nil || r.RiskScore != 60 {
		t.Fatalf("phone raw_ip review must exist with demoted risk 60: %+v", r)
	}
	// Unusual TCP ports stay high: a laptop reverse shell to tcp/4444, a
	// laptop on 8080, a phone on tcp/8883.
	e.send(e.flow(e.at(time.Second), "192.0.2.41", "198.51.100.44", 4444, 200<<10))
	e.expectAlerts("laptop raw_ip tcp/4444", 1, "high")
	e.send(e.flow(e.at(time.Second), "192.0.2.41", "198.51.100.45", 8080, 4000))
	e.expectAlerts("laptop raw_ip tcp/8080", 1, "high")
	e.send(e.flow(e.at(time.Second), "192.0.2.40", "198.51.100.46", 8883, 4000))
	e.expectAlerts("phone raw_ip tcp/8883", 1, "high")
	// Raw DNS from a phone to an outside IP (a DNS tunnel) is not covered
	// by the udp/* wildcard.
	e.send(e.udpFlow(e.at(time.Second), "192.0.2.40", "198.51.100.47", 53, 40000))
	e.expectAlerts("phone raw udp/53", 1, "high")
	e.send(e.udpFlow(e.at(time.Second), "192.0.2.40", "198.51.100.48", 853, 4000))
	e.expectAlerts("phone raw udp/853", 1, "high")
	// HTTP to a bare IP (sni_is_ip) on a phone: demoted too.
	e.send(e.httpToIP(e.at(time.Minute), "192.0.2.40", "203.0.113.12"))
	e.expectAlerts("phone sni_is_ip", 0, "")
	if r := e.review("phone", "203.0.113.12"); r == nil {
		t.Fatal("phone sni_is_ip review must still be raised")
	}

	// First IDS hit on the demoted review's connection mails at once.
	e.send(e.ids(e.at(2*time.Minute), "192.0.2.40", "203.0.113.10", 443, 2030001, "high"))
	e.expectAlerts("first IDS hit on phone", 1, "high")
	// The same SID again within the window: no repeat mail.
	e.send(e.ids(e.at(40*time.Minute), "192.0.2.40", "203.0.113.10", 443, 2030001, "high"))
	e.expectAlerts("same SID repeat", 0, "")
	// A new SID on the same review is a new signal: mails.
	e.send(e.ids(e.at(41*time.Minute), "192.0.2.40", "203.0.113.10", 443, 2030002, "high"))
	e.expectAlerts("new SID on same review", 1, "high")
	// A critical IDS hit is a higher severity: mails.
	e.send(e.ids(e.at(42*time.Minute), "192.0.2.40", "203.0.113.10", 443, 2030003, "critical"))
	e.expectAlerts("first critical", 1, "critical")

	// Large upload from a phone to a raw IP stays high.
	e.send(e.flow(e.at(3*time.Minute), "192.0.2.40", "203.0.113.13", 443, 20<<20))
	e.expectAlerts("phone large upload", 1, "high")

	// Protected workstation: never demoted (raw_ip on protected hosts is critical).
	e.send(e.flow(e.at(4*time.Minute), "192.0.2.46", "203.0.113.14", 443, 4000))
	e.expectAlerts("protected laptop raw_ip", 1, "critical")

	// Protected camera and IoT plug to a new address: critical.
	e.send(e.flow(e.at(5*time.Minute), "192.0.2.42", "203.0.113.15", 443, 4000))
	e.expectAlerts("camera raw_ip", 1, "critical")
	e.send(e.flow(e.at(5*time.Minute), "192.0.2.43", "198.51.100.15", 443, 4000))
	e.expectAlerts("iot raw_ip", 1, "critical")

	// Container (high) and server (critical) to a new raw IP.
	e.send(e.flow(e.at(6*time.Minute), "192.0.2.44", "203.0.113.16", 443, 4000))
	e.expectAlerts("container raw_ip", 1, "high")
	e.send(e.flow(e.at(6*time.Minute), "192.0.2.45", "203.0.113.17", 443, 4000))
	e.expectAlerts("server raw_ip", 1, "critical")

	// Demotion disabled (raw_ip_demote_roles: []): the phone's raw_ip is high again.
	none := []string{}
	e2 := newAVEnv(t, st, func(c *config.ServerConfig) { c.Triage.RawIPDemoteRoles = &none })
	e2.epoch = "ep-av-demote-off"
	e2.send(e2.flow(e2.at(0), "192.0.2.40", "203.0.113.18", 443, 4000))
	e2.expectAlerts("phone raw_ip with demotion off", 1, "high")

	// raw_ip_demote_ports replaces the port list per role.
	e3 := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.Triage.RawIPDemotePorts = map[string][]string{"workstation": {"tcp/8443"}, "mobile": {}}
	})
	e3.epoch = "ep-av-demote-ports"
	e3.send(e3.flow(e3.at(0), "192.0.2.41", "203.0.113.20", 8443, 4000))
	e3.expectAlerts("laptop tcp/8443 with custom ports", 0, "")
	e3.send(e3.flow(e3.at(0), "192.0.2.41", "203.0.113.21", 443, 4000))
	e3.expectAlerts("laptop tcp/443 not in custom ports", 1, "high")
	e3.send(e3.flow(e3.at(0), "192.0.2.40", "203.0.113.22", 443, 4000))
	e3.expectAlerts("mobile with an empty port list", 1, "high")
}

func runAVRealert(t *testing.T, st store.Store) {
	e := newAVEnv(t, st, nil)
	e.epoch = "ep-av-realert"
	e.drain()

	// An IoT plug talking to the same raw IP for hours: one mail, not one per hour.
	for h := 0; h < 6; h++ {
		e.send(e.flow(e.at(time.Duration(h)*time.Hour+time.Minute), "192.0.2.43", "198.51.100.30", 443, 4000))
	}
	e.expectAlerts("iot ongoing connection, 6 hours", 1, "critical")
	// After the 24h window the still-open review reminds once.
	e.send(e.flow(e.at(25*time.Hour), "192.0.2.43", "198.51.100.30", 443, 4000))
	e.expectAlerts("iot reminder after window", 1, "critical")

	// One long-lived connection (all sightings carry the flow's start time)
	// still reminds once its open time crosses the window.
	e.send(e.longFlow(e.at(0), "shell", "192.0.2.43", "198.51.100.31", 443, time.Minute))
	e.expectAlerts("long-lived connection, first sighting", 1, "critical")
	// (At 6h the long-tunnel detector adds its own high beacon finding.)
	e.send(e.longFlow(e.at(0), "shell", "192.0.2.43", "198.51.100.31", 443, 6*time.Hour))
	e.expectAlerts("long-lived connection, 6h", 1, "high")
	e.send(e.longFlow(e.at(0), "shell", "192.0.2.43", "198.51.100.31", 443, 25*time.Hour))
	crit := 0
	for _, a := range e.drain() {
		if a.Severity == "critical" {
			crit++
		}
	}
	if crit != 1 {
		t.Fatalf("long-lived connection, 25h: want one critical raw_ip reminder, got %d", crit)
	}

	// A dismissed review raised again is a new item and mails at once.
	r := e.review("plug", "198.51.100.30")
	if r == nil {
		t.Fatal("plug review missing")
	}
	if err := st.WithPolicyTx(context.Background(), func(tx store.PolicyTx) error {
		return tx.ResolveReview(context.Background(), avNet, r.ID, r.Version, r.EvidenceDigest, "suppressed", "dismiss", "test", "tester", time.Now().UTC())
	}); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	e.send(e.flow(e.at(26*time.Hour), "192.0.2.43", "198.51.100.30", 443, 4000))
	e.expectAlerts("re-raised after dismissal", 1, "critical")

	// A container connection raising raw_ip then an IDS hit: the raw_ip
	// mails, the IDS hit is a new signal and mails; repeats of either do not.
	e.send(e.flow(e.at(time.Hour), "192.0.2.44", "203.0.113.31", 443, 4000))
	e.send(e.flow(e.at(2*time.Hour), "192.0.2.44", "203.0.113.31", 443, 4000))
	e.expectAlerts("container raw_ip + repeat", 1, "high")
	e.send(e.ids(e.at(2*time.Hour+time.Minute), "192.0.2.44", "203.0.113.31", 443, 2030010, "high"))
	e.send(e.ids(e.at(3*time.Hour), "192.0.2.44", "203.0.113.31", 443, 2030010, "high"))
	e.expectAlerts("container IDS hit + repeat", 1, "high")
}

func runAVStaleDNS(t *testing.T, st store.Store) {
	ctx := context.Background()
	// A host-scoped domain_suffix suppression for the IDS SID used below
	// (the shape of a live "SID X on *.taobao.com" rule) and a domain allow
	// rule on the warn-mode workstation: neither may ever match a raw-IP
	// flow through an expired DNS answer.
	if err := st.CreateSignalSuppression(ctx, store.SignalSuppressionRecord{ID: store.NewID(), NetworkID: avNet, Source: "suricata",
		MatchKind: "sid", MatchValue: "2030077", ScopeType: "host", ScopeID: "nas", TargetType: "domain_suffix", TargetValue: "benign-cdn.example",
		L4Proto: "any", Reason: "test", CreatedBy: "test", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.InsertRule(ctx, store.PolicyRuleRecord{ID: store.NewID(), NetworkID: avNet, ScopeType: "host", ScopeID: "fort", Action: "allow",
			MatchType: "exact_domain", Pattern: "allowed.example.net", L4Proto: "any", Kind: "permanent", Enabled: true, CreatedAt: time.Now().UTC()})
	}); err != nil {
		t.Fatal(err)
	}
	e := newAVEnv(t, st, nil)
	e.epoch = "ep-av-stale"
	e.drain()

	// The server resolves a name with TTL 60 and uses the address 30 minutes
	// later: still raw_ip (critical for a server), with the name as a hint.
	e.send(e.dns(e.at(0), "192.0.2.45", "push.benign-cdn.example", "203.0.113.50", 60))
	e.send(e.flow(e.at(30*time.Minute), "192.0.2.45", "203.0.113.50", 4444, 4000))
	got := e.expectAlerts("server flow to a name resolved 30m ago", 1, "critical")
	if !strings.Contains(got[0].Title, "203.0.113.50") || !strings.Contains(got[0].Body, "DNS hint: the host resolved push.benign-cdn.example") {
		t.Fatalf("alert must name the raw IP and show the hint: %q / %q", got[0].Title, got[0].Body)
	}
	r := e.review("nas", "203.0.113.50")
	if r == nil || r.TargetType != "raw_ip" || evidenceOf(t, r)["dns_stale_name"] != "push.benign-cdn.example" {
		t.Fatalf("raw_ip review with dns_stale_name evidence expected, got %+v", r)
	}
	// No domain baseline for the connection (no bootstrap / draft-whitelist
	// allow candidate "push.benign-cdn.example tcp/4444").
	bl, err := st.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{avNet}, HostID: "nas", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bl {
		// (The DNS lookup itself is recorded as the name on udp/53.)
		if (b.Target == "push.benign-cdn.example" && b.DstPort != 53) || strings.Contains(b.SignalSources, "dns_stale") {
			t.Fatalf("an expired DNS answer must not create a domain baseline: %+v", b)
		}
	}
	// An IDS hit on that raw-IP connection is not silenced by the
	// domain_suffix suppression and keeps its own severity.
	e.send(e.ids(e.at(31*time.Minute), "192.0.2.45", "203.0.113.50", 4444, 2030077, "high"))
	e.expectAlerts("IDS hit on a stale-named raw IP", 1, "high")

	// A domain allow rule does not decide a raw-IP flow via a stale name:
	// the warn-mode workstation still gets a raw_ip review.
	e.send(e.dns(e.at(time.Hour), "192.0.2.47", "allowed.example.net", "203.0.113.53", 60))
	e.send(e.flow(e.at(time.Hour+30*time.Minute), "192.0.2.47", "203.0.113.53", 443, 4000))
	if r := e.review("fort", "203.0.113.53"); r == nil || r.TargetType != "raw_ip" {
		t.Fatalf("allow rule must not cover a raw-IP flow through a stale name, review %+v", r)
	}
	e.drain()

	// IoT, container and protected hosts are never lowered by the hint.
	for _, c := range []struct{ src, name, ip, sev string }{
		{"192.0.2.43", "iot.example.net", "203.0.113.54", "critical"},
		{"192.0.2.44", "pod.example.net", "203.0.113.55", "high"},
		{"192.0.2.46", "exec.example.net", "203.0.113.56", "critical"},
	} {
		// The host knows the name on that port (baseline), then uses the
		// address after the answer expired.
		e.send(e.dns(e.at(2*time.Hour), c.src, c.name, c.ip, 60))
		e.send(e.flow(e.at(2*time.Hour+10*time.Second), c.src, c.ip, 8443, 4000))
		e.drain()
		e.send(e.flow(e.at(2*time.Hour+40*time.Minute), c.src, c.ip, 8443, 4000))
		e.expectAlerts("hint on "+c.src, 1, c.sev)
	}

	// A workstation that has used the name on that port before: the hint
	// lowers raw_ip on an unusual port to medium. Without that baseline, or
	// with a large upload, it stays high.
	e.send(e.dns(e.at(4*time.Hour), "192.0.2.41", "vpn.example.net", "203.0.113.57", 60))
	e.send(e.flow(e.at(4*time.Hour+10*time.Second), "192.0.2.41", "203.0.113.57", 8443, 4000))
	e.drain()
	e.send(e.flow(e.at(4*time.Hour+40*time.Minute), "192.0.2.41", "203.0.113.57", 8443, 4000))
	e.expectAlerts("laptop hint with baseline", 0, "")
	if r := e.review("laptop", "203.0.113.57"); r == nil || evidenceOf(t, r)["dns_stale_demoted"] != true {
		t.Fatalf("hint-demoted review expected, got %+v", r)
	}
	e.send(e.dns(e.at(5*time.Hour), "192.0.2.41", "other.example.net", "203.0.113.58", 60))
	e.send(e.flow(e.at(5*time.Hour+40*time.Minute), "192.0.2.41", "203.0.113.58", 8443, 4000))
	e.expectAlerts("laptop hint without baseline", 1, "high")
	e.send(e.flow(e.at(5*time.Hour+50*time.Minute), "192.0.2.41", "203.0.113.57", 8444, 20<<20))
	e.expectAlerts("laptop large upload", 1, "high")

	// Another host's lookup is no hint.
	e.send(e.dns(e.at(6*time.Hour), "192.0.2.45", "cdn.example.net", "203.0.113.51", 60))
	e.send(e.flow(e.at(6*time.Hour+10*time.Minute), "192.0.2.44", "203.0.113.51", 443, 4000))
	got = e.expectAlerts("container to another host's resolved address", 1, "high")
	if strings.Contains(got[0].Body, "DNS hint") {
		t.Fatalf("another host's lookup must not be a hint: %q", got[0].Body)
	}

	// dns_stale_attribution_sec: 0 turns the hint off.
	zero := 0
	e2 := newAVEnv(t, st, func(c *config.ServerConfig) { c.Triage.DNSStaleAttributionSec = &zero })
	e2.epoch = "ep-av-stale-off"
	e2.send(e2.dns(e2.at(0), "192.0.2.45", "api2.example.net", "203.0.113.52", 60))
	e2.send(e2.flow(e2.at(30*time.Minute), "192.0.2.45", "203.0.113.52", 443, 4000))
	got = e2.expectAlerts("hint off", 1, "critical")
	if strings.Contains(got[0].Body, "DNS hint") {
		t.Fatalf("hint must be off: %q", got[0].Body)
	}
}

func runAVLegacy(t *testing.T, st store.Store) {
	zero := 0
	e := newAVEnv(t, st, func(c *config.ServerConfig) { c.Notifications.ReviewRealertSec = &zero })
	e.epoch = "ep-av-legacy"
	e.drain()
	// review_realert_sec: 0 keeps the fixed dedup_window_sec buckets: one
	// mail per hour for an ongoing connection.
	for h := 0; h < 3; h++ {
		e.send(e.flow(e.at(time.Duration(h)*time.Hour+time.Minute), "192.0.2.43", "198.51.100.60", 443, 4000))
	}
	got := e.expectAlerts("legacy hourly buckets", 3, "critical")
	if strings.HasPrefix(got[0].DedupKey, "review:") {
		t.Fatalf("legacy mode must keep the old dedup key, got %s", got[0].DedupKey)
	}
}
