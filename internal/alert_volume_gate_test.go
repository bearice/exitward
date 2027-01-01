package integration_test

// Alert-volume gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN): the three
// noise controls that cut review mail on a home network, and the alerts
// they must never swallow.
//
//   - triage.dns_stale_attribution_sec: a flow to an address the same host
//     resolved shortly before (TTL expired) is a domain observation, not raw_ip.
//   - triage.raw_ip_demote_roles: raw-IP-only findings on mobile/workstation
//     hosts are medium (below min_severity high), except protected hosts and
//     large uploads.
//   - notifications.review_realert_sec: one alert per review, severity and
//     strong signal per window instead of one per hour.
//
// Must still alert: a first IDS hit, a new IDS SID on the same review, large
// uploads, protected hosts, IoT to a new address, containers and servers to
// a new raw IP, and every first critical.

import (
	"context"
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
	}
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

	// Ordinary phone/laptop raw_ip: reviewed (medium, risk 60) but not mailed.
	e.send(e.flow(e.at(0), "192.0.2.40", "203.0.113.10", 443, 4000), e.flow(e.at(0), "192.0.2.41", "203.0.113.11", 8080, 4000))
	e.expectAlerts("phone/laptop raw_ip", 0, "")
	if r := e.review("phone", "203.0.113.10"); r == nil || r.RiskScore != 60 {
		t.Fatalf("phone raw_ip review must exist with demoted risk 60: %+v", r)
	}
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
	e := newAVEnv(t, st, nil)
	e.epoch = "ep-av-stale"
	e.drain()

	// The server (raw_ip would be critical) resolves a name with TTL 60 and
	// keeps using the address 30 minutes later: a domain observation.
	e.send(e.dns(e.at(0), "192.0.2.45", "api.example.net", "203.0.113.50", 60))
	e.send(e.flow(e.at(30*time.Minute), "192.0.2.45", "203.0.113.50", 443, 4000))
	e.expectAlerts("server flow to a name resolved 30m ago", 0, "")
	if r := e.review("nas", "203.0.113.50"); r != nil {
		t.Fatalf("stale DNS answer must attribute the flow, got raw_ip review %+v", r)
	}
	bl, err := st.ListBaselines(context.Background(), store.BaselineQuery{NetworkIDs: []string{avNet}, HostID: "nas", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range bl {
		if b.Target == "api.example.net" && strings.Contains(b.SignalSources, "dns_stale") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected api.example.net baseline from dns_stale, got %+v", bl)
	}

	// Beyond the window (default 2h) the address is raw again: critical for a server.
	e.send(e.flow(e.at(3*time.Hour), "192.0.2.45", "203.0.113.50", 443, 4000))
	e.expectAlerts("server flow 3h after the lookup", 1, "critical")

	// Another host's lookup never attributes: the container's raw_ip to the
	// address the server resolved still alerts.
	e.send(e.dns(e.at(4*time.Hour), "192.0.2.45", "cdn.example.net", "203.0.113.51", 60))
	e.send(e.flow(e.at(4*time.Hour+10*time.Minute), "192.0.2.44", "203.0.113.51", 443, 4000))
	e.expectAlerts("container to another host's resolved address", 1, "high")

	// dns_stale_attribution_sec: 0 restores strict TTL matching.
	zero := 0
	e2 := newAVEnv(t, st, func(c *config.ServerConfig) { c.Triage.DNSStaleAttributionSec = &zero })
	e2.epoch = "ep-av-stale-off"
	e2.send(e2.dns(e2.at(0), "192.0.2.45", "api2.example.net", "203.0.113.52", 60))
	e2.send(e2.flow(e2.at(30*time.Minute), "192.0.2.45", "203.0.113.52", 443, 4000))
	e2.expectAlerts("strict TTL: stale answer ignored", 1, "critical")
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
