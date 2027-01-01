package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- helpers

const invNet = "net-i"

func inventoryConfig() *config.ServerConfig {
	return &config.ServerConfig{
		TrustedOrigins: []string{"https://console.example.invalid"},
		Limits: config.LimitsConfig{
			MaxEventsPerBatch: 500, MaxDNSAnswersPerEvent: 64,
			MaxNewBaselinesPerHostHour: 100, MaxActiveReviewsPerHost: 100, DNSReconcileGraceSec: 0,
		},
		Networks: []config.NetworkConfig{{ID: invNet, Name: "Inventory LAN", LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64", "198.51.100.0/24", "2001:db8:2::/48"}}},
		StaticHosts: []config.StaticHostConfig{
			{ID: "ws-1", NetworkID: invNet, DisplayName: "Workstation", Role: "workstation", Mode: "observe", AgentAutonomy: "suggest_only",
				MAC: "02:00:5e:00:00:01", MACs: []string{"02:00:5e:00:00:02"}, IPs: []string{"192.0.2.21"}},
			{ID: "srv-1", NetworkID: invNet, DisplayName: "Protected Server", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.22"}},
			{ID: "pods-wide", NetworkID: invNet, DisplayName: "Pod pool", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only", CIDRs: []string{"198.51.100.0/24"}},
			{ID: "pods-narrow", NetworkID: invNet, DisplayName: "Batch pods", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only", CIDRs: []string{"198.51.100.128/25"}},
			{ID: "vpn", NetworkID: invNet, DisplayName: "VPN pool", Role: "vpn_client", Mode: "observe", AgentAutonomy: "suggest_only", CIDRs: []string{"2001:db8:2::/48"}},
			{ID: "edge", NetworkID: invNet, DisplayName: "Edge node", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only", IPs: []string{"198.51.100.130"}},
		},
		Agents: []config.AgentCredConfig{{ID: "gw-i", NetworkID: invNet, Name: "GW I", Role: "ingest_only", Token: "agent-i-secret"}},
		APITokens: []config.APITokenConfig{
			{ID: "tok-admin", Principal: "admin", Token: "admin-secret", NetworkIDs: []string{invNet},
				Capabilities: []string{"read", "triage", "grant_temp", "policy_admin", "mode_admin"}},
			{ID: "tok-policy", Principal: "policy", Token: "policy-secret", NetworkIDs: []string{invNet}, Capabilities: []string{"read", "policy_admin", "grant_temp"}},
			{ID: "tok-reader", Principal: "reader", Token: "reader-secret", NetworkIDs: []string{invNet}, Capabilities: []string{"read"}},
			{ID: "tok-mode", Principal: "mode", Token: "mode-secret", NetworkIDs: []string{invNet}, Capabilities: []string{"read", "mode_admin"}},
			{ID: "tok-root", Principal: "root", Token: "root-secret", NetworkIDs: []string{invNet},
				Capabilities: []string{"read", "triage", "grant_temp", "policy_admin", "mode_admin", "override_deny"}},
		},
		Policy: config.PolicyConfig{}.WithDefaults(),
	}
}

type invEnv struct {
	st   store.Store
	cfg  *config.ServerConfig
	cor  *correlator.Engine
	auth *authz.Authorizer
	svc  *policy.Service
	seq  atomic.Int64
	gw   *authz.AgentPrincipal
}

func newInvEnv(t *testing.T, st store.Store) *invEnv {
	t.Helper()
	cfg := inventoryConfig()
	// Validate needs a database section; only the static_hosts checks matter here.
	cfg.Database = config.DatabaseConfig{Driver: "sqlite", DSN: "unused"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("inventory config invalid: %v", err)
	}
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	return &invEnv{st: st, cfg: cfg, cor: cor, auth: auth, svc: policy.NewService(st, signer, cfg.Policy),
		gw: &authz.AgentPrincipal{AgentID: "gw-i", NetworkID: invNet, Name: "GW I", Role: "ingest_only"}}
}

func (e *invEnv) principal(t *testing.T, token string) *authz.Principal {
	t.Helper()
	p, err := e.auth.AuthenticateAPI(token, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *invEnv) ingest(t *testing.T, events ...protocol.TelemetryEvent) {
	t.Helper()
	for i := range events {
		if events[i].EventID == "" {
			events[i].EventID = fmt.Sprintf("ev-%d-%d", e.seq.Load(), i)
		}
		if events[i].SensorInstanceID == "" {
			events[i].SensorInstanceID = "s1"
		}
	}
	hash, err := protocol.ComputeEventsHash(events)
	if err != nil {
		t.Fatal(err)
	}
	seq := e.seq.Add(1)
	if _, err := e.cor.ProcessBatch(context.Background(), e.gw, &protocol.IngestBatch{
		SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "boot-inv", BatchSeq: seq, PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: events,
	}); err != nil {
		t.Fatalf("ProcessBatch seq %d: %v", seq, err)
	}
}

func bindingEv(at time.Time, ip, mac, hostname string, initial bool) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindHostBinding, ObservedAt: at,
		HostBinding: &protocol.HostBindingObservation{IP: ip, MAC: mac, Hostname: hostname, InitialDump: initial, State: "REACHABLE"}}
}

var flowSeq atomic.Int64

func l7Ev(at time.Time, src, sni string) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, ObservedAt: at, SensorRunID: "r1",
		SensorFlowID: fmt.Sprintf("flow-%d", flowSeq.Add(1)),
		L7:           &protocol.L7Observation{SrcIP: src, SrcPort: 40000, DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: sni}}
}

func hostsByID(t *testing.T, st store.Store) map[string]store.HostSummary {
	t.Helper()
	hs, err := st.ListHosts(context.Background(), []string{invNet}, 200)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]store.HostSummary, len(hs))
	for _, h := range hs {
		sort.Strings(h.ActiveIPs)
		out[h.ID] = h
	}
	return out
}

func resolveID(t *testing.T, st store.Store, ip string, at time.Time) string {
	t.Helper()
	h, err := st.ResolveHostAt(context.Background(), invNet, ip, at)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return h.ID
}

func baselineHosts(t *testing.T, st store.Store, target string) []string {
	t.Helper()
	bs, err := st.ListBaselines(context.Background(), store.BaselineQuery{NetworkIDs: []string{invNet}, Search: target, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, b := range bs {
		if b.Target == target {
			ids = append(ids, b.HostID)
		}
	}
	sort.Strings(ids)
	return ids
}

// ---------------------------------------------------------------- MAC aggregation + cidr_map + hostnames

func TestInventoryMACAggregationGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runInventoryAggregation(t, st) })
	}
}

func runInventoryAggregation(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newInvEnv(t, st)
	t0 := time.Now().UTC().Truncate(time.Second)
	const mac = "02:00:5e:10:00:01"
	macID := correlator.MACHostID(mac)
	if macID != "mac-02005e100001" {
		t.Fatalf("unexpected mac host id %q", macID)
	}

	// 1. Cold start: a packet from an unconfigured device arrives before any
	// neighbor/DHCP knowledge -> provisional unknown-<ip> host.
	e.ingest(t, l7Ev(t0, "192.0.2.77", "cold.example.org"))
	if got := resolveID(t, st, "192.0.2.77", t0); got != "unknown-192_0_2_77" {
		t.Fatalf("cold-start packet resolved to %q", got)
	}

	// 2. The backdated startup neighbor dump (valid_from earlier than the
	// provisional binding) must hand the address over to mac-* cleanly.
	e.ingest(t, bindingEv(t0.Add(-10*time.Minute), "192.0.2.77", strings.ToUpper(mac), "", true))
	// 3. Equal valid_from handoff: provisional binding at t1, MAC event at t1.
	t1 := t0.Add(5 * time.Second)
	e.ingest(t, l7Ev(t1, "2001:db8:1::a1", "v6-cold.example.org"))
	if got := resolveID(t, st, "2001:db8:1::a1", t1); got != "unknown-2001_db8_1__a1" {
		t.Fatalf("v6 cold-start packet resolved to %q", got)
	}
	e.ingest(t, bindingEv(t1, "2001:db8:1::a1", mac, "", false))
	// 4. Rotating IPv6 privacy addresses for the same MAC.
	e.ingest(t,
		bindingEv(t0.Add(10*time.Second), "2001:db8:1:0:1111:2222:3333:4444", mac, "", false),
		bindingEv(t0.Add(20*time.Second), "2001:db8:1:0:5555:6666:7777:8888", mac, "", false),
	)
	tLater := t0.Add(30 * time.Second)
	e.ingest(t,
		l7Ev(tLater, "192.0.2.77", "agg.example.org"),
		l7Ev(tLater, "2001:db8:1::a1", "agg.example.org"),
		l7Ev(tLater, "2001:db8:1:0:1111:2222:3333:4444", "agg.example.org"),
		l7Ev(tLater, "2001:db8:1:0:5555:6666:7777:8888", "agg.example.org"),
	)
	for _, ip := range []string{"192.0.2.77", "2001:db8:1::a1", "2001:db8:1:0:1111:2222:3333:4444", "2001:db8:1:0:5555:6666:7777:8888"} {
		if got := resolveID(t, st, ip, tLater); got != macID {
			t.Fatalf("%s resolved to %q, want %s", ip, got, macID)
		}
	}
	// Even the cold-start instant now resolves to the MAC host (provisional binding superseded).
	if got := resolveID(t, st, "192.0.2.77", t0); got != macID {
		t.Fatalf("cold-start instant resolved to %q after handoff", got)
	}
	if got := baselineHosts(t, st, "agg.example.org"); len(got) != 1 || got[0] != macID {
		t.Fatalf("agg.example.org should aggregate under one mac host, got %v", got)
	}
	hosts := hostsByID(t, st)
	mh, ok := hosts[macID]
	if !ok {
		t.Fatalf("mac host missing: %v", hosts)
	}
	if mh.DisplayName != correlator.DefaultMACHostName(mac) || mh.Role != "unknown" || mh.Mode != "observe" || mh.Protected || mh.AgentAutonomy != "suggest_only" || mh.NameSource != "auto" {
		t.Fatalf("unexpected mac host profile %+v", mh.HostRecord)
	}
	if len(mh.ActiveIPs) != 4 {
		t.Fatalf("mac host active IPs = %v, want 4", mh.ActiveIPs)
	}
	for _, id := range []string{"unknown-192_0_2_77", "unknown-2001_db8_1__a1"} {
		if u, ok := hosts[id]; !ok || len(u.ActiveIPs) != 0 {
			t.Fatalf("provisional host %s should remain (holding cold-start evidence) without active bindings: %+v", id, u)
		}
	}

	// 5. Static hosts: both MAC and MACs bind to ws-1; DHCP hostnames never
	// rename operator/config-owned hosts.
	e.ingest(t,
		bindingEv(t0, "192.0.2.31", "02:00:5e:00:00:01", "renamed-by-dhcp", false),
		bindingEv(t0, "192.0.2.32", "02-00-5E-00-00-02", "renamed-by-dhcp", false),
	)
	for _, ip := range []string{"192.0.2.31", "192.0.2.32"} {
		if got := resolveID(t, st, ip, tLater); got != "ws-1" {
			t.Fatalf("static NIC %s resolved to %q", ip, got)
		}
	}
	if h, _ := st.GetHost(ctx, invNet, "ws-1"); h.DisplayName != "Workstation" {
		t.Fatalf("static host renamed by DHCP: %q", h.DisplayName)
	}

	// 6. Unusable MACs never create hosts.
	e.ingest(t,
		bindingEv(t0, "192.0.2.90", "ff:ff:ff:ff:ff:ff", "", false),
		bindingEv(t0, "192.0.2.91", "01:00:5e:00:00:fb", "", false),
		bindingEv(t0, "192.0.2.92", "00:00:00:00:00:00", "", false),
	)
	hosts = hostsByID(t, st)
	for id := range hosts {
		if id == "mac-ffffffffffff" || id == "mac-01005e0000fb" || id == "mac-000000000000" {
			t.Fatalf("unusable MAC created host %s", id)
		}
	}

	// 7. DHCP hostname propagation for mac-* hosts.
	const mac2 = "02:00:5e:10:00:02"
	mac2ID := correlator.MACHostID(mac2)
	e.ingest(t, bindingEv(t0, "192.0.2.78", mac2, "laptop-01", false))
	if h, _ := st.GetHost(ctx, invNet, mac2ID); h == nil || h.DisplayName != "laptop-01" || h.NameSource != "dhcp" {
		t.Fatalf("new mac host should take DHCP name: %+v", h)
	}
	e.ingest(t, bindingEv(t0, "192.0.2.79", mac2, "laptop-02", false))
	if h, _ := st.GetHost(ctx, invNet, mac2ID); h.DisplayName != "laptop-02" {
		t.Fatalf("dhcp-owned name should refresh: %q", h.DisplayName)
	}
	e.ingest(t, bindingEv(t0, "192.0.2.77", mac, "phone-01", false)) // default-named host gets a name
	if h, _ := st.GetHost(ctx, invNet, macID); h.DisplayName != "phone-01" {
		t.Fatalf("default-named mac host should take DHCP name: %q", h.DisplayName)
	}
	e.ingest(t, bindingEv(t0, "192.0.2.79", mac2, "bad host!", false)) // invalid -> ignored
	if h, _ := st.GetHost(ctx, invNet, mac2ID); h.DisplayName != "laptop-02" {
		t.Fatalf("invalid hostname applied: %q", h.DisplayName)
	}
	// Operator claim/rename is never overwritten by DHCP.
	admin := e.principal(t, "admin-secret")
	name, notes := "Alice laptop", "claimed in gate test"
	if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpdateHost, NetworkID: invNet,
		Profile: &policy.HostProfileSpec{HostID: mac2ID, DisplayName: &name, Role: "workstation", Notes: &notes}}); err != nil {
		t.Fatalf("update_host: %v", err)
	}
	e.ingest(t, bindingEv(t0, "192.0.2.80", mac2, "laptop-03", false))
	if h, _ := st.GetHost(ctx, invNet, mac2ID); h.DisplayName != name || h.Role != "workstation" || h.Notes != notes || h.NameSource != "operator" {
		t.Fatalf("operator name overwritten: %+v", h)
	}
	// Posture-locked (mode_locked) hosts keep their name too.
	prot := false
	if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpSetHostMode, NetworkID: invNet,
		Host: &policy.HostPostureSpec{HostID: macID, Mode: "warn", Protected: &prot}}); err != nil {
		t.Fatal(err)
	}
	e.ingest(t, bindingEv(t0, "192.0.2.77", mac, "phone-02", false))
	if h, _ := st.GetHost(ctx, invNet, macID); h.DisplayName != "phone-01" {
		t.Fatalf("mode-locked host renamed by DHCP: %q", h.DisplayName)
	}
	// Issue #13: update_host now works on static_hosts-seeded hosts too
	// (the DB owns inventory); it is still refused for non-mode_admin tokens.
	if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpdateHost, NetworkID: invNet,
		Profile: &policy.HostProfileSpec{HostID: "ws-1", DisplayName: &name}}); err != nil {
		t.Fatalf("static-seeded host update should succeed, got %v", err)
	}
	if _, err := e.svc.Apply(ctx, e.principal(t, "policy-secret"), policy.Request{Operation: policy.OpUpdateHost, NetworkID: invNet,
		Profile: &policy.HostProfileSpec{HostID: mac2ID, DisplayName: &name}}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("update_host without mode_admin should be forbidden, got %v", err)
	}

	// 8. cidr_map: longest prefix wins, exact bindings win over cidr_map, and
	// no per-IP unknown-* hosts or bindings are created for pool addresses.
	e.ingest(t,
		l7Ev(tLater, "198.51.100.5", "pod.example.org"),
		l7Ev(tLater, "198.51.100.6", "pod.example.org"),
		l7Ev(tLater, "198.51.100.200", "batch.example.org"),
		l7Ev(tLater, "198.51.100.201", "batch.example.org"),
		l7Ev(tLater, "198.51.100.130", "edge.example.org"),
		l7Ev(tLater, "2001:db8:2:42::99", "vpn.example.org"),
		// A neighbor entry inside a cidr_map pool must not fan out into mac-* hosts.
		bindingEv(tLater, "198.51.100.7", "02:00:5e:10:00:77", "pod-xyz", false),
	)
	for target, want := range map[string]string{
		"pod.example.org": "pods-wide", "batch.example.org": "pods-narrow", "edge.example.org": "edge", "vpn.example.org": "vpn",
	} {
		if got := baselineHosts(t, st, target); len(got) != 1 || got[0] != want {
			t.Fatalf("%s attributed to %v, want %s", target, got, want)
		}
	}
	hosts = hostsByID(t, st)
	for id, h := range hosts {
		if strings.HasPrefix(id, "unknown-198_51_100") || strings.HasPrefix(id, "unknown-2001_db8_2") || id == "mac-02005e100077" {
			t.Fatalf("cidr_map address created per-IP host %s", id)
		}
		if (id == "pods-wide" || id == "pods-narrow" || id == "vpn") && len(h.ActiveIPs) != 0 {
			t.Fatalf("cidr_map host %s should have no per-IP bindings, got %v", id, h.ActiveIPs)
		}
	}
}

// ---------------------------------------------------------------- merge

func TestInventoryMergeHostGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runInventoryMerge(t, st) })
	}
}

func runInventoryMerge(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newInvEnv(t, st)
	admin := e.principal(t, "admin-secret")
	now := time.Now().UTC().Truncate(time.Second)
	src := "unknown-192_0_2_88"
	if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: src, NetworkID: invNet, DisplayName: "Observed 192.0.2.88"}); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.88", HostID: src, Source: "observed", ValidFrom: now.Add(-time.Hour)}))

	// Colliding + unique baselines.
	base := func(host, target string, first, last time.Time, hits, out, in int64, dur int, beacon float64, sources string) {
		_, err := st.UpsertBaseline(ctx, store.BaselineRecord{NetworkID: invNet, HostID: host, TargetType: "domain", Target: target, L4Proto: "tcp", DstPort: 443,
			SignalSources: sources, FirstSeen: first, LastSeen: last, HitCount: hits, BytesOutTotal: out, BytesInTotal: in, MaxFlowDurationSec: dur, BeaconScore: beacon})
		must(err)
	}
	base("ws-1", "shared.example.org", now.Add(-2*time.Hour), now.Add(-time.Hour), 5, 100, 200, 10, 0.2, "tls_sni")
	base(src, "shared.example.org", now.Add(-3*time.Hour), now.Add(-time.Minute), 7, 1000, 2000, 30, 0.7, "dns,quic_sni")
	base(src, "only-src.example.org", now.Add(-time.Hour), now, 1, 1, 1, 1, 0, "tls_sni")

	// Colliding active reviews + one unique + one already-resolved source review.
	rev := func(host, target string, reasons []string, risk int) *store.ReviewItemRecord {
		_, item, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: invNet, HostID: host, TargetType: "domain", Target: target,
			L4Proto: "tcp", DstPort: 443, TriggerReasons: reasons, Status: "needs_human", RiskScore: risk, EvidenceDigest: "d-" + host + target, EvidenceJSON: `{"k":1}`})
		must(err)
		return item
	}
	tgtRev := rev("ws-1", "shared.example.org", []string{"first_seen"}, 30)
	rev(src, "shared.example.org", []string{"no_sni"}, 75)
	rev(src, "shared.example.org", []string{"no_sni"}, 70) // occurrence_count -> 2 on source
	rev(src, "only-src.example.org", []string{"first_seen"}, 20)

	// Evidence rows.
	_, err := st.UpsertFlowSummary(ctx, store.FlowSummaryRecord{AgentID: "gw-i", SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: "mf-1", NetworkID: invNet,
		HostID: src, SrcIP: "192.0.2.88", DstIP: "203.0.113.10", L4Proto: "tcp", DstPort: 443, MatchedDomain: "shared.example.org", StartedAt: now, EndedAt: now, State: "closed"})
	must(err)
	must(st.InsertDNSObservation(ctx, store.DNSObservationRecord{AgentID: "gw-i", NetworkID: invNet, HostID: src, ClientIP: "192.0.2.88", SensorSource: "s1",
		QName: "shared.example.org", RRType: "A", ResolvedIP: "203.0.113.10", CNAMEJSON: "[]", DNSTTLSec: 300, ObservedAt: now, ExpiresAt: now.Add(5 * time.Minute)}))
	_, err = st.InsertExternalSignal(ctx, store.ExternalSignalRecord{AgentID: "gw-i", SensorInstanceID: "s1", SourceEventID: "sig-1", NetworkID: invNet, HostID: src,
		Source: "suricata", SignalType: "alert", Severity: "high", SignatureOrScenario: "test", RawSummaryJSON: "{}", ObservedAt: now})
	must(err)
	// Host-scoped permanent rule on the source follows it to the target.
	ruleRes, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpUpsertRule, NetworkID: invNet,
		Rule: &policy.RuleSpec{ScopeType: "host", ScopeID: src, Action: "allow", MatchType: "exact_domain", Pattern: "only-src.example.org", L4Proto: "tcp", DstPort: 443}})
	must(err)

	// ---- enforcement before the merge
	mergeReq := func(source, target, key string) policy.Request {
		return policy.Request{Operation: policy.OpMergeHost, NetworkID: invNet, Merge: &policy.HostMergeSpec{SourceHostID: source, TargetHostID: target}, IdempotencyKey: key, Reason: "gate"}
	}
	for _, tok := range []string{"reader-secret", "policy-secret"} {
		if _, err := e.svc.Apply(ctx, e.principal(t, tok), mergeReq(src, "ws-1", "")); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("%s merge should be forbidden, got %v", tok, err)
		}
	}
	outOfScope := mergeReq(src, "ws-1", "")
	outOfScope.NetworkID = "net-other"
	if _, err := e.svc.Apply(ctx, admin, outOfScope); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("out-of-scope merge should be forbidden, got %v", err)
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq("ws-1", "srv-1", "")); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("merging a static host should be invalid, got %v", err)
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq(src, src, "")); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("self-merge should be invalid, got %v", err)
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq(src, "nope", "")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing target should be not found, got %v", err)
	}
	protMAC := "mac-02005e1000aa"
	if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: protMAC, NetworkID: invNet}); err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpSetHostMode, NetworkID: invNet, Host: &policy.HostPostureSpec{HostID: protMAC, Protected: &yes}}); err != nil {
		var cre *policy.ConfirmationRequiredError
		if !errors.As(err, &cre) {
			t.Fatal(err)
		}
		req := policy.Request{Operation: policy.OpSetHostMode, NetworkID: invNet, Host: &policy.HostPostureSpec{HostID: protMAC, Protected: &yes}, ConfirmationToken: cre.Preview.ConfirmationToken}
		if _, err := e.svc.Apply(ctx, admin, req); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq(protMAC, "ws-1", "")); !errors.Is(err, policy.ErrProtectedMerge) {
		t.Fatalf("protected source merge should be refused, got %v", err)
	}
	// Temp grants may never move onto a protected target.
	tmpSrc := "mac-02005e1000bb"
	if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: tmpSrc, NetworkID: invNet}); err != nil {
		t.Fatal(err)
	}
	g := &policy.RuleSpec{ScopeType: "host", ScopeID: tmpSrc, Action: "allow", MatchType: "exact_domain", Pattern: "tmp.example.org", L4Proto: "tcp", DstPort: 443, TTLSec: 600}
	if _, err := e.svc.Apply(ctx, admin, policy.Request{Operation: policy.OpGrantTemp, NetworkID: invNet, Rule: g}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq(tmpSrc, "srv-1", "")); !errors.Is(err, policy.ErrProtectedHost) {
		t.Fatalf("temp grant onto protected target should be refused, got %v", err)
	}

	// ---- the merge
	res, err := e.svc.Apply(ctx, admin, mergeReq(src, "ws-1", "merge-key-1"))
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if res.Merge == nil || !res.Merge.SourceHostDelete || res.Merge.BaselinesMerged != 1 || res.Merge.BaselinesMoved != 1 ||
		res.Merge.ReviewsMerged != 1 || res.Merge.BindingsMoved != 1 || res.Merge.FlowsMoved != 1 || res.Merge.DNSMoved != 1 ||
		res.Merge.SignalsMoved != 1 || res.Merge.RulesReassigned != 1 || !res.PolicyChanged || res.AuditID == "" {
		t.Fatalf("unexpected merge result %+v merge=%+v", res, res.Merge)
	}
	// Idempotent replay returns the cached result without re-running.
	again, err := e.svc.Apply(ctx, admin, mergeReq(src, "ws-1", "merge-key-1"))
	if err != nil || !again.Replayed || again.AuditID != res.AuditID {
		t.Fatalf("idempotent replay failed: %+v err=%v", again, err)
	}
	// Source is gone; re-merging now fails cleanly.
	if _, err := st.GetHost(ctx, invNet, src); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("source host still present: %v", err)
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq(src, "ws-1", "")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second merge should be not found, got %v", err)
	}

	// Bindings.
	if got := resolveID(t, st, "192.0.2.88", now); got != "ws-1" {
		t.Fatalf("binding not reassigned: %q", got)
	}
	// Baselines aggregated.
	bs, err := st.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{invNet}, HostID: "ws-1", Limit: 50})
	must(err)
	var shared *store.BaselineRecord
	for i := range bs {
		if bs[i].Target == "shared.example.org" {
			shared = &bs[i]
		}
	}
	if shared == nil || len(bs) != 2 {
		t.Fatalf("expected shared + only-src baselines on ws-1, got %+v", bs)
	}
	if shared.HitCount != 12 || shared.BytesOutTotal != 1100 || shared.BytesInTotal != 2200 || shared.MaxFlowDurationSec != 30 ||
		shared.BeaconScore < 0.69 || !shared.FirstSeen.Equal(now.Add(-3*time.Hour)) || !shared.LastSeen.Equal(now.Add(-time.Minute)) ||
		shared.SignalSources != "dns,quic_sni,tls_sni" {
		t.Fatalf("baseline aggregation wrong: %+v", shared)
	}
	// Reviews: exactly one active review per key, folded into the target's.
	revs, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{invNet}, Limit: 50})
	must(err)
	active := map[string]int{}
	var folded, closed *store.ReviewItemRecord
	for i := range revs {
		r := &revs[i]
		if r.HostID == src {
			t.Fatalf("review still on source host: %+v", r)
		}
		if store.IsActiveReviewStatus(r.Status) {
			active[r.HostID+"|"+r.Target]++
		}
		if r.ID == tgtRev.ID {
			folded = r
		}
		if r.Target == "shared.example.org" && r.Resolution == "merged" {
			closed = r
		}
	}
	for k, n := range active {
		if n != 1 {
			t.Fatalf("partial unique index violated for %s: %d active", k, n)
		}
	}
	if folded == nil || folded.OccurrenceCount != 3 || folded.RiskScore != 75 || !contains(folded.TriggerReasons, "no_sni") ||
		!contains(folded.TriggerReasons, "first_seen") || folded.Version <= tgtRev.Version {
		t.Fatalf("target review not folded correctly: %+v", folded)
	}
	if closed == nil || closed.Status != "suppressed" || closed.HostID != "ws-1" || closed.ResolvedBy != "merge_host" {
		t.Fatalf("source duplicate review not closed as merged: %+v", closed)
	}
	if active["ws-1|only-src.example.org"] != 1 {
		t.Fatalf("unique source review not moved: %v", active)
	}
	// Evidence tables.
	flows, err := st.ListFlowTimeline(ctx, store.FlowTimelineQuery{NetworkIDs: []string{invNet}, HostID: "ws-1", Limit: 10})
	must(err)
	if len(flows) != 1 || flows[0].SensorFlowID != "mf-1" {
		t.Fatalf("flow not moved: %+v", flows)
	}
	if dns, err := st.LookupRecentDNS(ctx, invNet, "ws-1", "203.0.113.10", now, time.Hour); err != nil || len(dns) != 1 {
		t.Fatalf("dns not moved: %+v err=%v", dns, err)
	}
	if sigs, err := st.ListExternalSignalsForHost(ctx, invNet, "ws-1", 10, true); err != nil || len(sigs) != 1 {
		t.Fatalf("signal not moved: %+v err=%v", sigs, err)
	}
	rules, err := st.ListActivePolicyRules(ctx, invNet, now)
	must(err)
	for _, r := range rules {
		if r.ID == ruleRes.RuleID && r.ScopeID != "ws-1" {
			t.Fatalf("host rule not reassigned: %+v", r)
		}
	}
	// Immutable audit entry.
	audit, err := st.ListAuditLog(ctx, []string{invNet}, 50)
	must(err)
	found := false
	for _, a := range audit {
		if a.ID == res.AuditID && a.Action == policy.OpMergeHost && a.TargetRef == "host:ws-1" && strings.Contains(a.NewValueJSON, src) && a.IdempotencyKey == "merge-key-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("merge_host audit record missing: %+v", audit)
	}
	// Signed revision no longer lists the source host.
	rev2, err := st.GetLatestRevision(ctx, invNet)
	must(err)
	snap, err := e.svc.Signer().Trust().VerifyPolicySnapshot([]byte(rev2.PayloadJSON), rev2.SHA256, rev2.SignatureEd25519, rev2.MLDSA65KeyID, rev2.SignatureMLDSA65)
	must(err)
	for _, h := range snap.Content.Hosts {
		if h.ID == src {
			t.Fatal("merged source host still in signed revision")
		}
	}

	// A mac-* host can also be merged into another observed host.
	other := "mac-02005e1000cc"
	if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: other, NetworkID: invNet}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Apply(ctx, admin, mergeReq(other, tmpSrc, "")); err != nil {
		t.Fatalf("mac->mac merge: %v", err)
	}
}

// ---------------------------------------------------------------- orphan GC

func TestInventoryOrphanGCGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runInventoryOrphanGC(t, st) })
	}
}

func runInventoryOrphanGC(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	old := now.AddDate(0, 0, -30)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mk := func(id string, updated time.Time) {
		t.Helper()
		_, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: invNet, CreatedAt: updated, UpdatedAt: updated})
		must(err)
	}
	// Deleted: old, unreferenced, no bindings / only closed bindings.
	mk("unknown-gc-bare", old)
	mk("unknown-gc-closed", old)
	closedTo := old.Add(time.Hour)
	must(st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.201", HostID: "unknown-gc-closed", ValidFrom: old, ValidTo: &closedTo}))
	// Kept: each holds exactly one kind of reference.
	keep := []string{"unknown-keep-active", "unknown-keep-baseline", "unknown-keep-flow", "unknown-keep-review",
		"unknown-keep-signal", "unknown-keep-dns", "unknown-keep-rule", "unknown-keep-recent", "mac-02005e0000ee"}
	for _, id := range keep {
		if id == "unknown-keep-recent" {
			mk(id, now)
		} else {
			mk(id, old)
		}
	}
	must(st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.202", HostID: "unknown-keep-active", ValidFrom: old}))
	_, err := st.UpsertBaseline(ctx, store.BaselineRecord{NetworkID: invNet, HostID: "unknown-keep-baseline", TargetType: "domain", Target: "b.example.org",
		L4Proto: "tcp", DstPort: 443, FirstSeen: old, LastSeen: old})
	must(err)
	_, err = st.UpsertFlowSummary(ctx, store.FlowSummaryRecord{AgentID: "gw-i", SensorInstanceID: "s1", SensorFlowID: "gc-f", NetworkID: invNet, HostID: "unknown-keep-flow",
		SrcIP: "192.0.2.203", DstIP: "203.0.113.1", L4Proto: "tcp", DstPort: 443, StartedAt: now, EndedAt: now, State: "closed"})
	must(err)
	_, _, err = st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: invNet, HostID: "unknown-keep-review", TargetType: "domain", Target: "r.example.org",
		L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, RiskScore: 10})
	must(err)
	_, err = st.InsertExternalSignal(ctx, store.ExternalSignalRecord{AgentID: "gw-i", SensorInstanceID: "s1", SourceEventID: "gc-s", NetworkID: invNet, HostID: "unknown-keep-signal",
		Source: "suricata", SignalType: "alert", Severity: "info", SignatureOrScenario: "x", RawSummaryJSON: "{}", ObservedAt: now})
	must(err)
	must(st.InsertDNSObservation(ctx, store.DNSObservationRecord{AgentID: "gw-i", NetworkID: invNet, HostID: "unknown-keep-dns", ClientIP: "192.0.2.204", SensorSource: "s1",
		QName: "d.example.org", CNAMEJSON: "[]", ObservedAt: now, ExpiresAt: now}))
	revoked := old.Add(time.Minute)
	must(st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.InsertRule(ctx, store.PolicyRuleRecord{ID: store.NewID(), NetworkID: invNet, ScopeType: "host", ScopeID: "unknown-keep-rule", Action: "deny",
			MatchType: "exact_domain", Pattern: "x.example.org", L4Proto: "tcp", DstPort: 443, CreatedBy: "gate", Enabled: true, CreatedAt: old, RevokedAt: &revoked, Kind: "permanent"})
	}))

	stats, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, now)
	must(err)
	if stats.OrphanHostsDeleted != 2 || stats.TotalDeleted() < 2 {
		t.Fatalf("orphan GC deleted %d (stats %+v), want 2", stats.OrphanHostsDeleted, stats)
	}
	for _, id := range []string{"unknown-gc-bare", "unknown-gc-closed"} {
		if _, err := st.GetHost(ctx, invNet, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s should be garbage-collected, got %v", id, err)
		}
	}
	for _, id := range keep {
		if _, err := st.GetHost(ctx, invNet, id); err != nil {
			t.Fatalf("%s must be preserved: %v", id, err)
		}
	}
	// Closed binding of the collected host is gone (cascade); a fresh claim works.
	must(st.BindHostAddress(ctx, store.AddressBinding{NetworkID: invNet, IP: "192.0.2.202", HostID: "unknown-keep-active", ValidFrom: old}))
	again, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, now)
	must(err)
	if again.OrphanHostsDeleted != 0 {
		t.Fatalf("second prune deleted %d more hosts", again.OrphanHostsDeleted)
	}
}

// ---------------------------------------------------------------- HTTP + MCP surface

func TestInventoryHTTPAndMCPGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			e := newInvEnv(t, st)
			mcpSrv := mcp.NewServer(st, e.auth, e.cfg.TrustedOrigins).WithPolicy(e.svc)
			srv := httptest.NewServer(api.NewServer(e.cfg, st, e.auth, e.cor, mcpSrv).WithPolicy(e.svc).Handler())
			defer srv.Close()
			post := func(token, path string, body any) (int, map[string]any) {
				b, _ := json.Marshal(body)
				req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(b))
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				var out map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&out)
				return resp.StatusCode, out
			}
			for _, id := range []string{"unknown-192_0_2_150", "mac-02005e100150", "mac-02005e100151"} {
				if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: invNet}); err != nil {
					t.Fatal(err)
				}
			}
			mergePath := "/api/v1/hosts/" + invNet + "/unknown-192_0_2_150/merge"
			if code, _ := post("reader-secret", mergePath, map[string]any{"target_host_id": "ws-1"}); code != http.StatusForbidden {
				t.Fatalf("reader merge: want 403, got %d", code)
			}
			if code, body := post("admin-secret", "/api/v1/hosts/"+invNet+"/ws-1/merge", map[string]any{"target_host_id": "srv-1"}); code != http.StatusBadRequest {
				t.Fatalf("static source merge: want 400, got %d %v", code, body)
			}
			code, body := post("admin-secret", mergePath, map[string]any{"target_host_id": "ws-1", "reason": "http gate"})
			if code != http.StatusOK || body["operation"] != policy.OpMergeHost || body["host_id"] != "ws-1" {
				t.Fatalf("merge via HTTP: %d %v", code, body)
			}
			code, body = post("admin-secret", "/api/v1/hosts/"+invNet+"/mac-02005e100150/profile", map[string]any{"display_name": "Printer", "role": "iot"})
			if code != http.StatusOK {
				t.Fatalf("profile via HTTP: %d %v", code, body)
			}
			if h, _ := st.GetHost(ctx, invNet, "mac-02005e100150"); h.DisplayName != "Printer" || h.Role != "iot" {
				t.Fatalf("profile not applied: %+v", h)
			}
			// MCP: tools are capability-gated and merge works end to end.
			list := callMCPRaw(t, srv.URL+"/mcp", "reader-secret", "tools/list", map[string]any{})
			if b, _ := json.Marshal(list); strings.Contains(string(b), `"name":"merge_host"`) {
				t.Fatal("merge_host advertised to read-only token")
			}
			list = callMCPRaw(t, srv.URL+"/mcp", "admin-secret", "tools/list", map[string]any{})
			if b, _ := json.Marshal(list); !strings.Contains(string(b), "merge_host") || !strings.Contains(string(b), "update_host") {
				t.Fatal("merge_host/update_host not advertised to mode_admin token")
			}
			out := callMCPTool(t, srv.URL+"/mcp", "admin-secret", "merge_host", map[string]any{
				"network_id": invNet, "source_host_id": "mac-02005e100151", "target_host_id": "mac-02005e100150", "reason": "mcp gate"})
			if !strings.Contains(out, "source_host_deleted") {
				t.Fatalf("unexpected merge_host result %s", out)
			}
			if _, err := st.GetHost(ctx, invNet, "mac-02005e100151"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("mcp merge source still present: %v", err)
			}
			denied := callMCPRaw(t, srv.URL+"/mcp", "policy-secret", "tools/call", map[string]any{"name": "merge_host",
				"arguments": map[string]any{"network_id": invNet, "source_host_id": "mac-02005e100150", "target_host_id": "ws-1"}})
			if denied["error"] == nil {
				t.Fatalf("merge_host without mode_admin should fail: %v", denied)
			}
		})
	}
}
