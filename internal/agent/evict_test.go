package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/conntrack"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

type fakeDeleter struct {
	mu      sync.Mutex
	deleted []conntrack.Tuple
	errFor  map[conntrack.Tuple]error
	block   chan struct{}
	calls   atomic.Int64
}

func (d *fakeDeleter) DeleteFlow(ctx context.Context, t conntrack.Tuple) error {
	d.calls.Add(1)
	if d.block != nil {
		select {
		case <-d.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.errFor[t]; err != nil {
		return err
	}
	d.deleted = append(d.deleted, t)
	return nil
}

func (d *fakeDeleter) got() []conntrack.Tuple {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]conntrack.Tuple(nil), d.deleted...)
}

type fakeConns struct{ calls, evict atomic.Int64 }

func (f *fakeConns) EvictDisallowed(time.Time) int { f.calls.Add(1); return int(f.evict.Load()) }

type evictFixture struct {
	t     *testing.T
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	clock atomic.Pointer[time.Time]
	start time.Time
}

func newEvictFixture(t *testing.T) *evictFixture {
	f := &evictFixture{t: t, start: time.Now().UTC().Truncate(time.Second)}
	f.pub, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	f.set(f.start)
	return f
}

func (f *evictFixture) set(t time.Time) { f.clock.Store(&t) }
func (f *evictFixture) now() time.Time  { return *f.clock.Load() }

func (f *evictFixture) env(rev int64, hosts []protocol.PolicyHost, rules ...protocol.PolicyRule) protocol.AgentPolicyEnvelope {
	f.t.Helper()
	issued := f.start.Add(time.Duration(rev) * time.Second)
	if rules == nil {
		rules = []protocol.PolicyRule{}
	}
	denies := []protocol.PolicyMandatoryDeny{}
	for _, r := range rules {
		if r.Action == "deny" {
			denies = append(denies, protocol.PolicyMandatoryDeny{RuleID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, MatchType: r.MatchType,
				Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, ExpiresAt: r.ExpiresAt})
		}
	}
	sort.Slice(denies, func(i, j int) bool { return denies[i].RuleID < denies[j].RuleID })
	return testPolicyEnvelope(f.t, f.priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-ev", NetworkID: "net-ev",
		PolicyRevision: rev, PolicyRevisionSHA256: "rev-" + string(rune('0'+rev)), StateVersion: rev, IssuedAt: issued.Format(time.RFC3339Nano),
		ValidUntil: issued.Add(24 * time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(f.pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: hosts,
			AddressBindings: []protocol.PolicyAddressBinding{{HostID: "ws-1", IP: "192.0.2.10", Source: "static"}, {HostID: "obs-1", IP: "192.0.2.20", Source: "static"}},
			CIDRBindings:    []protocol.PolicyCIDRBinding{}, Rules: rules, MandatoryDenies: denies}})
}

func prule(id, scope, scopeID, action, match, pattern, proto string) protocol.PolicyRule {
	return protocol.PolicyRule{ID: id, ScopeType: scope, ScopeID: scopeID, Action: action, MatchType: match, Pattern: pattern, L4Proto: proto, Kind: "manual"}
}

func ctFlow(typ conntrack.MsgType, proto uint8, src, dst string) conntrack.Flow {
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	orig := conntrack.Tuple{Proto: proto, Src: s.Addr(), Dst: d.Addr(), SrcPort: s.Port(), DstPort: d.Port()}
	reply := conntrack.Tuple{Proto: proto, Src: d.Addr(), Dst: s.Addr(), SrcPort: d.Port(), DstPort: s.Port()}
	return conntrack.Flow{Type: typ, Family: 2, Orig: orig, Reply: reply}
}

func TestFlowEvictorTransitions(t *testing.T) {
	f := newEvictFixture(t)
	ws := protocol.PolicyHost{ID: "ws-1", Role: "workstation", Mode: "enforce_whitelist"}
	obs := protocol.PolicyHost{ID: "obs-1", Role: "workstation", Mode: "observe"}
	hosts := []protocol.PolicyHost{ws, obs}
	allowCIDR := prule("r-allow", "host", "ws-1", "allow", "ip_cidr", "203.0.113.0/24", "any")
	grant := prule("r-grant", "host", "ws-1", "allow", "ip_cidr", "198.51.100.0/24", "udp")
	grant.ExpiresAt = f.start.Add(10 * time.Minute).Format(time.RFC3339Nano)

	table := NewFlowTable(16)
	table.now = f.now
	del := &fakeDeleter{errFor: map[conntrack.Tuple]error{}}
	conns := &fakeConns{}
	ev, err := NewFlowEvictor(EvictorOptions{PublicKey: f.pub, MaxClockSkew: time.Minute, Deleter: del, Table: table,
		Conns: []ConnEvicter{conns}, ProxiedPorts: ProxiedPortsFor(true, true), Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	fAllowed := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:40001", "203.0.113.5:8443")
	fGrant := ctFlow(conntrack.MsgNew, conntrack.ProtoUDP, "192.0.2.10:40002", "198.51.100.9:3478")
	fProxied := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:40003", "198.51.100.10:443")
	fObs := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.20:40004", "198.51.100.7:22")
	fUnknown := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.99:40005", "198.51.100.7:22")
	fGone := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.20:40006", "198.51.100.8:22")
	for _, fl := range []conntrack.Flow{fAllowed, fGrant, fProxied, fObs, fUnknown, fGone} {
		table.Observe(fl)
	}
	destroy := fGone
	destroy.Type = conntrack.MsgDestroy
	table.Observe(destroy)
	if table.Len() != 5 {
		t.Fatalf("table len %d", table.Len())
	}

	env1 := f.env(1, hosts, allowCIDR, grant)
	f.set(f.start.Add(2 * time.Second))
	if n, err := ev.RunOnce(ctx, env1); err != nil || n != 0 || len(del.got()) != 0 || conns.calls.Load() != 1 {
		t.Fatalf("gen1 must evict nothing: n=%d err=%v %v", n, err, del.got())
	}

	// Temporary grant expires: evicted on the next tick without a new bundle.
	f.set(f.start.Add(11 * time.Minute))
	if n, err := ev.RunOnce(ctx, env1); err != nil || n != 1 || len(del.got()) != 1 || del.got()[0] != fGrant.Orig {
		t.Fatalf("expired grant: n=%d err=%v %v", n, err, del.got())
	}

	// A new global deny hits the observe host's flow; the allow is revoked
	// for the whitelist host; the proxied :443 tuple stays with the proxy.
	env2 := f.env(2, hosts, prule("r-deny", "global", "", "deny", "ip_cidr", "198.51.100.7/32", "any"))
	n, err := ev.RunOnce(ctx, env2)
	got := del.got()
	if err != nil || n != 2 || len(got) != 3 {
		t.Fatalf("gen2: n=%d err=%v %v", n, err, got)
	}
	gotSet := map[conntrack.Tuple]bool{got[1]: true, got[2]: true}
	if !gotSet[fAllowed.Orig] || !gotSet[fObs.Orig] || gotSet[fProxied.Orig] || gotSet[fUnknown.Orig] {
		t.Fatalf("gen2 evicted wrong tuples %v", got)
	}
	if table.Len() != 2 { // proxied + unknown-source remain
		t.Fatalf("table after eviction %d", table.Len())
	}
	// A flow first seen after the deny was already in force is not a
	// transition (the ruleset admitted it some other way): left alone.
	late := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.20:40007", "198.51.100.7:22")
	table.Observe(late)
	if n, _ := ev.RunOnce(ctx, env2); n != 0 {
		t.Fatalf("late flow must not be evicted: %d", n)
	}
	if fl, cn, nf, errs := ev.Counters(); fl != 3 || cn != 0 || nf != 0 || errs != 0 {
		t.Fatalf("counters %d %d %d %d", fl, cn, nf, errs)
	}
	if a := ev.Adapter(); a.Name != EvictorAdapterName || a.Status != "ok" || a.EventsRead != 3 {
		t.Fatalf("adapter %+v", a)
	}

	// Rollback to an older generation is refused.
	if _, err := ev.RunOnce(ctx, env1); err == nil {
		t.Fatal("rollback must fail")
	}
}

func TestFlowEvictorHostModeChangeErrorsAndBounds(t *testing.T) {
	f := newEvictFixture(t)
	obs := protocol.PolicyHost{ID: "obs-1", Role: "workstation", Mode: "observe"}
	ws := protocol.PolicyHost{ID: "ws-1", Role: "workstation", Mode: "observe"}
	table := NewFlowTable(4)
	table.now = f.now
	del := &fakeDeleter{errFor: map[conntrack.Tuple]error{}}
	ev, err := NewFlowEvictor(EvictorOptions{PublicKey: f.pub, MaxClockSkew: time.Minute, Deleter: del, Table: table, MaxPerRun: 1, Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:1001", "203.0.113.1:25")
	b := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:1002", "203.0.113.2:25")
	c := ctFlow(conntrack.MsgNew, conntrack.ProtoUDP, "192.0.2.10:1003", "203.0.113.3:53")
	for _, fl := range []conntrack.Flow{a, b, c} {
		table.Observe(fl)
	}
	del.errFor[c.Orig] = errors.New("netlink busy")
	f.set(f.start.Add(2 * time.Second))
	if n, _ := ev.RunOnce(ctx, f.env(1, []protocol.PolicyHost{ws, obs})); n != 0 {
		t.Fatal("observe host must not be evicted")
	}
	// The host moves into enforce_whitelist with no allow: all three are
	// now denied, but at most one delete happens per run.
	ws.Mode = "enforce_whitelist"
	env2 := f.env(2, []protocol.PolicyHost{ws, obs})
	total := 0
	for i := 0; i < 6; i++ {
		n, _ := ev.RunOnce(ctx, env2)
		if n > 1 {
			t.Fatalf("run %d exceeded max_per_run: %d", i, n)
		}
		total += n
	}
	if total != 2 {
		t.Fatalf("evicted %d", total)
	}
	_, _, _, errs := ev.Counters()
	if errs != maxDeleteAttempts {
		t.Fatalf("failing tuple must be retried exactly %d times, got %d", maxDeleteAttempts, errs)
	}
	if ad := ev.Adapter(); ad.Status != "degraded" || ad.Drops != maxDeleteAttempts {
		t.Fatalf("adapter %+v", ad)
	}
	// ENOENT: already gone, counted separately and dropped from the table.
	d := ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:1004", "203.0.113.4:25")
	ws.Mode = "observe"
	env3 := f.env(3, []protocol.PolicyHost{ws, obs})
	table.Observe(d)
	f.set(f.start.Add(5 * time.Second))
	ev.RunOnce(ctx, env3)
	del.errFor[d.Orig] = conntrack.ErrNotFound
	ws.Mode = "enforce_whitelist"
	ev.RunOnce(ctx, f.env(4, []protocol.PolicyHost{ws, obs}))
	if _, _, nf, _ := ev.Counters(); nf != 1 {
		t.Fatalf("not-found counter %d", nf)
	}
	// Table overflow is bounded and counted.
	for i := 0; i < 10; i++ {
		table.Observe(ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:2000", netip.AddrPortFrom(netip.MustParseAddr("203.0.113.50"), uint16(3000+i)).String()))
	}
	if table.Len() > 4 || table.Overflow() == 0 {
		t.Fatalf("table not bounded: len %d overflow %d", table.Len(), table.Overflow())
	}
}

func TestFlowEvictorApplyIsNonBlocking(t *testing.T) {
	f := newEvictFixture(t)
	ws := protocol.PolicyHost{ID: "ws-1", Role: "workstation", Mode: "observe"}
	table := NewFlowTable(8)
	table.now = f.now
	del := &fakeDeleter{block: make(chan struct{})}
	ev, _ := NewFlowEvictor(EvictorOptions{PublicKey: f.pub, MaxClockSkew: time.Minute, Deleter: del, Table: table, Now: f.now, OpTimeout: 5 * time.Second})
	table.Observe(ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:1001", "203.0.113.1:25"))
	f.set(f.start.Add(2 * time.Second))
	ctx := context.Background()
	if _, err := ev.RunOnce(ctx, f.env(1, []protocol.PolicyHost{ws})); err != nil {
		t.Fatal(err)
	}
	ws.Mode = "enforce_whitelist"
	env2 := f.env(2, []protocol.PolicyHost{ws})
	start := time.Now()
	ev.Apply(ctx, env2)
	ev.Apply(ctx, env2) // in flight: skipped
	if time.Since(start) > time.Second {
		t.Fatal("Apply must not block on the kernel")
	}
	deadline := time.Now().Add(2 * time.Second)
	for del.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if ev.skipped.Load() != 1 {
		t.Fatalf("second Apply must be skipped, got %d", ev.skipped.Load())
	}
	close(del.block)
	deadline = time.Now().Add(2 * time.Second)
	for ev.running.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if fl, _, _, _ := ev.Counters(); fl != 1 {
		t.Fatalf("evicted %d", fl)
	}
}

func TestEvictorConfigAndWatcherHook(t *testing.T) {
	if _, err := NewFlowEvictor(EvictorOptions{}); err == nil {
		t.Fatal("key required")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewFlowEvictor(EvictorOptions{PublicKey: pub, Table: NewFlowTable(1)}); err == nil {
		t.Fatal("table without deleter must fail")
	}
	cfg := config.EnforcementConfig{EvictOnPolicyChange: true}
	cfg.ApplyDefaults()
	if err := cfg.Validate(true); err == nil {
		t.Fatal("evict without enforcement must fail")
	}
	// The conntrack watcher feeds the table for egress flows only, even
	// when NEW summaries are not emitted.
	table := NewFlowTable(8)
	w, err := conntrack.NewWatcher(conntrack.Config{LocalCIDRs: []string{"192.0.2.0/24"}, Observer: table.Observe})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w.Ingest([]conntrack.Flow{
		ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:1001", "203.0.113.1:25"),
		ctFlow(conntrack.MsgNew, conntrack.ProtoTCP, "192.0.2.10:1002", "192.0.2.1:25"), // east-west: ignored
	}, now)
	if table.Len() != 1 || w.Pending() != 0 {
		t.Fatalf("observer len %d pending %d", table.Len(), w.Pending())
	}
	w.Ingest([]conntrack.Flow{ctFlow(conntrack.MsgDestroy, conntrack.ProtoTCP, "192.0.2.10:1001", "203.0.113.1:25")}, now)
	if table.Len() != 0 || w.Pending() != 1 {
		t.Fatalf("destroy: len %d pending %d", table.Len(), w.Pending())
	}
}
