package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bearice/exitward/internal/adapters/conntrack"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/proxy"
)

// Phase 3D active flow eviction (enforcement.evict_on_policy_change).
//
// The nft-helper ruleset only decides NEW connections: an established flow
// keeps its conntrack entry after a grant expires or a deny activates. The
// FlowEvictor closes that gap after every successfully applied generation
// (and on every reconcile tick, so grant expiry is caught without a new
// bundle): it re-evaluates every tracked egress tuple and every established
// proxy connection, and cuts those that moved from allowed to denied.

// EvictorAdapterName is the AgentHealth adapter for eviction counters.
const EvictorAdapterName = "flow_evictor"

// maxDeleteAttempts bounds retries of a tuple whose delete keeps failing.
const maxDeleteAttempts = 3

// ConnEvicter closes established proxy connections a newer generation no
// longer allows (implemented by TLSProxy and proxy.Server).
type ConnEvicter interface {
	EvictDisallowed(now time.Time) int
}

type trackedFlow struct {
	orig      conntrack.Tuple
	src, dst  netip.Addr
	dport     uint16
	proto     string
	firstSeen time.Time
	evaluated bool
	allowed   bool
	attempts  int
}

// FlowTable is a bounded table of active egress conntrack flows keyed by
// their original tuple, fed by conntrack.Config.Observer (NEW adds,
// DESTROY removes). Overflow drops the new flow and is counted.
type FlowTable struct {
	max int
	now func() time.Time

	mu       sync.Mutex
	flows    map[conntrack.Tuple]*trackedFlow
	overflow int64
}

// NewFlowTable returns a table holding at most max flows.
func NewFlowTable(max int) *FlowTable {
	if max <= 0 {
		max = 65536
	}
	return &FlowTable{max: max, now: func() time.Time { return time.Now().UTC() }, flows: map[conntrack.Tuple]*trackedFlow{}}
}

// Observe is a conntrack.Config.Observer. It never blocks on I/O.
func (t *FlowTable) Observe(f conntrack.Flow) {
	key := f.Orig
	key.Src, key.Dst = key.Src.Unmap(), key.Dst.Unmap()
	if !key.Valid() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch f.Type {
	case conntrack.MsgDestroy:
		delete(t.flows, key)
	case conntrack.MsgNew:
		if _, ok := t.flows[key]; ok {
			return
		}
		if len(t.flows) >= t.max {
			t.overflow++
			return
		}
		dst, dport := f.PostNATDestination()
		src, _ := f.PreNATSource()
		t.flows[key] = &trackedFlow{orig: key, src: src.Unmap(), dst: dst.Unmap(), dport: dport,
			proto: conntrack.ProtoName(key.Proto), firstSeen: t.now()}
	}
}

// Len is the number of tracked flows.
func (t *FlowTable) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

// Overflow counts flows not tracked because the table was full.
func (t *FlowTable) Overflow() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.overflow
}

// EvictorOptions configures a FlowEvictor.
type EvictorOptions struct {
	// Trust is the pinned policy trust; PublicKey is the legacy
	// Ed25519-only shorthand.
	Trust        *protocol.PolicyTrust
	PublicKey    ed25519.PublicKey
	MaxClockSkew time.Duration
	// Deleter / Table enable conntrack eviction (nil: proxy connections only).
	Deleter conntrack.Deleter
	Table   *FlowTable
	// Conns are proxy servers whose established connections are re-checked.
	Conns []ConnEvicter
	// ProxiedPorts are TCP destination ports the TLS / HTTP proxies
	// intercept for enforce_whitelist hosts. Those tuples are governed (and
	// evicted) by the proxy itself, never by a bare-tuple L3 verdict.
	ProxiedPorts []uint16
	// MaxPerRun bounds conntrack deletions per run (default 256).
	MaxPerRun int
	// OpTimeout bounds each DeleteFlow call (default 1s).
	OpTimeout time.Duration
	Now       func() time.Time
	Logger    *slog.Logger
}

// FlowEvictor re-evaluates tracked flows against the applied generation.
type FlowEvictor struct {
	opts    EvictorOptions
	proxied map[uint16]bool
	running atomic.Bool

	mu        sync.Mutex
	polSHA    string
	pol       *proxy.Policy
	prevPol   *proxy.Policy
	polAt     time.Time // when the current generation was first applied here
	lastError string

	flowsEvicted atomic.Int64
	connsEvicted atomic.Int64
	notFound     atomic.Int64
	errorsTotal  atomic.Int64
	skipped      atomic.Int64
	runs         atomic.Int64
}

// NewFlowEvictor validates opts.
func NewFlowEvictor(opts EvictorOptions) (*FlowEvictor, error) {
	trust, err := protocol.ResolveTrust(opts.Trust, opts.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("evictor: %w", err)
	}
	opts.Trust = trust
	if (opts.Deleter == nil) != (opts.Table == nil) {
		return nil, errors.New("evictor: conntrack deleter and flow table go together")
	}
	if opts.MaxPerRun <= 0 {
		opts.MaxPerRun = 256
	}
	if opts.OpTimeout <= 0 {
		opts.OpTimeout = time.Second
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	e := &FlowEvictor{opts: opts, proxied: map[uint16]bool{}}
	for _, p := range opts.ProxiedPorts {
		e.proxied[p] = true
	}
	return e, nil
}

// Apply starts one eviction run for env in the background and returns
// immediately. A run already in flight makes this call a counted no-op, so
// a slow kernel never stalls the generation reconcile loop.
func (e *FlowEvictor) Apply(ctx context.Context, env protocol.AgentPolicyEnvelope) {
	if !e.running.CompareAndSwap(false, true) {
		e.skipped.Add(1)
		return
	}
	go func() {
		defer e.running.Store(false)
		if _, err := e.RunOnce(ctx, env); err != nil && e.opts.Logger != nil && ctx.Err() == nil {
			e.opts.Logger.Warn("flow eviction run failed", "err", err)
		}
	}()
}

// policyFor verifies env with the pinned key (independently of the policy
// syncer) and returns the compiled generation, cached by digest.
func (e *FlowEvictor) policyFor(env protocol.AgentPolicyEnvelope, now time.Time) (*proxy.Policy, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pol != nil && e.polSHA == env.SHA256 {
		return e.pol, nil
	}
	b, err := e.opts.Trust.VerifyAgentPolicyEnvelope(env, now, e.opts.MaxClockSkew)
	if err != nil {
		return nil, err
	}
	p, err := proxy.CompilePolicy(b, env.SHA256)
	if err != nil {
		return nil, err
	}
	if e.pol != nil && p.Revision < e.pol.Revision {
		return nil, errors.New("evictor: policy rollback rejected")
	}
	e.prevPol, e.pol, e.polSHA, e.polAt = e.pol, p, env.SHA256, now
	return p, nil
}

func (e *FlowEvictor) setErr(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil {
		e.lastError = ""
	} else {
		e.lastError = err.Error()
	}
}

// verdict is the bare-tuple decision for f under pol at t: true = allowed.
// ok is false when the tuple is out of scope (unknown or ambiguous source,
// or a proxied port of an enforce_whitelist host).
func (e *FlowEvictor) verdict(pol *proxy.Policy, f *trackedFlow, t time.Time) (allowed, ok bool) {
	if pol == nil || !t.Before(pol.ValidUntil) {
		return false, false
	}
	host, found := pol.ResolveHost(f.src)
	if !found {
		return false, false
	}
	if host.Mode == "enforce_whitelist" && f.proto == "tcp" && e.proxied[f.dport] {
		return false, false
	}
	return pol.EvaluateL3(host, f.dst, f.proto, int(f.dport), t).Verdict == proxy.VerdictAllow, true
}

// RunOnce performs one synchronous eviction run and returns the number of
// conntrack flows plus proxy connections evicted.
func (e *FlowEvictor) RunOnce(ctx context.Context, env protocol.AgentPolicyEnvelope) (int, error) {
	e.runs.Add(1)
	now := e.opts.Now()
	pol, err := e.policyFor(env, now)
	if err != nil {
		e.errorsTotal.Add(1)
		e.setErr(err)
		return 0, err
	}
	total := 0
	for _, c := range e.opts.Conns {
		n := c.EvictDisallowed(now)
		e.connsEvicted.Add(int64(n))
		total += n
	}
	if e.opts.Table == nil {
		e.setErr(nil)
		return total, nil
	}

	e.mu.Lock()
	prev, polAt := e.prevPol, e.polAt
	e.mu.Unlock()
	var victims []*trackedFlow
	t := e.opts.Table
	t.mu.Lock()
	for _, f := range t.flows {
		if f.attempts >= maxDeleteAttempts {
			continue // gave up on this tuple; it leaves the table on DESTROY
		}
		if !f.evaluated {
			// Baseline: what admitted the flow (the generation in force when
			// it was first seen, at that time). A flow first evaluated under
			// the new generation would otherwise never look "newly denied".
			base := pol
			if prev != nil && f.firstSeen.Before(polAt) {
				base = prev
			}
			allowed, ok := e.verdict(base, f, f.firstSeen)
			if !ok {
				allowed, ok = e.verdict(pol, f, f.firstSeen)
			}
			f.evaluated, f.allowed = true, ok && allowed
		}
		allowed, ok := e.verdict(pol, f, now)
		if !ok {
			continue
		}
		if f.allowed && !allowed {
			victims = append(victims, f)
			continue
		}
		f.allowed = allowed
	}
	t.mu.Unlock()

	var errs []error
	for i, f := range victims {
		if i >= e.opts.MaxPerRun || ctx.Err() != nil {
			break // still marked allowed: retried next run
		}
		dctx, cancel := context.WithTimeout(ctx, e.opts.OpTimeout)
		derr := e.opts.Deleter.DeleteFlow(dctx, f.orig)
		cancel()
		t.mu.Lock()
		switch {
		case derr == nil:
			e.flowsEvicted.Add(1)
			total++
			delete(t.flows, f.orig)
		case errors.Is(derr, conntrack.ErrNotFound):
			e.notFound.Add(1)
			delete(t.flows, f.orig)
		default:
			e.errorsTotal.Add(1)
			f.attempts++
			if f.attempts >= maxDeleteAttempts {
				f.allowed = false // give up; never retried forever
			}
			errs = append(errs, fmt.Errorf("evict %s %s -> %s: %w", f.proto,
				netip.AddrPortFrom(f.orig.Src, f.orig.SrcPort), netip.AddrPortFrom(f.orig.Dst, f.orig.DstPort), derr))
		}
		t.mu.Unlock()
	}
	err = errors.Join(errs...)
	e.setErr(err)
	if total > 0 && e.opts.Logger != nil {
		e.opts.Logger.Info("evicted flows no longer allowed by policy", "policy_revision", pol.Revision, "evicted", total)
	}
	return total, err
}

// Counters returns cumulative (conntrack flows evicted, proxy connections
// evicted, already-gone tuples, errors).
func (e *FlowEvictor) Counters() (flows, conns, notFound, errs int64) {
	return e.flowsEvicted.Load(), e.connsEvicted.Load(), e.notFound.Load(), e.errorsTotal.Load()
}

// Adapter reports eviction health: events_read = evictions, drops =
// delete errors plus flows the bounded table could not track.
func (e *FlowEvictor) Adapter() protocol.Adapter {
	e.mu.Lock()
	lastErr := e.lastError
	e.mu.Unlock()
	a := protocol.Adapter{Name: EvictorAdapterName, Status: "ok", LastError: lastErr,
		EventsRead: e.flowsEvicted.Load() + e.connsEvicted.Load(), Drops: e.errorsTotal.Load()}
	if e.opts.Table != nil {
		a.Drops += e.opts.Table.Overflow()
	}
	switch {
	case lastErr != "":
		a.Status = "degraded"
	case a.Drops > 0:
		a.Status = "degraded"
	}
	return a
}

// ProxiedPortsFor returns the TCP ports the proxies intercept.
func ProxiedPortsFor(tlsEnabled, httpEnabled bool) []uint16 {
	var out []uint16
	if tlsEnabled {
		out = append(out, 443)
	}
	if httpEnabled {
		out = append(out, 80)
	}
	return out
}
