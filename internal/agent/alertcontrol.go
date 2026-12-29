// Package agent holds exitward-agent edge-side processing components.
package agent

import (
	"container/list"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// MetaCoalescedSuppressed is attached to the first alert emitted after a
// coalesce window expires, carrying how many identical alerts were suppressed
// during the previous window for the same coalesce key.
const MetaCoalescedSuppressed = "coalesced_suppressed"

// evictScanLimit bounds how many of the oldest coalesce entries are inspected
// for an expired candidate before falling back to evicting the oldest entry.
const evictScanLimit = 64

// AlertController performs L2 edge filtering (drop) and burst coalescing of
// external_signal events. All other event kinds pass through untouched.
//
// Usage is two-phase so a failed spool append never loses alerts: Evaluate
// computes the kept events plus a staged state change without mutating the
// controller; AlertTxn.Commit applies it only after the events were durably
// spooled. If the caller discards the transaction, re-reading the same input
// yields the same decision. Filter is a one-shot Evaluate+Commit.
//
// All methods are safe for concurrent use. Evaluate/Commit pairs issued
// concurrently are each applied atomically (last commit wins per key).
type AlertController struct {
	// rules is the active rule set (static YAML filters followed by any
	// server-pushed filters). It is replaced wholesale by SetServerFilters and
	// read under mu; a txn keeps the slice it evaluated against so hit counts
	// never index into a swapped set.
	rules        []*compiledRule
	static       []config.AlertFilterRule
	serverCount  int
	globalWindow time.Duration
	maxKeys      int
	now          func() time.Time

	mu      sync.Mutex
	entries map[coalesceKey]*list.Element // value: *coalesceEntry
	order   *list.List                    // front = oldest window start
	hwm     time.Time                     // high-water mark of event time (for expiry on eviction)

	dropped   atomic.Int64
	coalesced atomic.Int64
	evicted   atomic.Int64

	pendDropped   atomic.Int64
	pendCoalesced atomic.Int64
}

// AlertStats is a point-in-time snapshot of cumulative controller counters.
type AlertStats struct {
	DroppedAlerts   int64
	CoalescedAlerts int64
	EvictedKeys     int64
	ActiveKeys      int
	Rules           []RuleStats
}

// RuleStats reports how many alerts a configured rule acted on.
type RuleStats struct {
	Label  string
	Action string
	Reason string
	Hits   int64
}

type compiledRule struct {
	label     string
	reason    string
	action    string
	sid       int64
	sigExact  string
	domExact  string
	domSuffix string
	prefixes  []netip.Prefix
	ports     []int
	l4proto   string
	window    time.Duration
	hits      atomic.Int64
}

type coalesceKey struct {
	Source  string
	SigKey  string
	SrcIP   string
	DstIP   string
	DstPort int
	L4Proto string
	Domain  string
}

type coalesceEntry struct {
	key         coalesceKey
	windowStart time.Time
	window      time.Duration
	suppressed  int64
}

// NewAlertController compiles an alert_control config. The config should
// already have passed config.AlertControlConfig.Validate; compile errors are
// still reported defensively.
func NewAlertController(cfg config.AlertControlConfig) (*AlertController, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	c := &AlertController{
		globalWindow: time.Duration(cfg.CoalesceWindowSec) * time.Second,
		maxKeys:      cfg.MaxCoalesceKeys,
		now:          time.Now,
		entries:      make(map[coalesceKey]*list.Element),
		order:        list.New(),
	}
	if c.maxKeys <= 0 {
		c.maxKeys = config.DefaultMaxCoalesceKeys
	}
	c.static = append([]config.AlertFilterRule(nil), cfg.Filters...)
	rules, err := c.compile(cfg.Filters, 0, "")
	if err != nil {
		return nil, err
	}
	c.rules = rules
	return c, nil
}

// compile turns validated rules into match-ready form. idxBase offsets the
// fallback "filters[i]" label; labelPrefix tags server-pushed rules.
func (c *AlertController) compile(filters []config.AlertFilterRule, idxBase int, labelPrefix string) ([]*compiledRule, error) {
	out := make([]*compiledRule, 0, len(filters))
	for i, r := range filters {
		cr := &compiledRule{}
		cr.label = labelPrefix + r.Label(idxBase+i)
		cr.reason = r.Reason
		cr.action = r.Action
		cr.sid = r.SID
		cr.sigExact = strings.TrimSpace(r.SignatureExact)
		if r.DomainExact != "" {
			d, err := domain.Normalize(r.DomainExact)
			if err != nil {
				return nil, fmt.Errorf("rule %s: domain_exact: %w", cr.label, err)
			}
			cr.domExact = d
		}
		if r.DomainSuffix != "" {
			d, err := domain.Normalize(r.DomainSuffix)
			if err != nil {
				return nil, fmt.Errorf("rule %s: domain_suffix: %w", cr.label, err)
			}
			cr.domSuffix = d
		}
		for _, s := range r.SrcCIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("rule %s: src_cidr: %w", cr.label, err)
			}
			cr.prefixes = append(cr.prefixes, canonicalPrefix(p))
		}
		cr.ports = append([]int(nil), r.DstPorts...)
		if p := config.NormalizeL4Proto(r.L4Proto); p != "any" {
			cr.l4proto = p
		}
		if r.Action == config.AlertActionCoalesce {
			switch {
			case r.WindowSec > 0:
				cr.window = time.Duration(r.WindowSec) * time.Second
			case c.globalWindow > 0:
				cr.window = c.globalWindow
			default:
				cr.window = config.DefaultAlertCoalesceWindowSec * time.Second
			}
		}
		out = append(out, cr)
	}
	return out, nil
}

// SetServerFilters atomically replaces the server-pushed rule set (merged
// after the static YAML filters, which keep precedence). The merged set is
// validated first; on error the previous rules stay active. Coalesce windows
// already open are kept. Rule hit counters restart for the new set.
func (c *AlertController) SetServerFilters(filters []config.AlertFilterRule) error {
	if c == nil {
		return fmt.Errorf("alert controller is nil")
	}
	c.mu.Lock()
	static := c.static
	c.mu.Unlock()
	merged := append(append([]config.AlertFilterRule(nil), static...), filters...)
	if err := (config.AlertControlConfig{Filters: merged}).Validate(); err != nil {
		return err
	}
	staticRules, err := c.compile(static, 0, "")
	if err != nil {
		return err
	}
	serverRules, err := c.compile(filters, 0, "server:")
	if err != nil {
		return err
	}
	c.mu.Lock()
	// Keep the live static rule objects (and their hit counters).
	if len(c.rules) >= len(static) {
		staticRules = c.rules[:len(static):len(static)]
	}
	next := make([]*compiledRule, 0, len(staticRules)+len(serverRules))
	next = append(next, staticRules...)
	next = append(next, serverRules...)
	c.rules = next
	c.serverCount = len(serverRules)
	c.mu.Unlock()
	return nil
}

// ServerFilterCount returns how many server-pushed rules are active.
func (c *AlertController) ServerFilterCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serverCount
}

// Enabled reports whether the controller can currently drop or coalesce anything.
func (c *AlertController) Enabled() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enabledLocked()
}

func (c *AlertController) enabledLocked() bool { return len(c.rules) > 0 || c.globalWindow > 0 }

// SetClock overrides the wall clock used when an event has no timestamp (tests).
func (c *AlertController) SetClock(now func() time.Time) {
	c.mu.Lock()
	c.now = now
	c.mu.Unlock()
}

// Filter evaluates and immediately commits. Use Evaluate+Commit when the
// output is persisted fallibly.
func (c *AlertController) Filter(events []protocol.TelemetryEvent) []protocol.TelemetryEvent {
	out, txn := c.Evaluate(events)
	txn.Commit()
	return out
}

// AlertTxn is the staged effect of one Evaluate call.
type AlertTxn struct {
	c         *AlertController
	rules     []*compiledRule
	staged    map[coalesceKey]*stagedEntry
	order     []coalesceKey
	dropped   int64
	coalesced int64
	ruleHits  map[int]int64
	hwm       time.Time
	done      bool
}

type stagedEntry struct {
	coalesceEntry
	reset bool // window (re)started in this txn: entry moves to the back of the LRU order
}

// Dropped returns how many alerts this transaction drops.
func (t *AlertTxn) Dropped() int64 {
	if t == nil {
		return 0
	}
	return t.dropped
}

// Coalesced returns how many alerts this transaction suppresses by coalescing.
func (t *AlertTxn) Coalesced() int64 {
	if t == nil {
		return 0
	}
	return t.coalesced
}

// Evaluate returns the events to keep and a transaction describing the state
// change. The controller is not mutated until Commit. The input slice and
// its events are never mutated; an emitted alert that needs
// coalesced_suppressed metadata is shallow-copied with a fresh Signal and
// Metadata map.
func (c *AlertController) Evaluate(events []protocol.TelemetryEvent) ([]protocol.TelemetryEvent, *AlertTxn) {
	txn := &AlertTxn{c: c}
	if c == nil {
		return events, txn
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabledLocked() {
		return events, txn
	}
	txn.rules = c.rules

	out := make([]protocol.TelemetryEvent, 0, len(events))
	for _, ev := range events {
		if ev.Kind != protocol.EventKindExternalSignal || ev.Signal == nil {
			out = append(out, ev)
			continue
		}
		sig := ev.Signal
		normDomain := normalizeSignalDomain(sig.Domain)
		sid, hasSID := signalSID(sig)

		ruleIdx := -1
		for i := range txn.rules {
			if txn.rules[i].matches(sig, sid, hasSID, normDomain) {
				ruleIdx = i
				break
			}
		}
		var window time.Duration
		if ruleIdx >= 0 {
			r := txn.rules[ruleIdx]
			if r.action == config.AlertActionDrop {
				txn.dropped++
				txn.hit(ruleIdx)
				continue
			}
			window = r.window
		} else if c.globalWindow > 0 {
			window = c.globalWindow
		} else {
			out = append(out, ev)
			continue
		}

		ts := ev.ObservedAt
		if ts.IsZero() {
			ts = c.now()
		}
		if ts.After(txn.hwm) {
			txn.hwm = ts
		}
		key := buildKey(sig, sid, hasSID, normDomain)
		st := txn.lookup(key)
		if st != nil && !windowExpired(st.windowStart, st.window, ts) {
			st.suppressed++
			txn.coalesced++
			if ruleIdx >= 0 {
				txn.hit(ruleIdx)
			}
			continue
		}
		var prior int64
		if st != nil {
			prior = st.suppressed
		} else {
			st = &stagedEntry{coalesceEntry: coalesceEntry{key: key}}
			txn.staged[key] = st
			txn.order = append(txn.order, key)
		}
		st.windowStart = ts
		st.window = window
		st.suppressed = 0
		st.reset = true
		if prior > 0 {
			ev = withMetadata(ev, MetaCoalescedSuppressed, strconv.FormatInt(prior, 10))
		}
		out = append(out, ev)
	}
	return out, txn
}

func (t *AlertTxn) hit(ruleIdx int) {
	if t.ruleHits == nil {
		t.ruleHits = make(map[int]int64)
	}
	t.ruleHits[ruleIdx]++
}

// lookup returns the staged entry for key, staging a copy of the live entry on
// first access. Caller holds c.mu.
func (t *AlertTxn) lookup(key coalesceKey) *stagedEntry {
	if t.staged == nil {
		t.staged = make(map[coalesceKey]*stagedEntry)
	}
	if st, ok := t.staged[key]; ok {
		return st
	}
	el, ok := t.c.entries[key]
	if !ok {
		return nil
	}
	st := &stagedEntry{coalesceEntry: *el.Value.(*coalesceEntry)}
	t.staged[key] = st
	t.order = append(t.order, key)
	return st
}

// Commit applies the staged state and counters. It is idempotent and safe on
// a nil transaction.
func (t *AlertTxn) Commit() {
	if t == nil || t.done || t.c == nil {
		return
	}
	t.done = true
	c := t.c
	c.mu.Lock()
	if t.hwm.After(c.hwm) {
		c.hwm = t.hwm
	}
	for _, key := range t.order {
		st := t.staged[key]
		if el, ok := c.entries[key]; ok {
			*el.Value.(*coalesceEntry) = st.coalesceEntry
			if st.reset {
				c.order.MoveToBack(el)
			}
			continue
		}
		for len(c.entries) >= c.maxKeys {
			c.evictOne()
		}
		e := st.coalesceEntry
		c.entries[key] = c.order.PushBack(&e)
	}
	c.mu.Unlock()

	if t.dropped > 0 {
		c.dropped.Add(t.dropped)
		c.pendDropped.Add(t.dropped)
	}
	if t.coalesced > 0 {
		c.coalesced.Add(t.coalesced)
		c.pendCoalesced.Add(t.coalesced)
	}
	for idx, n := range t.ruleHits {
		t.rules[idx].hits.Add(n)
	}
}

// evictOne removes an expired entry among the oldest evictScanLimit entries,
// or else the oldest entry. Caller holds c.mu.
func (c *AlertController) evictOne() {
	victim := c.order.Front()
	for el, n := victim, 0; el != nil && n < evictScanLimit; el, n = el.Next(), n+1 {
		e := el.Value.(*coalesceEntry)
		if windowExpired(e.windowStart, e.window, c.hwm) {
			victim = el
			break
		}
	}
	if victim == nil {
		return
	}
	delete(c.entries, victim.Value.(*coalesceEntry).key)
	c.order.Remove(victim)
	c.evicted.Add(1)
}

// Snapshot returns cumulative counters since construction.
func (c *AlertController) Snapshot() AlertStats {
	if c == nil {
		return AlertStats{}
	}
	s := AlertStats{
		DroppedAlerts:   c.dropped.Load(),
		CoalescedAlerts: c.coalesced.Load(),
		EvictedKeys:     c.evicted.Load(),
	}
	c.mu.Lock()
	s.ActiveKeys = len(c.entries)
	rules := c.rules
	c.mu.Unlock()
	for _, r := range rules {
		s.Rules = append(s.Rules, RuleStats{Label: r.label, Action: r.action, Reason: r.reason, Hits: r.hits.Load()})
	}
	return s
}

// DrainDeltas returns and resets the dropped/coalesced counts accumulated
// since the previous drain (used for periodic heartbeat logging).
func (c *AlertController) DrainDeltas() (dropped, coalesced int64) {
	if c == nil {
		return 0, 0
	}
	return c.pendDropped.Swap(0), c.pendCoalesced.Swap(0)
}

func (r *compiledRule) matches(sig *protocol.ExternalSignal, sid int64, hasSID bool, normDomain string) bool {
	if r.sid > 0 && (!hasSID || sid != r.sid) {
		return false
	}
	if r.sigExact != "" && sig.SignatureOrScenario != r.sigExact && signatureText(sig.SignatureOrScenario) != r.sigExact {
		return false
	}
	if r.domExact != "" && normDomain != r.domExact {
		return false
	}
	if r.domSuffix != "" && !DomainHasSuffix(normDomain, r.domSuffix) {
		return false
	}
	if len(r.prefixes) > 0 {
		addr, ok := canonicalAddr(sig.SrcIP)
		if !ok {
			return false
		}
		ok = false
		for _, p := range r.prefixes {
			if p.Contains(addr) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if r.l4proto != "" && config.NormalizeL4Proto(sig.L4Proto) != r.l4proto {
		return false
	}
	if len(r.ports) > 0 {
		ok := false
		for _, p := range r.ports {
			if sig.DstPort == p {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// DomainHasSuffix reports whether the normalized name equals suffix or is a
// subdomain of it, enforcing a strict DNS label boundary: "example.com"
// matches "example.com" and "a.example.com" but never "badexample.com".
func DomainHasSuffix(name, suffix string) bool {
	if name == "" || suffix == "" {
		return false
	}
	if name == suffix {
		return true
	}
	return len(name) > len(suffix)+1 && strings.HasSuffix(name, "."+suffix)
}

func normalizeSignalDomain(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	if d, err := domain.Normalize(raw); err == nil {
		return d
	}
	return ""
}

// signalSID returns the Suricata SID from Metadata["sid"] or a "SID:<n>"
// prefix on SignatureOrScenario.
func signalSID(sig *protocol.ExternalSignal) (int64, bool) {
	if v, ok := sig.Metadata["sid"]; ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			return n, true
		}
	}
	if rest, ok := strings.CutPrefix(sig.SignatureOrScenario, "SID:"); ok {
		num, _, _ := strings.Cut(rest, " ")
		if n, err := strconv.ParseInt(num, 10, 64); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, false
}

// signatureText strips the agent's "SID:<n> " prefix from a Suricata signature.
func signatureText(s string) string {
	if rest, ok := strings.CutPrefix(s, "SID:"); ok {
		if _, text, ok := strings.Cut(rest, " "); ok {
			return text
		}
	}
	return s
}

func buildKey(sig *protocol.ExternalSignal, sid int64, hasSID bool, normDomain string) coalesceKey {
	k := coalesceKey{
		Source:  sig.Source,
		SrcIP:   canonicalIPString(sig.SrcIP),
		DstIP:   canonicalIPString(sig.DstIP),
		DstPort: sig.DstPort,
		L4Proto: strings.ToLower(sig.L4Proto),
		Domain:  normDomain,
	}
	if hasSID {
		k.SigKey = "sid:" + strconv.FormatInt(sid, 10)
	} else {
		k.SigKey = "sig:" + sig.SignatureOrScenario
	}
	return k
}

// windowExpired reports whether ts falls outside [start, start+window). A
// timestamp far in the past (more than one window before start, e.g. after a
// clock step) also starts a new window so a key can never be stuck.
func windowExpired(start time.Time, window time.Duration, ts time.Time) bool {
	elapsed := ts.Sub(start)
	return elapsed >= window || elapsed < -window
}

// canonicalAddr parses an IP, unmapping IPv4-mapped IPv6 and dropping zones.
func canonicalAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

// canonicalIPString returns the canonical text form of an IP for coalesce
// keys, or the trimmed input unchanged when it is not an IP literal.
func canonicalIPString(raw string) string {
	if addr, ok := canonicalAddr(raw); ok {
		return addr.String()
	}
	return strings.TrimSpace(raw)
}

// canonicalPrefix masks p and rewrites an IPv4-mapped IPv6 prefix
// (::ffff:a.b.c.d/96+n) to the equivalent IPv4 prefix (a.b.c.d/n), because
// signal addresses are unmapped before matching.
func canonicalPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

func withMetadata(ev protocol.TelemetryEvent, k, v string) protocol.TelemetryEvent {
	sig := *ev.Signal
	meta := make(map[string]string, len(sig.Metadata)+1)
	for mk, mv := range sig.Metadata {
		meta[mk] = mv
	}
	meta[k] = v
	sig.Metadata = meta
	ev.Signal = &sig
	return ev
}
