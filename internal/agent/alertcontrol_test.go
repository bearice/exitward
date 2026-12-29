package agent

import (
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func alert(sid int, src, dst string, port int, dom string, at time.Time) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{
		Kind:             protocol.EventKindExternalSignal,
		EventID:          fmt.Sprintf("ev-%d-%s-%d", sid, src, at.UnixNano()),
		SensorInstanceID: "sensor-test",
		ObservedAt:       at,
		Signal: &protocol.ExternalSignal{
			Source:              "suricata",
			SignalType:          "ids_alert",
			SrcIP:               src,
			DstIP:               dst,
			DstPort:             port,
			L4Proto:             "tcp",
			Indicator:           dst,
			Domain:              dom,
			Severity:            "medium",
			SignatureOrScenario: fmt.Sprintf("SID:%d ET TEST Example Signature %d", sid, sid),
			Metadata:            map[string]string{"sid": strconv.Itoa(sid)},
		},
	}
}

func mustController(t *testing.T, cfg config.AlertControlConfig) *AlertController {
	t.Helper()
	if cfg.MaxCoalesceKeys == 0 {
		cfg.MaxCoalesceKeys = config.DefaultMaxCoalesceKeys
	}
	c, err := NewAlertController(cfg)
	if err != nil {
		t.Fatalf("NewAlertController: %v", err)
	}
	return c
}

func TestDomainHasSuffixLabelBoundary(t *testing.T) {
	cases := []struct {
		name, suffix string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"a.example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"evil-example.com", "example.com", false},
		{"myexample.com", "example.com", false},
		{"badexample.com", "example.com", false},
		{"example.com.evil.test", "example.com", false},
		{".example.com", "example.com", false}, // degenerate empty label never matches
		{"", "example.com", false},
		{"example.com", "", false},
		{"com", "example.com", false},
	}
	for _, tc := range cases {
		if got := DomainHasSuffix(tc.name, tc.suffix); got != tc.want {
			t.Errorf("DomainHasSuffix(%q, %q) = %v, want %v", tc.name, tc.suffix, got, tc.want)
		}
	}
}

func TestDomainSuffixRuleMatching(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, DomainSuffix: "Example.COM"},
	}})
	for _, tc := range []struct {
		dom  string
		drop bool
	}{
		{"example.com", true},
		{"A.B.Example.com.", true},
		{"evil-example.com", false},
		{"myexample.com", false},
		{"", false},
	} {
		out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, tc.dom, t0)})
		if (len(out) == 0) != tc.drop {
			t.Errorf("domain %q: dropped=%v want %v", tc.dom, len(out) == 0, tc.drop)
		}
	}
}

func TestDomainExactRule(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, DomainExact: "host.example.com"},
	}})
	if out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, "HOST.example.com", t0)}); len(out) != 0 {
		t.Fatal("exact domain should drop")
	}
	if out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, "a.host.example.com", t0)}); len(out) != 1 {
		t.Fatal("subdomain must not match domain_exact")
	}
}

func TestSIDAndSignatureMatching(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "sid", Action: config.AlertActionDrop, SID: 2000001},
		{Reason: "sig", Action: config.AlertActionDrop, SignatureExact: "ET TEST Example Signature 7"},
	}})
	ev := alert(2000001, "192.0.2.10", "203.0.113.42", 443, "", t0)
	if len(c.Filter([]protocol.TelemetryEvent{ev})) != 0 {
		t.Fatal("sid from metadata should match")
	}
	// SID only via signature prefix (no metadata).
	ev = alert(2000001, "192.0.2.10", "203.0.113.42", 443, "", t0)
	ev.Signal.Metadata = nil
	if len(c.Filter([]protocol.TelemetryEvent{ev})) != 0 {
		t.Fatal("sid from SID:<n> prefix should match")
	}
	// Signature exact against text after the SID prefix, and against the full string.
	if len(c.Filter([]protocol.TelemetryEvent{alert(7, "192.0.2.10", "203.0.113.42", 443, "", t0)})) != 0 {
		t.Fatal("signature_exact should match signature text")
	}
	if len(c.Filter([]protocol.TelemetryEvent{alert(8, "192.0.2.10", "203.0.113.42", 443, "", t0)})) != 1 {
		t.Fatal("unrelated signature must pass")
	}
	full := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "sig", Action: config.AlertActionDrop, SignatureExact: "SID:9 ET TEST Example Signature 9"},
	}})
	if len(full.Filter([]protocol.TelemetryEvent{alert(9, "192.0.2.10", "203.0.113.42", 443, "", t0)})) != 0 {
		t.Fatal("signature_exact should match full SignatureOrScenario")
	}
}

func TestSrcCIDRsAndDstPorts(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SID: 5, SrcCIDRs: []string{"192.0.2.0/25", "2001:db8:1::/64"}, DstPorts: []int{443, 8443}},
	}})
	cases := []struct {
		src  string
		port int
		drop bool
	}{
		{"192.0.2.10", 443, true},
		{"::ffff:192.0.2.10", 8443, true}, // v4-mapped unmapped before matching
		{"192.0.2.200", 443, false},       // outside /25
		{"2001:db8:1::abcd", 443, true},
		{"2001:db8:2::1", 443, false},
		{"192.0.2.10", 80, false},
		{"not-an-ip", 443, false},
	}
	for _, tc := range cases {
		out := c.Filter([]protocol.TelemetryEvent{alert(5, tc.src, "203.0.113.42", tc.port, "", t0)})
		if (len(out) == 0) != tc.drop {
			t.Errorf("src=%s port=%d dropped=%v want %v", tc.src, tc.port, len(out) == 0, tc.drop)
		}
	}
}

func TestFirstMatchingRuleWins(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Name: "coalesce-first", Reason: "r1", Action: config.AlertActionCoalesce, SID: 10, WindowSec: 60},
		{Name: "drop-second", Reason: "r2", Action: config.AlertActionDrop, SID: 10},
	}})
	out := c.Filter([]protocol.TelemetryEvent{
		alert(10, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(10, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(time.Second)),
	})
	if len(out) != 1 {
		t.Fatalf("coalesce rule should win: got %d events", len(out))
	}
	st := c.Snapshot()
	if st.DroppedAlerts != 0 || st.CoalescedAlerts != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if st.Rules[0].Hits != 1 || st.Rules[1].Hits != 0 || st.Rules[0].Label != "coalesce-first" {
		t.Fatalf("rule hits = %+v", st.Rules)
	}

	// Reversed order: drop wins.
	c2 := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r2", Action: config.AlertActionDrop, SID: 10},
		{Reason: "r1", Action: config.AlertActionCoalesce, SID: 10},
	}})
	if out := c2.Filter([]protocol.TelemetryEvent{alert(10, "192.0.2.10", "203.0.113.42", 443, "", t0)}); len(out) != 0 {
		t.Fatal("drop rule should win")
	}
	if c2.Snapshot().Rules[0].Label != "filters[0]" {
		t.Fatal("unnamed rule label should be positional")
	}
}

func TestCoalescingWindow(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60})
	var evs []protocol.TelemetryEvent
	for i := 0; i < 200; i++ {
		evs = append(evs, alert(42, "192.0.2.10", "203.0.113.42", 443, "example.com", t0.Add(time.Duration(i)*100*time.Millisecond)))
	}
	out := c.Filter(evs)
	if len(out) != 1 {
		t.Fatalf("burst should emit exactly once, got %d", len(out))
	}
	if _, ok := out[0].Signal.Metadata[MetaCoalescedSuppressed]; ok {
		t.Fatal("first emission must not carry coalesced_suppressed")
	}
	if out[0].EventID != evs[0].EventID {
		t.Fatal("first event must be emitted immediately")
	}
	if st := c.Snapshot(); st.CoalescedAlerts != 199 || st.ActiveKeys != 1 {
		t.Fatalf("stats = %+v", st)
	}

	// Different key (other domain) is independent.
	if out := c.Filter([]protocol.TelemetryEvent{alert(42, "192.0.2.10", "203.0.113.42", 443, "other.example.com", t0.Add(time.Second))}); len(out) != 1 {
		t.Fatal("distinct key must emit")
	}

	// Post-window event emits with suppressed metadata and resets the window.
	post := alert(42, "192.0.2.10", "203.0.113.42", 443, "example.com", t0.Add(61*time.Second))
	origMeta := post.Signal.Metadata
	out = c.Filter([]protocol.TelemetryEvent{post})
	if len(out) != 1 || out[0].Signal.Metadata[MetaCoalescedSuppressed] != "199" {
		t.Fatalf("post-window emission wrong: %+v", out)
	}
	if out[0].Signal.Metadata["sid"] != "42" {
		t.Fatal("existing metadata must be preserved")
	}
	if _, ok := origMeta[MetaCoalescedSuppressed]; ok {
		t.Fatal("input event metadata must not be mutated")
	}
	// Within the new window: suppressed again.
	if out := c.Filter([]protocol.TelemetryEvent{alert(42, "192.0.2.10", "203.0.113.42", 443, "example.com", t0.Add(62*time.Second))}); len(out) != 0 {
		t.Fatal("window must reset after post-window emission")
	}
	// Next window with zero prior suppression after this one... one suppressed.
	out = c.Filter([]protocol.TelemetryEvent{alert(42, "192.0.2.10", "203.0.113.42", 443, "example.com", t0.Add(200*time.Second))})
	if len(out) != 1 || out[0].Signal.Metadata[MetaCoalescedSuppressed] != "1" {
		t.Fatalf("expected coalesced_suppressed=1, got %+v", out)
	}
	// No suppression in the previous window: no metadata.
	out = c.Filter([]protocol.TelemetryEvent{alert(42, "192.0.2.10", "203.0.113.42", 443, "example.com", t0.Add(400*time.Second))})
	if len(out) != 1 {
		t.Fatal("expected emission")
	}
	if _, ok := out[0].Signal.Metadata[MetaCoalescedSuppressed]; ok {
		t.Fatal("no metadata when nothing was suppressed")
	}
}

func TestCoalesceRuleWindowOverrideAndDisabledGlobal(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionCoalesce, SID: 1, WindowSec: 5},
	}})
	out := c.Filter([]protocol.TelemetryEvent{
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(4*time.Second)),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(5*time.Second)),
		// No matching rule and global coalescing disabled: passes every time.
		alert(2, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(2, "192.0.2.10", "203.0.113.42", 443, "", t0),
	})
	if len(out) != 4 {
		t.Fatalf("got %d events, want 4", len(out))
	}
	if out[1].Signal.Metadata[MetaCoalescedSuppressed] != "1" {
		t.Fatalf("override window not applied: %+v", out[1].Signal.Metadata)
	}
}

func TestCoalesceRuleDefaultWindow(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionCoalesce, SID: 1},
	}})
	out := c.Filter([]protocol.TelemetryEvent{
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(59*time.Second)),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(60*time.Second)),
	})
	if len(out) != 2 {
		t.Fatalf("default 60s window: got %d events", len(out))
	}
}

func TestCoalesceKeyFields(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60})
	base := alert(1, "192.0.2.10", "203.0.113.42", 443, "example.com", t0)
	variants := []func(*protocol.ExternalSignal){
		func(s *protocol.ExternalSignal) { s.Source = "generic" },
		func(s *protocol.ExternalSignal) {
			s.Metadata = map[string]string{"sid": "2"}
			s.SignatureOrScenario = "SID:2 x"
		},
		func(s *protocol.ExternalSignal) { s.SrcIP = "192.0.2.11" },
		func(s *protocol.ExternalSignal) { s.DstIP = "203.0.113.43" },
		func(s *protocol.ExternalSignal) { s.DstPort = 8443 },
		func(s *protocol.ExternalSignal) { s.L4Proto = "udp" },
		func(s *protocol.ExternalSignal) { s.Domain = "example.net" },
	}
	evs := []protocol.TelemetryEvent{base}
	for _, v := range variants {
		ev := alert(1, "192.0.2.10", "203.0.113.42", 443, "example.com", t0)
		v(ev.Signal)
		evs = append(evs, ev)
	}
	if out := c.Filter(evs); len(out) != len(evs) {
		t.Fatalf("each key field must distinguish: got %d of %d", len(out), len(evs))
	}
	// Severity/category differences do not split the key.
	dup := alert(1, "192.0.2.10", "203.0.113.42", 443, "EXAMPLE.com.", t0.Add(time.Second))
	dup.Signal.Severity = "high"
	if out := c.Filter([]protocol.TelemetryEvent{dup}); len(out) != 0 {
		t.Fatal("normalized identical key must coalesce")
	}
}

func TestMaxCoalesceKeysEviction(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60, MaxCoalesceKeys: 16})
	// High-cardinality flood (spoofed sources) never exceeds the bound.
	for batch := 0; batch < 50; batch++ {
		var evs []protocol.TelemetryEvent
		for i := 0; i < 100; i++ {
			n := batch*100 + i
			evs = append(evs, alert(1, fmt.Sprintf("198.51.100.%d", n%250+1), fmt.Sprintf("203.0.113.%d", n/250+1), 443, "", t0.Add(time.Duration(n)*time.Millisecond)))
		}
		out := c.Filter(evs)
		if len(out) != len(evs) {
			t.Fatalf("all distinct keys must emit, got %d", len(out))
		}
		if st := c.Snapshot(); st.ActiveKeys > 16 {
			t.Fatalf("active keys %d exceed bound", st.ActiveKeys)
		}
	}
	if st := c.Snapshot(); st.EvictedKeys != 5000-16 || st.ActiveKeys != 16 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestEvictionPrefersExpiredEntries(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60, MaxCoalesceKeys: 3, Filters: []config.AlertFilterRule{
		{Reason: "short", Action: config.AlertActionCoalesce, SID: 99, WindowSec: 1},
	}})
	// Oldest: long-window key A. Then short-window key B (expires quickly). Then C.
	c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.1", "203.0.113.42", 443, "", t0)})
	c.Filter([]protocol.TelemetryEvent{alert(99, "192.0.2.2", "203.0.113.42", 443, "", t0.Add(time.Second))})
	c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.3", "203.0.113.42", 443, "", t0.Add(2*time.Second))})
	// New key D at t0+10s: B is expired (window 1s) and must be evicted rather than oldest A.
	c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.4", "203.0.113.42", 443, "", t0.Add(10*time.Second))})
	// A is still tracked: a duplicate within its window is suppressed.
	if out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.1", "203.0.113.42", 443, "", t0.Add(11*time.Second))}); len(out) != 0 {
		t.Fatal("non-expired oldest entry should have survived eviction")
	}
	// Nothing expired now: adding E evicts the oldest (A).
	c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.5", "203.0.113.42", 443, "", t0.Add(12*time.Second))})
	if out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.1", "203.0.113.42", 443, "", t0.Add(13*time.Second))}); len(out) != 1 {
		t.Fatal("oldest entry should have been evicted")
	}
	if st := c.Snapshot(); st.ActiveKeys != 3 {
		t.Fatalf("active keys = %d", st.ActiveKeys)
	}
}

func TestNonSignalEventsPassThroughUntouched(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60, Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, DomainSuffix: "example.com"},
	}})
	evs := []protocol.TelemetryEvent{
		{Kind: protocol.EventKindDNSObservation, EventID: "d1", ObservedAt: t0, DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: "example.com"}},
		{Kind: protocol.EventKindDNSObservation, EventID: "d2", ObservedAt: t0, DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: "example.com"}},
		{Kind: protocol.EventKindL7Observation, EventID: "l1", ObservedAt: t0, L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.42", DstPort: 443, SNI: "example.com"}},
		{Kind: protocol.EventKindL7Observation, EventID: "l2", ObservedAt: t0, L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.42", DstPort: 443, SNI: "example.com"}},
		{Kind: protocol.EventKindFlowSummary, EventID: "f1", ObservedAt: t0, Flow: &protocol.FlowSummary{SrcIP: "192.0.2.10", DstIP: "203.0.113.42", DstPort: 443}},
		{Kind: protocol.EventKindHostBinding, EventID: "h1", ObservedAt: t0, HostBinding: &protocol.HostBindingObservation{IP: "192.0.2.10", MAC: "02:00:00:00:00:01"}},
		{Kind: protocol.EventKindSensorStats, EventID: "s1", ObservedAt: t0, Stats: &protocol.SensorStats{CaptureDrops: 3}},
		// external_signal without a Signal payload is left alone too.
		{Kind: protocol.EventKindExternalSignal, EventID: "x1", ObservedAt: t0},
	}
	out := c.Filter(evs)
	if !reflect.DeepEqual(out, evs) {
		t.Fatalf("non-signal events changed:\n got %+v\nwant %+v", out, evs)
	}
	if st := c.Snapshot(); st.DroppedAlerts != 0 || st.CoalescedAlerts != 0 || st.ActiveKeys != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestDisabledControllerIsIdentity(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{})
	if c.Enabled() {
		t.Fatal("empty config must be disabled")
	}
	evs := []protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0), alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0)}
	if out := c.Filter(evs); len(out) != 2 {
		t.Fatal("disabled controller must pass everything")
	}
}

func TestEvaluateWithoutCommitIsSideEffectFree(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60, Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SID: 7},
	}})
	evs := []protocol.TelemetryEvent{
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(time.Second)),
		alert(7, "192.0.2.10", "203.0.113.42", 443, "", t0),
	}
	out1, txn := c.Evaluate(evs)
	if len(out1) != 1 || txn.Dropped() != 1 || txn.Coalesced() != 1 {
		t.Fatalf("evaluate: out=%d dropped=%d coalesced=%d", len(out1), txn.Dropped(), txn.Coalesced())
	}
	// Simulated spool append failure: discard txn, re-read the same lines.
	if st := c.Snapshot(); st.DroppedAlerts != 0 || st.CoalescedAlerts != 0 || st.ActiveKeys != 0 {
		t.Fatalf("evaluate must not mutate: %+v", st)
	}
	out2, txn2 := c.Evaluate(evs)
	if !reflect.DeepEqual(out1, out2) {
		t.Fatal("re-evaluation must give the same decision")
	}
	txn2.Commit()
	txn2.Commit() // idempotent
	if st := c.Snapshot(); st.DroppedAlerts != 1 || st.CoalescedAlerts != 1 || st.ActiveKeys != 1 {
		t.Fatalf("after commit: %+v", st)
	}
	if out := c.Filter(evs[:1]); len(out) != 0 {
		t.Fatal("committed state must coalesce subsequent duplicates")
	}
}

func TestStatsDrain(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60, Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SID: 7},
	}})
	c.Filter([]protocol.TelemetryEvent{
		alert(7, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(7, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0),
		alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0),
	})
	d, co := c.DrainDeltas()
	if d != 2 || co != 2 {
		t.Fatalf("drain = %d,%d", d, co)
	}
	if d, co := c.DrainDeltas(); d != 0 || co != 0 {
		t.Fatal("second drain must be empty")
	}
	c.Filter([]protocol.TelemetryEvent{alert(7, "192.0.2.10", "203.0.113.42", 443, "", t0)})
	if d, co := c.DrainDeltas(); d != 1 || co != 0 {
		t.Fatalf("delta drain = %d,%d", d, co)
	}
	st := c.Snapshot()
	if st.DroppedAlerts != 3 || st.CoalescedAlerts != 2 {
		t.Fatalf("cumulative totals = %+v", st)
	}
	if st.Rules[0].Hits != 3 || st.Rules[0].Reason != "r" || st.Rules[0].Action != config.AlertActionDrop {
		t.Fatalf("rule stats = %+v", st.Rules)
	}
}

func TestZeroTimestampUsesClock(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 10})
	now := t0
	c.SetClock(func() time.Time { return now })
	ev := alert(1, "192.0.2.10", "203.0.113.42", 443, "", time.Time{})
	if len(c.Filter([]protocol.TelemetryEvent{ev})) != 1 || len(c.Filter([]protocol.TelemetryEvent{ev})) != 0 {
		t.Fatal("clock-based window should coalesce")
	}
	now = now.Add(11 * time.Second)
	if out := c.Filter([]protocol.TelemetryEvent{ev}); len(out) != 1 || out[0].Signal.Metadata[MetaCoalescedSuppressed] != "1" {
		t.Fatal("clock-based window should expire")
	}
}

func TestClockStepBackwardsStartsNewWindow(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 10})
	c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0)})
	if out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(-time.Second))}); len(out) != 0 {
		t.Fatal("slightly out-of-order duplicate should coalesce")
	}
	if out := c.Filter([]protocol.TelemetryEvent{alert(1, "192.0.2.10", "203.0.113.42", 443, "", t0.Add(-time.Hour))}); len(out) != 1 {
		t.Fatal("large backward step must not keep a key stuck")
	}
}

func TestAlertControllerConcurrentRace(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60, MaxCoalesceKeys: 64, Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SID: 7},
	}})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				sid := 1
				if i%5 == 0 {
					sid = 7
				}
				evs := []protocol.TelemetryEvent{alert(sid, fmt.Sprintf("198.51.100.%d", i%100+1), "203.0.113.42", 443, "example.com", t0.Add(time.Duration(i)*time.Millisecond))}
				if i%2 == 0 {
					c.Filter(evs)
				} else {
					_, txn := c.Evaluate(evs)
					txn.Commit()
				}
				if i%50 == 0 {
					_ = c.Snapshot()
				}
			}
		}(g)
	}
	wg.Wait()
	st := c.Snapshot()
	if st.ActiveKeys > 64 {
		t.Fatalf("bound exceeded: %d", st.ActiveKeys)
	}
	if st.DroppedAlerts != 8*100 {
		t.Fatalf("dropped = %d", st.DroppedAlerts)
	}
	d, co := c.DrainDeltas()
	if d != st.DroppedAlerts || co != st.CoalescedAlerts {
		t.Fatalf("drained %d,%d != totals %d,%d", d, co, st.DroppedAlerts, st.CoalescedAlerts)
	}
}

func TestIPv4MappedSrcCIDRs(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SID: 5, SrcCIDRs: []string{"::ffff:192.0.2.0/120"}},
	}})
	for _, tc := range []struct {
		src  string
		drop bool
	}{
		{"192.0.2.10", true},
		{"::ffff:192.0.2.77", true},
		{"198.51.100.10", false},
		{"2001:db8::1", false},
	} {
		out := c.Filter([]protocol.TelemetryEvent{alert(5, tc.src, "203.0.113.42", 443, "", t0)})
		if (len(out) == 0) != tc.drop {
			t.Errorf("src=%s dropped=%v want %v", tc.src, len(out) == 0, tc.drop)
		}
	}
	if got, err := domain.CanonicalPrefix("::ffff:198.51.100.0/120"); err != nil || got != netip.MustParsePrefix("198.51.100.0/24") {
		t.Fatalf("CanonicalPrefix = %v %v", got, err)
	}
	if got, err := domain.CanonicalPrefix("2001:db8::1/32"); err != nil || got != netip.MustParsePrefix("2001:db8::/32") {
		t.Fatalf("CanonicalPrefix v6 = %v %v", got, err)
	}
	// H2: an ambiguous mapped prefix (< /96) is rejected at compile time.
	if _, err := NewAlertController(config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SID: 5, SrcCIDRs: []string{"::ffff:0:0/80"}},
	}}); err == nil {
		t.Fatal("ambiguous mapped prefix must be rejected")
	}
}

func TestWhitespaceSignatureExactRejected(t *testing.T) {
	_, err := NewAlertController(config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Reason: "r", Action: config.AlertActionDrop, SignatureExact: "   "},
	}})
	if err == nil {
		t.Fatal("whitespace-only signature_exact must not count as a narrowing matcher")
	}
	// Surrounding whitespace in config is trimmed for matching.
	c := mustController(t, config.AlertControlConfig{Filters: []config.AlertFilterRule{
		{Name: "  padded  ", Reason: "r", Action: config.AlertActionDrop, SignatureExact: "  ET TEST Example Signature 3 "},
	}})
	if out := c.Filter([]protocol.TelemetryEvent{alert(3, "192.0.2.10", "203.0.113.42", 443, "", t0)}); len(out) != 0 {
		t.Fatal("trimmed signature_exact should match")
	}
	if l := c.Snapshot().Rules[0].Label; l != "padded" {
		t.Fatalf("label = %q, want trimmed name", l)
	}
}

func TestSignatureKeyPathWithoutSID(t *testing.T) {
	c := mustController(t, config.AlertControlConfig{CoalesceWindowSec: 60})
	mk := func(sig, src string) protocol.TelemetryEvent {
		ev := alert(1, src, "203.0.113.42", 443, "", t0)
		ev.Signal.Source = "generic"
		ev.Signal.Metadata = nil
		ev.Signal.SignatureOrScenario = sig
		return ev
	}
	key := buildKey(mk("example/scenario-a", "192.0.2.10").Signal, 0, false, "")
	if key.SigKey != "sig:example/scenario-a" {
		t.Fatalf("SigKey = %q", key.SigKey)
	}
	out := c.Filter([]protocol.TelemetryEvent{
		mk("example/scenario-a", "192.0.2.10"),
		mk("example/scenario-a", "::ffff:192.0.2.10"), // canonicalized: same key
		mk("example/scenario-b", "192.0.2.10"),        // different signature: new key
	})
	if len(out) != 2 {
		t.Fatalf("got %d events, want 2", len(out))
	}
	if st := c.Snapshot(); st.CoalescedAlerts != 1 || st.ActiveKeys != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestBuildKeyCanonicalizesIPs(t *testing.T) {
	a := alert(1, "::ffff:192.0.2.10", "2001:DB8::0:1", 443, "", t0).Signal
	b := alert(1, "192.0.2.10", "2001:db8::1", 443, "", t0).Signal
	if buildKey(a, 1, true, "") != buildKey(b, 1, true, "") {
		t.Fatalf("keys differ: %+v vs %+v", buildKey(a, 1, true, ""), buildKey(b, 1, true, ""))
	}
}
