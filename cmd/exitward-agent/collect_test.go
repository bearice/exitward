package main

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/spool"
)

// fakeQueue is an unbounded-ish backlogged queue source producing events of
// a configurable padding size.
type fakeQueue struct {
	name    string
	backlog int // remaining events; -1 = infinite
	pad     int
	seq     int
	drained int
}

func (q *fakeQueue) Pending() int {
	if q.backlog < 0 {
		return 1 << 20
	}
	return q.backlog
}

func (q *fakeQueue) Drain(n int) []protocol.TelemetryEvent {
	if n <= 0 {
		panic("Drain called with n <= 0")
	}
	if q.backlog >= 0 {
		n = min(n, q.backlog)
		q.backlog -= n
	}
	out := make([]protocol.TelemetryEvent, n)
	for i := range out {
		q.seq++
		out[i] = testEvent(fmt.Sprintf("%s-%d", q.name, q.seq), q.pad)
	}
	q.drained += n
	return out
}

func testEvent(id string, pad int) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, EventID: id, SensorInstanceID: "s", ObservedAt: time.Unix(1767225600, 0).UTC(),
		DNS: &protocol.DNSObservation{ClientIP: "192.0.2.10", QName: strings.Repeat("a", pad) + ".example.org", RRType: "A", RCode: "NOERROR"}}
}

// fakeEVE is an always-backlogged cursor reader honouring the limits exactly
// (an event that does not fit stays unread for the next call).
func fakeEVE(count *int) readFunc {
	seq := 0
	return func(maxEvents int, maxBytes int64, allowOversizeFirst bool) ([]protocol.TelemetryEvent, bool, bool) {
		var out []protocol.TelemetryEvent
		var used int64
		for len(out) < maxEvents {
			ev := testEvent(fmt.Sprintf("eve-%d", seq+1), 10)
			sz, _ := eventSize(&ev)
			if used+sz > maxBytes && (len(out) > 0 || !allowOversizeFirst) {
				*count += len(out)
				return out, true, true
			}
			seq++
			used += sz
			out = append(out, ev)
		}
		*count += len(out)
		return out, true, false
	}
}

// TestFairCollectorSustainedConntrack covers H5: with conntrack continuously
// backlogged, dnstap and EVE still receive a fair share every tick.
func TestFairCollectorSustainedConntrack(t *testing.T) {
	neigh := &fakeQueue{name: "neigh"}
	leases := &fakeQueue{name: "leases"}
	ct := &fakeQueue{name: "ct", backlog: -1, pad: 10}
	dt := &fakeQueue{name: "dt", backlog: -1, pad: 10}
	eve := 0
	fc := &fairCollector{sources: []*fairSource{
		{name: "neighbors", queue: neigh, estBytes: 768},
		{name: "leases", queue: leases, estBytes: 768},
		{name: "conntrack", queue: ct, estBytes: 768},
		{name: "dnstap", queue: dt, estBytes: 4096},
		{name: "suricata_eve", read: fakeEVE(&eve)},
	}}
	const budget = 500
	for tick := 0; tick < 20; tick++ {
		evs, by, more := fc.fill(budget, 2<<20, 0)
		if len(evs) != budget || !more || by > 2<<20 {
			t.Fatalf("tick %d: staged %d bytes %d more=%v", tick, len(evs), by, more)
		}
	}
	for name, got := range map[string]int{"conntrack": ct.drained, "dnstap": dt.drained, "eve": eve} {
		if got < 20*budget/3-20 {
			t.Fatalf("%s starved: %d of %d (ct=%d dt=%d eve=%d)", name, got, 20*budget, ct.drained, dt.drained, eve)
		}
	}
	// Unused capacity is reclaimed: with conntrack idle, dnstap + EVE share all of it.
	ct.backlog = 0
	dt.drained, eve = 0, 0
	for tick := 0; tick < 10; tick++ {
		if evs, _, _ := fc.fill(budget, 2<<20, 0); len(evs) != budget {
			t.Fatalf("reclaim tick %d staged %d", tick, len(evs))
		}
	}
	if dt.drained+eve != 10*budget || dt.drained < 2000 || eve < 2000 {
		t.Fatalf("reclaim: dnstap %d eve %d", dt.drained, eve)
	}
}

// TestFairCollectorBudgetOne covers H5 with budget=1: every backlogged source
// is served in rotation.
func TestFairCollectorBudgetOne(t *testing.T) {
	qs := []*fakeQueue{{name: "a", backlog: -1}, {name: "b", backlog: -1}, {name: "c", backlog: -1}, {name: "d", backlog: -1}}
	eve := 0
	fc := &fairCollector{}
	for _, q := range qs {
		fc.sources = append(fc.sources, &fairSource{name: q.name, queue: q, estBytes: 768})
	}
	fc.sources = append(fc.sources, &fairSource{name: "eve", read: fakeEVE(&eve)})
	for tick := 0; tick < 10; tick++ {
		if evs, _, _ := fc.fill(1, 2<<20, 0); len(evs) != 1 {
			t.Fatalf("tick %d: %d events", tick, len(evs))
		}
	}
	for _, q := range qs {
		if q.drained != 2 {
			t.Fatalf("%s served %d times, want 2", q.name, q.drained)
		}
	}
	if eve != 2 {
		t.Fatalf("eve served %d", eve)
	}
}

// TestFairCollectorByteBudgetDefersLargeEvents covers H5: a large DNS event
// that exceeds the remaining byte budget is deferred (not lost, order kept)
// and the byte budget is never overshot while something is staged.
func TestFairCollectorByteBudgetDefersLargeEvents(t *testing.T) {
	big := &fakeQueue{name: "big", backlog: 6, pad: 3000}
	small := &fakeQueue{name: "small", backlog: -1, pad: 5}
	fc := &fairCollector{sources: []*fairSource{
		{name: "dnstap", queue: big, estBytes: 64}, // underestimate on purpose
		{name: "conntrack", queue: small, estBytes: 768},
	}}
	const maxBytes = 8000
	var seen []string
	for tick := 0; tick < 20 && len(seen) < 6; tick++ {
		evs, by, _ := fc.fill(500, maxBytes, 0)
		if by > maxBytes {
			t.Fatalf("tick %d overshot byte budget: %d", tick, by)
		}
		for _, ev := range evs {
			if strings.HasPrefix(ev.EventID, "big-") {
				seen = append(seen, ev.EventID)
			}
		}
	}
	for i, id := range seen {
		if id != fmt.Sprintf("big-%d", i+1) {
			t.Fatalf("large events lost or reordered: %v", seen)
		}
	}
	if len(seen) != 6 {
		t.Fatalf("large events not all delivered: %v", seen)
	}
	// An event larger than the whole budget is still staged when nothing
	// else is staged (never wedges), but deferred when something is.
	huge := &fakeQueue{name: "huge", backlog: 1, pad: 9000}
	fc2 := &fairCollector{sources: []*fairSource{{name: "dnstap", queue: huge, estBytes: 4096}}}
	if evs, _, _ := fc2.fill(10, 4000, 3); len(evs) != 0 || len(fc2.sources[0].deferred) != 1 {
		t.Fatalf("oversize with staged events must defer: %d", len(evs))
	}
	if evs, _, _ := fc2.fill(10, 4000, 0); len(evs) != 1 {
		t.Fatalf("oversize alone must be staged: %d", len(evs))
	}
}

// TestUnencodableEventIsolated covers H3: an event whose timestamp cannot be
// serialized is dropped individually at staging and at flush, while valid
// EVE events, the cursor and the heartbeat still spool.
func TestUnencodableEventIsolated(t *testing.T) {
	bad := testEvent("bad", 3)
	bad.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	q := &listQueue{evs: []protocol.TelemetryEvent{bad, testEvent("dns-ok", 3)}}
	eve := 0
	fc := &fairCollector{sources: []*fairSource{{name: "dnstap", queue: q, estBytes: 4096}, {name: "eve", read: func(n int, b int64, _ bool) ([]protocol.TelemetryEvent, bool, bool) {
		if eve > 0 {
			return nil, false, false
		}
		eve++
		return []protocol.TelemetryEvent{testEvent("eve-ok", 3)}, false, false
	}}}}
	evs, _, _ := fc.fill(100, 1<<20, 0)
	if len(evs) != 2 || fc.unencodableTotal() != 1 {
		t.Fatalf("staged %d unencodable %d", len(evs), fc.unencodableTotal())
	}

	// Flush path: even if an unencodable event reaches the spool, only it is dropped.
	sp, err := spool.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cur := suricata.Cursor{Inode: 3, Offset: 99}
	staged := []protocol.TelemetryEvent{bad, testEvent("eve-1", 3)}
	health := &protocol.AgentHealth{AgentVersion: "t", ReportedAt: time.Now().UTC()}
	rem, committed, err := flushEventsToSpool(sp, staged, health, &cur, logger)
	if err != nil || len(rem) != 0 || !committed {
		t.Fatalf("flush: rem=%d committed=%v err=%v", len(rem), committed, err)
	}
	b, _, err := sp.PeekOldest()
	if err != nil || b == nil || len(b.Events) != 1 || b.Events[0].EventID != "eve-1" || b.Health == nil {
		t.Fatalf("spooled batch: %+v %v", b, err)
	}
	if sp.Cursor() != cur {
		t.Fatalf("cursor not committed: %+v", sp.Cursor())
	}
	// A subsequent heartbeat-only append works.
	if _, err := sp.Append(nil, health, nil); err != nil {
		t.Fatalf("heartbeat after isolation: %v", err)
	}
	// Spool classifies the failure as permanent.
	if _, err := sp.Append([]protocol.TelemetryEvent{bad}, nil, nil); err == nil || !strings.Contains(err.Error(), spool.ErrUnencodable.Error()) {
		t.Fatalf("spool error classification: %v", err)
	}
}

type listQueue struct{ evs []protocol.TelemetryEvent }

func (l *listQueue) Pending() int { return len(l.evs) }
func (l *listQueue) Drain(n int) []protocol.TelemetryEvent {
	n = min(n, len(l.evs))
	out := l.evs[:n]
	l.evs = l.evs[n:]
	return out
}
