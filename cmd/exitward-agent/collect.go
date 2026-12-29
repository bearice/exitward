package main

import (
	"encoding/json"

	"github.com/bearice/exitward/internal/protocol"
)

// queueSource is an in-memory bounded event queue (netlink neighbors, DHCP
// leases, conntrack flows, dnstap). Drain must never be called with n <= 0
// (some sources treat that as "everything").
type queueSource interface {
	Drain(n int) []protocol.TelemetryEvent
	Pending() int
}

// readFunc reads up to maxEvents / maxBytes from a cursor-backed source (the
// EVE follower). Returned events are always staged: a cursor-backed read can
// not defer part of its result without risking a committed cursor past
// unspooled events, so the reader itself must honour the limits exactly
// (charging eventSize and never advancing its cursor past an event that does
// not fit). allowOversizeFirst is true only when nothing is staged yet, so a
// single event larger than the whole budget cannot wedge the reader.
// refused reports that the reader left its next event unread because it did
// not fit maxBytes; the collector then gives that head priority next fill.
type readFunc func(maxEvents int, maxBytes int64, allowOversizeFirst bool) (events []protocol.TelemetryEvent, more, refused bool)

// fairSource is one collector input with its carry-over buffer.
type fairSource struct {
	name     string
	queue    queueSource
	read     readFunc
	estBytes int64 // upper estimate per event, only sizes Drain requests

	// deferred holds events already drained from queue that did not fit the
	// remaining byte budget; they are offered first on the next fill, so
	// nothing is lost and FIFO order is preserved per source.
	deferred []protocol.TelemetryEvent
	// headWaiting is set when a deferred head event was left unstaged at
	// the end of a fill; the next fill serves such heads first (rotating),
	// so a large event can never be starved by sources with small events.
	headWaiting bool
	// readRefused is set when a cursor-backed reader refused its next event
	// for lack of byte budget during this fill (its "deferred head" lives in
	// the file, unread, so the cursor never moves past it).
	readRefused bool

	staged      int64 // cumulative staged events (lag/fairness monitoring)
	unencodable int64 // events dropped because they cannot be serialized
}

func (s *fairSource) backlog() bool {
	return len(s.deferred) > 0 || (s.queue != nil && s.queue.Pending() > 0)
}

// fairCollector shares one staged batch budget (event count AND serialized
// bytes) among all sources with rotating per-source reservations:
//
//  0. Head pass: sources whose head event was deferred by the previous fill
//     (it exceeded their share) get rotating first access to the budget for
//     that head, so a large DNS/EVE event cannot be starved indefinitely by
//     a backlogged source of small events.
//  1. Reservation pass: the remaining budget is split evenly among sources
//     with pending work (the cursor-backed reader always counts as active);
//     the remainder units rotate between ticks, so even budget=1 is served
//     round-robin.
//  2. Reclamation pass: capacity a source did not use is offered to the
//     others (rotating order) until the budget is spent or no source can use it.
//
// Every event is charged its actual serialized size. A drained event larger
// than the remaining byte budget is deferred (kept, in order) rather than
// overshooting the budget, unless nothing is staged at all (so a single
// oversize event can never wedge collection; the spool flush handles it).
// Events that cannot be JSON-encoded are dropped and counted individually so
// one bad observation never blocks other sources.
type fairCollector struct {
	sources []*fairSource
	rot     int
}

// fill stages events into the free budget (maxEvents, maxBytes). stagedNow is
// the number of events already staged by the caller. It returns the new
// events, their serialized size, and whether any source still has backlog.
func (c *fairCollector) fill(maxEvents int, maxBytes int64, stagedNow int) ([]protocol.TelemetryEvent, int64, bool) {
	var out []protocol.TelemetryEvent
	var outBytes int64
	more := false
	n := len(c.sources)
	if n == 0 {
		return nil, 0, false
	}
	start := c.rot % n
	c.rot++
	order := make([]*fairSource, 0, n)
	for i := 0; i < n; i++ {
		order = append(order, c.sources[(start+i)%n])
	}

	remEvents, remBytes := maxEvents, maxBytes
	// take stages up to evLimit events / byteLimit bytes from s, charging the
	// global remainder. It reports whether s still had work it could not fit.
	take := func(s *fairSource, evLimit int, byteLimit int64) bool {
		evLimit = min(evLimit, remEvents)
		byteLimit = min(byteLimit, remBytes)
		if evLimit <= 0 || byteLimit <= 0 {
			return s.backlog()
		}
		if s.read != nil {
			evs, rmore, refused := s.read(evLimit, byteLimit, stagedNow+len(out) == 0)
			s.readRefused = refused
			for i := range evs {
				size, ok := eventSize(&evs[i])
				if !ok {
					s.unencodable++
					continue
				}
				out = append(out, evs[i])
				outBytes += size
				remEvents--
				remBytes -= size
				s.staged++
			}
			if rmore {
				more = true
			}
			return rmore
		}
		usedEv, usedBytes := 0, int64(0)
		for usedEv < evLimit {
			if len(s.deferred) == 0 {
				want := evLimit - usedEv
				if s.estBytes > 0 {
					want = min(want, max(int((byteLimit-usedBytes)/s.estBytes), 1))
				}
				if want <= 0 || s.queue == nil {
					break
				}
				evs := s.queue.Drain(want)
				if len(evs) == 0 {
					break
				}
				s.deferred = evs
			}
			ev := s.deferred[0]
			size, ok := eventSize(&ev)
			if !ok {
				s.unencodable++
				s.deferred = s.deferred[1:]
				continue
			}
			fitsShare := usedBytes+size <= byteLimit
			oversizeAlone := stagedNow+len(out) == 0 && size > remBytes
			if !fitsShare && !oversizeAlone {
				break // defer: keep ev (and the rest) for later
			}
			out = append(out, ev)
			outBytes += size
			usedEv++
			usedBytes += size
			remEvents--
			remBytes -= size
			s.staged++
			s.deferred = s.deferred[1:]
			if remBytes <= 0 || remEvents <= 0 {
				break
			}
		}
		if len(s.deferred) == 0 {
			s.deferred = nil
		}
		return s.backlog()
	}

	// Pass 0: previously deferred heads first, in rotating order.
	for _, s := range c.sources {
		s.readRefused = false
	}
	for _, s := range order {
		if s.headWaiting && (len(s.deferred) > 0 || s.read != nil) {
			take(s, 1, remBytes)
		}
		s.headWaiting = false
	}
	// Pass 1: rotating per-source reservations among active sources.
	var active []*fairSource
	for _, s := range order {
		if s.read != nil || s.backlog() {
			active = append(active, s)
		}
	}
	if len(active) > 0 {
		k := len(active)
		baseEv, extraEv := remEvents/k, remEvents%k
		baseBy, extraBy := remBytes/int64(k), remBytes%int64(k)
		for i, s := range active {
			ev, by := baseEv, baseBy
			if i < extraEv {
				ev++
			}
			if int64(i) < extraBy {
				by++
			}
			take(s, ev, by)
		}
	}
	// Pass 2: reclaim unused capacity, rotating order, until no progress.
	for remEvents > 0 && remBytes > 0 {
		progress := false
		for _, s := range order {
			if remEvents <= 0 || remBytes <= 0 {
				break
			}
			if s.read == nil && !s.backlog() {
				continue
			}
			before := len(out)
			take(s, remEvents, remBytes)
			if len(out) > before {
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	for _, s := range c.sources {
		if s.backlog() {
			more = true
		}
		s.headWaiting = len(s.deferred) > 0 || s.readRefused
	}
	return out, outBytes, more
}

// unencodableTotal is the number of events dropped as unserializable.
func (c *fairCollector) unencodableTotal() int64 {
	var n int64
	for _, s := range c.sources {
		n += s.unencodable
	}
	return n
}

// eventSize is the JSON wire size of ev (plus a separator), or false when the
// event cannot be serialized (a permanent error for that event alone).
func eventSize(ev *protocol.TelemetryEvent) (int64, bool) {
	b, err := json.Marshal(ev)
	if err != nil {
		return 0, false
	}
	return int64(len(b)) + 1, true
}
