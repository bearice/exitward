package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/protocol"
)

// sizedEvent returns a test event whose encoded size is exactly want bytes.
func sizedEvent(t *testing.T, id string, want int64) protocol.TelemetryEvent {
	t.Helper()
	for pad := 1; pad < 20000; pad++ {
		ev := testEvent(id, pad)
		if sz, _ := eventSize(&ev); sz == want {
			return ev
		}
	}
	t.Fatalf("cannot build %d-byte event", want)
	return protocol.TelemetryEvent{}
}

// TestFairCollectorLargeHeadNotStarved covers H5: a 5,121-byte DNS event
// (larger than its 4,096-byte share but smaller than the 8,192-byte batch)
// at the head of the dnstap queue is staged within a couple of ticks despite
// a continuously backlogged conntrack source, followed by the small events
// queued behind it; no fill ever overshoots the byte budget.
func TestFairCollectorLargeHeadNotStarved(t *testing.T) {
	const budget = 8192
	big := sizedEvent(t, "dns-big", 5121)
	q := &listQueue{evs: []protocol.TelemetryEvent{big, testEvent("dns-small-1", 5), testEvent("dns-small-2", 5)}}
	ct := &fakeQueue{name: "ct", backlog: -1, pad: 5}
	fc := &fairCollector{sources: []*fairSource{
		{name: "conntrack", queue: ct, estBytes: 200},
		{name: "dnstap", queue: q, estBytes: 4096},
	}}
	seen := map[string]int{}
	for tick := 1; tick <= 100; tick++ {
		evs, by, _ := fc.fill(1000, budget, 0) // flushed every tick: fresh budget
		if by > budget {
			t.Fatalf("tick %d staged %d bytes > budget %d", tick, by, budget)
		}
		var sum int64
		for i := range evs {
			sz, _ := eventSize(&evs[i])
			sum += sz
			if evs[i].EventID == "dns-big" || evs[i].EventID == "dns-small-1" || evs[i].EventID == "dns-small-2" {
				seen[evs[i].EventID] = tick
			}
		}
		if sum != by {
			t.Fatalf("tick %d reported %d bytes, actual %d", tick, by, sum)
		}
	}
	for _, id := range []string{"dns-big", "dns-small-1", "dns-small-2"} {
		if tk, ok := seen[id]; !ok || tk > 3 {
			t.Fatalf("%s staged at tick %d (seen=%v), want within 3 ticks", id, tk, seen)
		}
	}
	if seen["dns-small-1"] < seen["dns-big"] {
		t.Fatalf("FIFO order broken: %v", seen)
	}
}

// eveReader adapts a real follower the way the agent does: the read starts
// at the staged cursor and only advances it past events actually returned.
func eveReader(f *suricata.Follower, cur *suricata.Cursor) readFunc {
	return func(maxEvents int, maxBytes int64, allow bool) ([]protocol.TelemetryEvent, bool, bool) {
		res, err := f.ReadBatchLimited(*cur, suricata.ReadLimits{MaxEvents: maxEvents, MaxBytes: maxBytes, EventSize: eventSize, AllowOversizeFirst: allow})
		if err != nil {
			panic(err)
		}
		*cur = res.Cursor
		return res.Events, res.HasMore, res.Refused
	}
}

// TestEVEStrictByteBudget covers H5: with events already staged, the real
// EVE follower never stages an event whose encoded size overshoots the
// remaining budget and never moves its cursor past it; the event carries
// over intact to the next batch.
func TestEVEStrictByteBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	var lines string
	for i := 0; i < 3; i++ {
		lines += fmt.Sprintf(`{"timestamp":"2026-12-28T10:01:0%d.000000+0000","flow_id":%d,"event_type":"alert","src_ip":"192.0.2.10","src_port":5100%d,"dest_ip":"203.0.113.50","dest_port":443,"proto":"TCP","alert":{"signature_id":900123,"signature":"Test C2","category":"Malware","severity":1}}`, i, i+1, i) + "\n"
	}
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := suricata.NewFollower(path, "sensor-a", "run-1", "lan-pre-nat", []string{"192.0.2.0/24"}, 1<<20, suricata.Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := suricata.Cursor{}
	probe, err := f.ReadBatchLimited(start, suricata.ReadLimits{MaxEvents: 1, MaxBytes: 1 << 20, EventSize: eventSize})
	if err != nil || len(probe.Events) != 1 {
		t.Fatalf("probe: %v %d", err, len(probe.Events))
	}
	evSize, _ := eventSize(&probe.Events[0])
	start.Inode = probe.Cursor.Inode

	// One event already staged, only 100 bytes left: nothing is read and
	// the cursor does not move.
	cur := start
	fc := &fairCollector{sources: []*fairSource{{name: "eve", read: eveReader(f, &cur)}}}
	evs, by, more := fc.fill(100, 100, 1)
	if len(evs) != 0 || by != 0 || !more || cur.Offset != 0 {
		t.Fatalf("staged>0 overshoot: evs=%d bytes=%d more=%v cursor=%d", len(evs), by, more, cur.Offset)
	}
	// Room for one and a half events: exactly one is staged; the cursor
	// stops before the second line.
	evs, by, _ = fc.fill(100, evSize+evSize/2, 1)
	if len(evs) != 1 || by != evSize {
		t.Fatalf("partial budget: evs=%d bytes=%d want 1/%d", len(evs), by, evSize)
	}
	firstLine := int64(len(lines) / 3)
	if cur.Offset != firstLine {
		t.Fatalf("cursor %d, want %d (end of first line)", cur.Offset, firstLine)
	}
	// The next batch resumes at the deferred event: no loss, no duplicate.
	evs, _, _ = fc.fill(100, 1<<20, 0)
	if len(evs) != 2 || evs[0].SensorFlowID != "2" || evs[1].SensorFlowID != "3" {
		ids := []string{}
		for _, e := range evs {
			ids = append(ids, e.SensorFlowID)
		}
		t.Fatalf("carry-over: got flows %v, want [2 3]", ids)
	}
	// An event larger than the whole budget is still taken when nothing is
	// staged (no wedge).
	cur = start
	evs, _, _ = fc.fill(100, 10, 0)
	if len(evs) != 1 {
		t.Fatalf("oversize-alone: %d events", len(evs))
	}
}

// bigEVELines builds a DNS response with n A answers and an alert with a
// long signature (both real Suricata EVE lines).
func bigDNSLine(flow, n int) string {
	ans := ""
	for i := 0; i < n; i++ {
		if i > 0 {
			ans += ","
		}
		ans += fmt.Sprintf(`{"rrname":"big.example.org","rrtype":"A","ttl":120,"rdata":"198.51.100.%d"}`, i%250+1)
	}
	return fmt.Sprintf(`{"timestamp":"2026-12-28T10:00:09.000000+0000","flow_id":%d,"event_type":"dns","src_ip":"192.0.2.1","src_port":53,"dest_ip":"192.0.2.10","dest_port":54321,"proto":"UDP","dns":{"version":3,"type":"response","rcode":"NOERROR","queries":[{"rrname":"big.example.org","rrtype":"A"}],"answers":[%s]}}`, flow, ans) + "\n"
}

func bigAlertLine(flow, sigLen int) string {
	sig := ""
	for len(sig) < sigLen {
		sig += "Large Signature Text "
	}
	sig = sig[:sigLen]
	return fmt.Sprintf(`{"timestamp":"2026-12-28T10:01:02.000000+0000","flow_id":%d,"event_type":"alert","src_ip":"192.0.2.10","src_port":51000,"dest_ip":"203.0.113.50","dest_port":443,"proto":"TCP","alert":{"signature_id":900123,"signature":"%s","category":"Malware","severity":1}}`, flow, sig) + "\n"
}

// TestEVELargeEventNotStarvedByConntrack covers H5: a cursor-backed EVE
// line larger than its share (but fitting a fresh 8,192-byte batch) gets
// the same rotating deferred-head priority as queue sources. With a real
// file follower and a continuously backlogged conntrack source, a large DNS
// response, a large alert and a small event behind them all advance
// promptly, no fill overshoots the budget, and the cursor reaches EOF.
func TestEVELargeEventNotStarvedByConntrack(t *testing.T) {
	const budget = 8192
	path := filepath.Join(t.TempDir(), "eve.json")
	dns := bigDNSLine(201, 64)
	alert := bigAlertLine(202, 4700)
	small := bigAlertLine(203, 20)
	if err := os.WriteFile(path, []byte(dns+alert+small), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := suricata.NewFollower(path, "sensor-a", "run-1", "lan-pre-nat", []string{"192.0.2.0/24"}, 1<<20, suricata.Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Measure the encoded sizes of the parsed events.
	probe, err := f.ReadBatchLimited(suricata.Cursor{}, suricata.ReadLimits{MaxEvents: 3, MaxBytes: 1 << 20, EventSize: eventSize})
	if err != nil || len(probe.Events) != 3 {
		t.Fatalf("probe: %v %d", err, len(probe.Events))
	}
	for i, ev := range probe.Events[:2] {
		sz, _ := eventSize(&ev)
		if sz <= budget/2 || sz >= budget {
			t.Fatalf("event %d is %d bytes; want between share %d and budget %d", i, sz, budget/2, budget)
		}
		t.Logf("large EVE event %d: %d bytes", i, sz)
	}

	cur := suricata.Cursor{}
	ct := &fakeQueue{name: "ct", backlog: -1, pad: 5}
	fc := &fairCollector{sources: []*fairSource{
		{name: "conntrack", queue: ct, estBytes: 200},
		{name: "suricata_eve", read: eveReader(f, &cur)},
	}}
	seen := map[string]int{}
	for tick := 1; tick <= 100; tick++ {
		evs, by, _ := fc.fill(1000, budget, 0) // flushed every tick
		if by > budget {
			t.Fatalf("tick %d staged %d bytes > %d", tick, by, budget)
		}
		for _, ev := range evs {
			if ev.SensorFlowID != "" && ev.SensorFlowID[0] == '2' {
				seen[ev.SensorFlowID] = tick
			}
		}
	}
	for _, id := range []string{"201", "202", "203"} {
		if tk, ok := seen[id]; !ok || tk > 6 {
			t.Fatalf("EVE flow %s staged at tick %d (seen=%v, cursor=%d), want within 6 ticks", id, tk, seen, cur.Offset)
		}
	}
	if want := int64(len(dns + alert + small)); cur.Offset != want {
		t.Fatalf("cursor %d, want EOF %d", cur.Offset, want)
	}
	if ct.drained == 0 {
		t.Fatal("conntrack starved")
	}
}
