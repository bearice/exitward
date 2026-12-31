package conntrack

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/bearice/exitward/internal/adapters/adapterhealth"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// ---------------------------------------------------------------------------
// Synthetic ctnetlink frame builder (mirrors kernel ctnetlink_conntrack_event).

type testFlow struct {
	msg          uint8
	family       uint8
	orig, reply  Tuple
	id           uint32
	status       uint32
	mark         uint32
	tcpState     int // -1 = absent
	origCtr      *Counters
	replyCtr     *Counters
	counters32   bool
	start, stop  uint64
	withTimestmp bool
}

func buildFrame(tf testFlow) []byte {
	var ab attrBuilder
	ab.tuple(ctaTupleOrig, tf.orig)
	ab.tuple(ctaTupleReply, tf.reply)
	ab.be32(ctaStatus, tf.status)
	if tf.tcpState >= 0 {
		ab.nested(ctaProtoinfo, func(p *attrBuilder) {
			p.nested(ctaProtoinfoTCP, func(t *attrBuilder) {
				t.u8(ctaProtoinfoTCPState, uint8(tf.tcpState))
				t.u8(2, 7) // CTA_PROTOINFO_TCP_WSCALE_ORIGINAL (ignored)
			})
		})
	}
	putCtr := func(typ uint16, c *Counters) {
		if c == nil {
			return
		}
		ab.nested(typ, func(cb *attrBuilder) {
			if tf.counters32 {
				cb.be32(ctaCounters32Packets, uint32(c.Packets))
				cb.be32(ctaCounters32Bytes, uint32(c.Bytes))
			} else {
				cb.be64(ctaCountersPackets, c.Packets)
				cb.be64(ctaCountersBytes, c.Bytes)
			}
		})
	}
	putCtr(ctaCountersOrig, tf.origCtr)
	putCtr(ctaCountersReply, tf.replyCtr)
	ab.be32(ctaMark, tf.mark)
	ab.be32(ctaID, tf.id)
	if tf.withTimestmp {
		ab.nested(ctaTimestamp, func(t *attrBuilder) {
			t.be64(ctaTimestampStart, tf.start)
			if tf.stop > 0 {
				t.be64(ctaTimestampStop, tf.stop)
			}
		})
	}
	return buildCTMessage(tf.msg, 0, 0, tf.family, ab.b)
}

func tup(proto uint8, src string, sport uint16, dst string, dport uint16) Tuple {
	return Tuple{Proto: proto, Src: netip.MustParseAddr(src), SrcPort: sport, Dst: netip.MustParseAddr(dst), DstPort: dport}
}

func inverse(t Tuple) Tuple {
	return Tuple{Proto: t.Proto, Src: t.Dst, SrcPort: t.DstPort, Dst: t.Src, DstPort: t.SrcPort}
}

const (
	t0ns = uint64(1767225600) * 1e9 // 2026-01-01T00:00:00Z
)

func newTestWatcher(t *testing.T, emitNew bool, maxQueue int) *Watcher {
	t.Helper()
	w, err := NewWatcher(Config{
		LocalCIDRs:       []string{"192.0.2.0/24", "2001:db8:1::/64"},
		EmitNew:          emitNew,
		MaxQueuedEvents:  maxQueue,
		SensorInstanceID: "sensor-1",
		SensorRunID:      "run-1",
		CapturePoint:     "lan0",
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// ---------------------------------------------------------------------------
// Wire parser

// TestParseHandcraftedIPv4TCPFrame decodes raw bytes assembled by hand (not
// via the shared encoder) so the parser is validated against the wire layout.
func TestParseHandcraftedIPv4TCPFrame(t *testing.T) {
	ne := binary.NativeEndian
	attr := func(typ uint16, val []byte) []byte {
		l := 4 + len(val)
		b := make([]byte, align4(l))
		ne.PutUint16(b[0:2], uint16(l))
		ne.PutUint16(b[2:4], typ)
		copy(b[4:], val)
		return b
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	ipAttrs := cat(attr(ctaIPV4Src, []byte{192, 0, 2, 10}), attr(ctaIPV4Dst, []byte{198, 51, 100, 7}))
	protoAttrs := cat(attr(ctaProtoNum, []byte{6}), attr(ctaProtoSrcPort, []byte{0xc3, 0x50}), attr(ctaProtoDstPort, []byte{0x01, 0xbb}))
	tupleOrig := attr(ctaTupleOrig|nlaFNested, cat(attr(ctaTupleIP|nlaFNested, ipAttrs), attr(ctaTupleProto|nlaFNested, protoAttrs)))
	id := attr(ctaID|nlaFNetByteor, []byte{0x12, 0x34, 0x56, 0x78})
	ctr := attr(ctaCountersOrig|nlaFNested, cat(
		attr(ctaCountersPackets, []byte{0, 0, 0, 0, 0, 0, 0, 3}),
		attr(ctaCountersBytes, []byte{0, 0, 0, 1, 0, 0, 0, 0}), // 2^32 bytes: needs 64-bit
	))
	tcp := attr(ctaProtoinfo|nlaFNested, attr(ctaProtoinfoTCP|nlaFNested, attr(ctaProtoinfoTCPState, []byte{3})))
	body := cat([]byte{afInet, 0, 0, 0}, tupleOrig, id, ctr, tcp)
	hdr := make([]byte, 16)
	ne.PutUint32(hdr[0:4], uint32(16+len(body)))
	ne.PutUint16(hdr[4:6], 1<<8|ipctnlMsgCTDelete)
	frame := append(hdr, body...)

	res := ParseMessages(frame)
	if res.Malformed != 0 || len(res.Flows) != 1 {
		t.Fatalf("unexpected parse result: %+v", res)
	}
	f := res.Flows[0]
	if f.Type != MsgDestroy || f.Family != afInet || !f.HasID || f.ID != 0x12345678 {
		t.Fatalf("header fields: %+v", f)
	}
	want := tup(ProtoTCP, "192.0.2.10", 50000, "198.51.100.7", 443)
	if f.Orig != want {
		t.Fatalf("orig tuple = %+v want %+v", f.Orig, want)
	}
	if f.OrigCounters.Packets != 3 || f.OrigCounters.Bytes != 1<<32 || !f.HasCounters {
		t.Fatalf("counters = %+v", f.OrigCounters)
	}
	if !f.HasTCPState || TCPStateName(f.TCPState) != "ESTABLISHED" {
		t.Fatalf("tcp state = %d", f.TCPState)
	}
}

func TestParseIPv6UDPAndMultipleMessages(t *testing.T) {
	orig := tup(ProtoUDP, "2001:db8:1::abcd", 40000, "2001:db8:ffff::53", 443)
	f1 := buildFrame(testFlow{msg: ipctnlMsgCTNew, family: afInet6, orig: orig, reply: inverse(orig), id: 7, tcpState: -1,
		withTimestmp: true, start: t0ns})
	f2 := buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet6, orig: orig, reply: inverse(orig), id: 7, tcpState: -1,
		origCtr: &Counters{Packets: 10, Bytes: 1200}, replyCtr: &Counters{Packets: 12, Bytes: 9000},
		withTimestmp: true, start: t0ns, stop: t0ns + 5e9, mark: 0x2a})
	// A non-ctnetlink message (other subsystem) and an IPCTNL_MSG_CT_GET are ignored.
	other := buildCTMessage(0, 0, 0, afInet, nil)
	binary.NativeEndian.PutUint16(other[4:6], 2<<8) // NFNL_SUBSYS_CTNETLINK_EXP
	get := buildCTMessage(ipctnlMsgCTGet, 0, 0, afInet, nil)
	res := ParseMessages(bytes.Join([][]byte{f1, other, get, f2}, nil))
	if res.Malformed != 0 || len(res.Flows) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	n, d := res.Flows[0], res.Flows[1]
	if n.Type != MsgNew || d.Type != MsgDestroy {
		t.Fatalf("types: %v %v", n.Type, d.Type)
	}
	if d.Orig != orig || d.Reply != inverse(orig) || d.Mark != 0x2a {
		t.Fatalf("destroy tuple/mark: %+v", d)
	}
	if d.ReplyCounters.Bytes != 9000 || d.OrigCounters.Packets != 10 {
		t.Fatalf("destroy counters: %+v %+v", d.OrigCounters, d.ReplyCounters)
	}
	if !d.Start.Equal(time.Unix(0, int64(t0ns))) || d.Stop.Sub(d.Start) != 5*time.Second {
		t.Fatalf("timestamps: %v %v", d.Start, d.Stop)
	}
	if d.NATTranslated() {
		t.Fatal("un-NATed flow reported as translated")
	}
}

func TestParseCounters32Fallback(t *testing.T) {
	orig := tup(ProtoTCP, "192.0.2.10", 1234, "198.51.100.7", 80)
	fr := buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet, orig: orig, reply: inverse(orig), id: 1, tcpState: -1,
		origCtr: &Counters{Packets: 4, Bytes: 400}, replyCtr: &Counters{Packets: 5, Bytes: 500}, counters32: true})
	res := ParseMessages(fr)
	if len(res.Flows) != 1 {
		t.Fatalf("%+v", res)
	}
	f := res.Flows[0]
	if f.OrigCounters != (Counters{4, 400}) || f.ReplyCounters != (Counters{5, 500}) {
		t.Fatalf("32-bit counters: %+v %+v", f.OrigCounters, f.ReplyCounters)
	}
}

func TestParseMalformedFrames(t *testing.T) {
	orig := tup(ProtoTCP, "192.0.2.10", 1234, "198.51.100.7", 80)
	good := buildFrame(testFlow{msg: ipctnlMsgCTNew, family: afInet, orig: orig, reply: inverse(orig), id: 1, tcpState: 1})

	// Attribute length overruns the message.
	bad := append([]byte(nil), good...)
	binary.NativeEndian.PutUint16(bad[nlmsgHdrLen+nfgenmsgLen:], 0xfff0)
	res := ParseMessages(append(bad, good...))
	if res.Malformed != 1 || len(res.Flows) != 1 {
		t.Fatalf("overrun attr: %+v", res)
	}

	// Message missing the original tuple.
	empty := buildCTMessage(ipctnlMsgCTNew, 0, 0, afInet, nil)
	if res := ParseMessages(empty); res.Malformed != 1 || len(res.Flows) != 0 {
		t.Fatalf("missing tuple: %+v", res)
	}

	// Truncated netlink header length.
	if res := ParseMessages(good[:len(good)-4]); res.Malformed != 1 || len(res.Flows) != 0 {
		t.Fatalf("truncated: %+v", res)
	}

	// Bad IPv4 address length.
	var ab attrBuilder
	ab.nested(ctaTupleOrig, func(tb *attrBuilder) {
		tb.nested(ctaTupleIP, func(ip *attrBuilder) { ip.put(ctaIPV4Src, []byte{1, 2, 3}) })
	})
	if res := ParseMessages(buildCTMessage(ipctnlMsgCTNew, 0, 0, afInet, ab.b)); res.Malformed != 1 {
		t.Fatalf("bad addr len: %+v", res)
	}

	// Garbage never panics.
	for n := 0; n < len(good); n++ {
		_ = ParseMessages(good[:n])
	}
}

func TestTCPStateNames(t *testing.T) {
	want := map[uint8]string{0: "NONE", 1: "SYN_SENT", 2: "SYN_RECV", 3: "ESTABLISHED", 4: "FIN_WAIT",
		5: "CLOSE_WAIT", 6: "LAST_ACK", 7: "TIME_WAIT", 8: "CLOSE", 9: "SYN_SENT2", 42: "UNKNOWN_42"}
	for v, name := range want {
		if got := TCPStateName(v); got != name {
			t.Errorf("TCPStateName(%d) = %q want %q", v, got, name)
		}
	}
	orig := tup(ProtoTCP, "192.0.2.10", 1234, "198.51.100.7", 443)
	for v, name := range want {
		res := ParseMessages(buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet, orig: orig, reply: inverse(orig), id: 1, tcpState: int(v)}))
		if len(res.Flows) != 1 || TCPStateName(res.Flows[0].TCPState) != name {
			t.Errorf("parsed state %d: %+v", v, res)
		}
	}
}

// ---------------------------------------------------------------------------
// NAT detection

func TestNATDetection(t *testing.T) {
	orig := tup(ProtoTCP, "192.0.2.10", 50000, "198.51.100.7", 443)

	// SNAT/masquerade: reply destination is the gateway's public address/port.
	snatReply := tup(ProtoTCP, "198.51.100.7", 443, "203.0.113.1", 61000)
	f := Flow{Family: afInet, Orig: orig, Reply: snatReply}
	if !f.NATTranslated() {
		t.Fatal("SNAT not detected")
	}
	if a, p := f.PreNATSource(); a.String() != "192.0.2.10" || p != 50000 {
		t.Fatalf("pre-NAT source %v:%d", a, p)
	}
	if a, p := f.PostNATDestination(); a.String() != "198.51.100.7" || p != 443 {
		t.Fatalf("post-NAT dst %v:%d", a, p)
	}

	// DNAT (e.g. transparent redirect to another upstream): reply source differs.
	dnatReply := tup(ProtoTCP, "198.51.100.99", 8443, "192.0.2.10", 50000)
	f = Flow{Family: afInet, Orig: orig, Reply: dnatReply}
	if !f.NATTranslated() {
		t.Fatal("DNAT not detected")
	}
	if a, p := f.PostNATDestination(); a.String() != "198.51.100.99" || p != 8443 {
		t.Fatalf("post-DNAT dst %v:%d", a, p)
	}

	// Port-only SNAT rewrite.
	f = Flow{Family: afInet, Orig: orig, Reply: tup(ProtoTCP, "198.51.100.7", 443, "192.0.2.10", 50001)}
	if !f.NATTranslated() {
		t.Fatal("port-only NAT not detected")
	}

	// Status bit alone.
	f = Flow{Family: afInet, Orig: orig, Reply: inverse(orig), Status: ipsSrcNAT}
	if !f.NATTranslated() {
		t.Fatal("IPS_SRC_NAT not honored")
	}

	// No NAT.
	f = Flow{Family: afInet, Orig: orig, Reply: inverse(orig)}
	if f.NATTranslated() {
		t.Fatal("false NAT positive")
	}

	// End-to-end through the wire and watcher: SNAT egress keeps the pre-NAT
	// LAN source and marks nat_translated.
	w := newTestWatcher(t, false, 0)
	fr := buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet, orig: orig, reply: snatReply, id: 99, tcpState: 7,
		status: ipsSrcNAT, origCtr: &Counters{1, 100}, replyCtr: &Counters{2, 200}})
	if n := w.Ingest(ParseMessages(fr).Flows, time.Now()); n != 1 {
		t.Fatalf("ingest = %d", n)
	}
	ev := w.Drain(10)[0]
	if ev.Flow.SrcIP != "192.0.2.10" || ev.Flow.DstIP != "198.51.100.7" || !ev.Flow.NATTranslated || ev.Flow.TCPState != "TIME_WAIT" {
		t.Fatalf("SNAT flow summary: %+v", ev.Flow)
	}
}

// ---------------------------------------------------------------------------
// Watcher: egress filtering, event shape, NEW/DESTROY, bounded queue

func TestEgressFiltering(t *testing.T) {
	w := newTestWatcher(t, true, 0)
	mk := func(src, dst string) Flow {
		o := tup(ProtoTCP, src, 40000, dst, 443)
		return Flow{Type: MsgDestroy, Family: afInet6, HasID: true, ID: 1, Orig: o, Reply: inverse(o)}
	}
	mk4 := func(src, dst string) Flow {
		f := mk(src, dst)
		f.Family = afInet
		return f
	}
	cases := []struct {
		name string
		f    Flow
		want bool
	}{
		{"lan to public v4", mk4("192.0.2.10", "198.51.100.7"), true},
		{"lan to public v6", mk("2001:db8:1::10", "2001:db8:ffff::1111"), true},
		{"inbound public to lan", mk4("198.51.100.7", "192.0.2.10"), false},
		{"east-west", mk4("192.0.2.10", "192.0.2.20"), false},
		{"lan to rfc1918", mk4("192.0.2.10", "10.0.0.1"), false},
		{"lan to loopback", mk4("192.0.2.10", "127.0.0.1"), false},
		{"lan to multicast", mk4("192.0.2.10", "224.0.0.251"), false},
		{"lan to cgnat", mk4("192.0.2.10", "100.64.0.1"), false},
		{"lan v6 to link-local", mk("2001:db8:1::10", "fe80::1"), false},
		{"non-local source", mk4("203.0.113.9", "198.51.100.7"), false},
		{"unknown family", func() Flow { f := mk4("192.0.2.10", "198.51.100.7"); f.Family = 7; return f }(), false},
	}
	for _, c := range cases {
		got := w.Ingest([]Flow{c.f}, time.Now()) == 1
		if got != c.want {
			t.Errorf("%s: accepted=%v want %v", c.name, got, c.want)
		}
	}
	w.Drain(0)

	// Without local_cidrs only the public-destination rule applies.
	open, _ := NewWatcher(Config{})
	if open.Ingest([]Flow{mk4("203.0.113.9", "198.51.100.7")}, time.Now()) != 1 {
		t.Fatal("no local_cidrs: public dst should be accepted")
	}
	if open.Ingest([]Flow{mk4("203.0.113.9", "10.1.1.1")}, time.Now()) != 0 {
		t.Fatal("no local_cidrs: private dst should be rejected")
	}
	if _, err := NewWatcher(Config{LocalCIDRs: []string{"bogus"}}); err == nil {
		t.Fatal("expected bad cidr error")
	}
}

func TestDestroyOnlyByDefaultAndEventShape(t *testing.T) {
	w := newTestWatcher(t, false, 0)
	orig := tup(ProtoTCP, "192.0.2.10", 50000, "198.51.100.7", 443)
	newFr := buildFrame(testFlow{msg: ipctnlMsgCTNew, family: afInet, orig: orig, reply: inverse(orig), id: 4242, tcpState: 1,
		withTimestmp: true, start: t0ns})
	delFr := buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet, orig: orig, reply: inverse(orig), id: 4242, tcpState: 8,
		origCtr: &Counters{Packets: 12, Bytes: 3456}, replyCtr: &Counters{Packets: 20, Bytes: 98765},
		withTimestmp: true, start: t0ns, stop: t0ns + 61500e6})
	now := time.Unix(1767225700, 0).UTC()

	if n := w.Ingest(ParseMessages(newFr).Flows, now); n != 0 {
		t.Fatalf("NEW must not emit when emit_new=false, got %d", n)
	}
	if n := w.Ingest(ParseMessages(delFr).Flows, now); n != 1 {
		t.Fatalf("DESTROY must emit, got %d", n)
	}
	evs := w.Drain(10)
	if len(evs) != 1 {
		t.Fatalf("drained %d", len(evs))
	}
	ev := evs[0]
	if ev.Kind != protocol.EventKindFlowSummary || ev.SensorInstanceID != "sensor-1" || ev.SensorRunID != "run-1" || ev.CapturePoint != "lan0" {
		t.Fatalf("envelope: %+v", ev)
	}
	if ev.SensorFlowID != "ct-4242-1767225600000000000" || len(ev.EventID) != 35 {
		t.Fatalf("ids: flow=%q event=%q", ev.SensorFlowID, ev.EventID)
	}
	fs := ev.Flow
	if fs.SrcIP != "192.0.2.10" || fs.SrcPort != 50000 || fs.DstIP != "198.51.100.7" || fs.DstPort != 443 || fs.L4Proto != "tcp" {
		t.Fatalf("tuple: %+v", fs)
	}
	if fs.BytesOut != 3456 || fs.BytesIn != 98765 || fs.PacketsOut != 12 || fs.PacketsIn != 20 {
		t.Fatalf("counters: %+v", fs)
	}
	if fs.State != "closed" || fs.TCPState != "CLOSE" || fs.NATTranslated || fs.DurationSec != 61 {
		t.Fatalf("state/duration: %+v", fs)
	}
	if !fs.StartedAt.Equal(time.Unix(1767225600, 0)) || !fs.EndedAt.Equal(time.Unix(1767225661, 500e6)) {
		t.Fatalf("times: %v %v", fs.StartedAt, fs.EndedAt)
	}
	if !ev.ObservedAt.Equal(now) {
		t.Fatalf("observed_at %v", ev.ObservedAt)
	}
	batch := protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "b", BatchSeq: 1, Events: evs}
	batch.PayloadSHA256, _ = protocol.ComputeEventsHash(evs)
	if err := batch.Validate(500, 64); err != nil {
		t.Fatalf("emitted event fails server validation: %v", err)
	}
}

func TestEmitNewSharesFlowIDWithoutKernelTimestamps(t *testing.T) {
	w := newTestWatcher(t, true, 0)
	orig := tup(ProtoUDP, "192.0.2.10", 5353, "198.51.100.7", 443)
	t1 := time.Unix(1767225600, 0).UTC()
	t2 := t1.Add(30 * time.Second)
	newFr := buildFrame(testFlow{msg: ipctnlMsgCTNew, family: afInet, orig: orig, reply: inverse(orig), id: 9, tcpState: -1})
	delFr := buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet, orig: orig, reply: inverse(orig), id: 9, tcpState: -1,
		origCtr: &Counters{1, 80}, replyCtr: &Counters{1, 120}})
	w.Ingest(ParseMessages(newFr).Flows, t1)
	w.Ingest(ParseMessages(delFr).Flows, t2)
	evs := w.Drain(0)
	if len(evs) != 2 {
		t.Fatalf("want NEW+DESTROY, got %d", len(evs))
	}
	if evs[0].Flow.State != "active" || evs[1].Flow.State != "closed" {
		t.Fatalf("states %q %q", evs[0].Flow.State, evs[1].Flow.State)
	}
	if evs[0].SensorFlowID != evs[1].SensorFlowID || evs[0].EventID == evs[1].EventID {
		t.Fatalf("flow ids %q %q / event ids %q %q", evs[0].SensorFlowID, evs[1].SensorFlowID, evs[0].EventID, evs[1].EventID)
	}
	if evs[1].Flow.DurationSec != 30 || !evs[1].Flow.StartedAt.Equal(t1) || evs[1].Flow.L4Proto != "udp" || evs[1].Flow.TCPState != "" {
		t.Fatalf("destroy summary: %+v", evs[1].Flow)
	}
	if len(w.startCache) != 0 {
		t.Fatalf("start cache not released: %d", len(w.startCache))
	}
}

func TestStartCacheIsBounded(t *testing.T) {
	w := newTestWatcher(t, false, 2) // cache cap = 2*16
	base := tup(ProtoTCP, "192.0.2.10", 1, "198.51.100.7", 443)
	for i := 0; i < 500; i++ {
		f := Flow{Type: MsgNew, Family: afInet, HasID: true, ID: uint32(i), Orig: base, Reply: inverse(base)}
		w.Ingest([]Flow{f}, time.Now())
	}
	if len(w.startCache) > 2*startCacheFactor {
		t.Fatalf("start cache grew to %d", len(w.startCache))
	}
}

func TestBoundedQueueDropsNewest(t *testing.T) {
	w := newTestWatcher(t, false, 3)
	var flows []Flow
	for i := 0; i < 5; i++ {
		o := tup(ProtoTCP, "192.0.2.10", uint16(1000+i), "198.51.100.7", 443)
		flows = append(flows, Flow{Type: MsgDestroy, Family: afInet, HasID: true, ID: uint32(i), Orig: o, Reply: inverse(o),
			Start: time.Unix(1767225600, 0)})
	}
	if n := w.Ingest(flows, time.Now()); n != 3 {
		t.Fatalf("enqueued %d want 3", n)
	}
	if w.QueueDrops() != 2 || w.Drops() != 2 || w.EventsRead() != 3 {
		t.Fatalf("drops=%d queue=%d read=%d", w.Drops(), w.QueueDrops(), w.EventsRead())
	}
	evs := w.Drain(2)
	if len(evs) != 2 || evs[0].Flow.SrcPort != 1000 || evs[1].Flow.SrcPort != 1001 {
		t.Fatalf("oldest must be kept in order: %+v", evs)
	}
	// Room freed: new events enqueue again.
	if n := w.Ingest(flows[3:4], time.Now()); n != 1 {
		t.Fatalf("after drain enqueued %d", n)
	}
	if got := w.Drain(0); len(got) != 2 || got[0].Flow.SrcPort != 1002 || got[1].Flow.SrcPort != 1003 {
		t.Fatalf("remaining: %+v", got)
	}
	// Two drops are below the loss minimum (3): visible, not degraded.
	st := w.Status()
	if st.Name != AdapterName || st.Status != "ok" || st.Drops != 2 || st.Counters["queue_drops"] != 2 {
		t.Fatalf("status: %+v", st)
	}
}

func TestStatusLossRate(t *testing.T) {
	w, err := NewWatcher(Config{LocalCIDRs: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	set := func(events, kernel, queue int64) {
		w.mu.Lock()
		w.eventsRead, w.kernelDrops, w.queueDrops = events, kernel, queue
		w.mu.Unlock()
	}
	// ENOBUFS overruns are judged by count alone: 3 overruns degrade even
	// among a million events (each may have lost many events).
	set(1_000_000, 2, 0)
	if st := w.StatusAt(now); st.Status != "ok" {
		t.Fatalf("2 overruns: %+v", st)
	}
	set(1_000_000, 3, 0)
	st := w.StatusAt(now)
	if st.Status != "degraded" || !strings.Contains(st.Reason, "kernel ENOBUFS overruns: 3 in the last 10m0s") {
		t.Fatalf("3 overruns: %+v", st)
	}
	// Overruns stop; the window slides past them.
	set(2_000_000, 3, 0)
	if st := w.StatusAt(now.Add(11 * time.Minute)); st.Status != "ok" || st.Drops != 3 {
		t.Fatalf("overruns must age out: %+v", st)
	}
	// Queue drops use count plus ratio: 5 among 100000 events stay ok,
	// 5 among 50 degrade.
	set(2_100_000, 3, 5)
	if st := w.StatusAt(now.Add(12 * time.Minute)); st.Status != "ok" {
		t.Fatalf("low queue drop rate: %+v", st)
	}
	q, _ := NewWatcher(Config{})
	q.mu.Lock()
	q.eventsRead, q.queueDrops = 50, 5
	q.mu.Unlock()
	if st := q.StatusAt(now); st.Status != "degraded" || !strings.Contains(st.Reason, "queue drops: 5 of 55") {
		t.Fatalf("material queue drops: %+v", st)
	}
	// A custom policy applies.
	w2, _ := NewWatcher(Config{LossPolicy: adapterhealth.ErrorPolicy{MinCount: 1, Ratio: 0.0001}})
	w2.mu.Lock()
	w2.eventsRead, w2.queueDrops = 10, 1
	w2.mu.Unlock()
	if st := w2.StatusAt(now); st.Status != "degraded" {
		t.Fatalf("custom policy: %+v", st)
	}
}

// ---------------------------------------------------------------------------
// Receive loop: ENOBUFS recovery, timeouts, errors, shutdown

func TestClassifyRecvError(t *testing.T) {
	if classifyRecvError(syscall.EAGAIN) != recvRetry || classifyRecvError(syscall.EINTR) != recvRetry {
		t.Fatal("EAGAIN/EINTR should retry")
	}
	if classifyRecvError(syscall.ENOBUFS) != recvOverrun {
		t.Fatal("ENOBUFS should be overrun")
	}
	if classifyRecvError(syscall.EBADF) != recvBackoff {
		t.Fatal("EBADF should back off")
	}
}

func TestRunLoopENOBUFSRecoveryAndShutdown(t *testing.T) {
	w := newTestWatcher(t, false, 0)
	orig := tup(ProtoTCP, "192.0.2.10", 50000, "198.51.100.7", 443)
	frame := func(id uint32) []byte {
		return buildFrame(testFlow{msg: ipctnlMsgCTDelete, family: afInet, orig: orig, reply: inverse(orig), id: id, tcpState: 3,
			withTimestmp: true, start: t0ns + uint64(id)})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type step struct {
		data []byte
		err  error
	}
	steps := []step{
		{data: frame(1)},
		{err: syscall.ENOBUFS},
		{err: syscall.EAGAIN},
		{err: syscall.ENOBUFS},
		{data: frame(2)},
		{err: syscall.EBADF}, // sets last error, backs off, then recovers
		{data: frame(3)},
	}
	var mu sync.Mutex
	i := 0
	sawError := make(chan string, 1)
	recv := func(buf []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if i == len(steps) {
			cancel()
			return 0, syscall.EAGAIN
		}
		s := steps[i]
		i++
		if i == 7 { // about to deliver frame(3): capture error state from EBADF
			sawError <- w.LastError()
		}
		if s.err != nil {
			return 0, s.err
		}
		return copy(buf, s.data), nil
	}
	done := make(chan struct{})
	go func() {
		w.runLoop(ctx, recv, time.Millisecond, func() time.Time { return time.Unix(1767225700, 0) })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runLoop did not stop after cancel")
	}
	if e := <-sawError; e == "" {
		t.Fatal("EBADF should set last error")
	}
	if w.KernelDrops() != 2 {
		t.Fatalf("kernel drops = %d", w.KernelDrops())
	}
	if w.LastError() != "" {
		t.Fatalf("last error should clear after successful read: %q", w.LastError())
	}
	evs := w.Drain(0)
	if len(evs) != 3 {
		t.Fatalf("all frames around ENOBUFS must be processed, got %d", len(evs))
	}
	st := w.Status()
	if st.Status != "ok" || st.Drops != 2 || st.EventsRead != 3 || st.Counters["kernel_drops"] != 2 {
		t.Fatalf("status after ENOBUFS: %+v", st)
	}
	raw, _ := json.Marshal(st)
	if !bytes.Contains(raw, []byte(`"name":"conntrack_netlink"`)) || !bytes.Contains(raw, []byte(`"drops":2`)) {
		t.Fatalf("status json: %s", raw)
	}
}

func TestStatusError(t *testing.T) {
	w := newTestWatcher(t, false, 0)
	w.setLastError(errors.New("socket: operation not permitted"))
	if st := w.Status(); st.Status != "error" || st.LastError == "" {
		t.Fatalf("status: %+v", st)
	}
	if st := newTestWatcher(t, false, 0).Status(); st.Status != "ok" || st.Drops != 0 {
		t.Fatalf("fresh status: %+v", st)
	}
}

// ---------------------------------------------------------------------------
// Phase 3: IPCTNL_MSG_CT_DELETE serialization

func TestBuildDeleteMessageIPv4GoldenBytes(t *testing.T) {
	orig := tup(ProtoTCP, "192.0.2.10", 50000, "198.51.100.7", 443)
	msg, err := BuildDeleteMessage(orig, 0x01020304)
	if err != nil {
		t.Fatal(err)
	}
	ne := binary.NativeEndian
	want := make([]byte, 0, 80)
	u16 := func(v uint16) []byte { b := make([]byte, 2); ne.PutUint16(b, v); return b }
	u32 := func(v uint32) []byte { b := make([]byte, 4); ne.PutUint32(b, v); return b }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	ipNest := cat(u16(4+8+8), u16(ctaTupleIP|nlaFNested),
		u16(8), u16(ctaIPV4Src), []byte{192, 0, 2, 10},
		u16(8), u16(ctaIPV4Dst), []byte{198, 51, 100, 7})
	protoNest := cat(u16(4+8+8+8), u16(ctaTupleProto|nlaFNested),
		u16(5), u16(ctaProtoNum), []byte{6, 0, 0, 0},
		u16(6), u16(ctaProtoSrcPort), []byte{0xc3, 0x50, 0, 0},
		u16(6), u16(ctaProtoDstPort), []byte{0x01, 0xbb, 0, 0})
	tuple := cat(u16(uint16(4+len(ipNest)+len(protoNest))), u16(ctaTupleOrig|nlaFNested), ipNest, protoNest)
	body := cat([]byte{afInet, nfnetlinkV0, 0, 0}, tuple)
	want = cat(want, u32(uint32(16+len(body))), u16(1<<8|ipctnlMsgCTDelete), u16(nlmFRequest|nlmFAck), u32(0x01020304), u32(0), body)
	if !bytes.Equal(msg, want) {
		t.Fatalf("delete message mismatch\n got %x\nwant %x", msg, want)
	}
}

func TestBuildDeleteMessageRoundTripAndValidation(t *testing.T) {
	for _, orig := range []Tuple{
		tup(ProtoTCP, "2001:db8:1::10", 40000, "2001:db8:ffff::1", 443),
		tup(ProtoUDP, "192.0.2.10", 5000, "198.51.100.7", 53),
		tup(ProtoTCP, "::ffff:192.0.2.10", 1, "::ffff:198.51.100.7", 2), // mapped -> v4
	} {
		msg, err := BuildDeleteMessage(orig, 5)
		if err != nil {
			t.Fatal(err)
		}
		if binary.NativeEndian.Uint16(msg[6:8]) != nlmFRequest|nlmFAck {
			t.Fatal("flags")
		}
		// Re-parse the request as a ctnetlink message (DELETE type) to verify the tuple.
		res := ParseMessages(msg)
		if len(res.Flows) != 1 {
			t.Fatalf("round trip: %+v", res)
		}
		got := res.Flows[0]
		wantFam := uint8(afInet6)
		if orig.Src.Unmap().Is4() {
			wantFam = afInet
		}
		want := orig
		want.Src, want.Dst = orig.Src.Unmap(), orig.Dst.Unmap()
		if got.Type != MsgDestroy || got.Family != wantFam || got.Orig != want {
			t.Fatalf("round trip got %+v want %+v fam %d", got.Orig, want, wantFam)
		}
	}
	if _, err := BuildDeleteMessage(tup(ProtoICMP, "192.0.2.10", 0, "198.51.100.7", 0), 1); !errors.Is(err, ErrUnsupportedTuple) {
		t.Fatalf("icmp: %v", err)
	}
	if _, err := BuildDeleteMessage(tup(ProtoTCP, "192.0.2.10", 1, "2001:db8::1", 2), 1); !errors.Is(err, ErrUnsupportedTuple) {
		t.Fatalf("mixed family: %v", err)
	}
	if _, err := BuildDeleteMessage(Tuple{Proto: ProtoTCP}, 1); !errors.Is(err, ErrUnsupportedTuple) {
		t.Fatalf("empty: %v", err)
	}
}

func TestParseDeleteAck(t *testing.T) {
	ack := func(seq uint32, errno int32) []byte {
		b := make([]byte, nlmsgHdrLen+4+nlmsgHdrLen)
		binary.NativeEndian.PutUint32(b[0:4], uint32(len(b)))
		binary.NativeEndian.PutUint16(b[4:6], nlmsgError)
		binary.NativeEndian.PutUint32(b[8:12], seq)
		binary.NativeEndian.PutUint32(b[16:20], uint32(-errno))
		binary.NativeEndian.PutUint32(b[20+8:20+12], seq) // echoed request header
		return b
	}
	if done, err := ParseDeleteAck(ack(7, 0), 7, 0); !done || err != nil {
		t.Fatalf("ack ok: %v %v", done, err)
	}
	if done, err := ParseDeleteAck(ack(7, int32(syscall.ENOENT)), 7, 0); !done || !errors.Is(err, ErrNotFound) {
		t.Fatalf("enoent: %v %v", done, err)
	}
	if done, err := ParseDeleteAck(ack(7, int32(syscall.EPERM)), 7, 0); !done || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("eperm: %v %v", done, err)
	}
	if done, _ := ParseDeleteAck(ack(6, 0), 7, 0); done {
		t.Fatal("stale seq must not complete")
	}
	if done, _ := ParseDeleteAck(nil, 7, 0); done {
		t.Fatal("empty datagram must not complete")
	}
	// L3: a matching header without a complete nlmsgerr must not be success.
	header := make([]byte, nlmsgHdrLen)
	binary.NativeEndian.PutUint32(header, nlmsgHdrLen)
	binary.NativeEndian.PutUint16(header[4:], nlmsgError)
	binary.NativeEndian.PutUint32(header[8:], 33)
	if done, err := ParseDeleteAck(header, 33, 0); !done || err == nil {
		t.Fatalf("header-only ack: done=%v err=%v, want error", done, err)
	}
	short := ack(9, 0)[:nlmsgHdrLen+4]
	binary.NativeEndian.PutUint32(short, uint32(len(short)))
	if done, err := ParseDeleteAck(short, 9, 0); !done || err == nil {
		t.Fatalf("errno without echoed header: done=%v err=%v", done, err)
	}
	// Truncated datagram claiming a longer message.
	trunc := ack(10, 0)
	if done, err := ParseDeleteAck(trunc[:len(trunc)-4], 10, 0); !done || err == nil {
		t.Fatalf("truncated reply: done=%v err=%v", done, err)
	}
	// Linux netlink_ack sets nlmsg_pid to the requester's local port: a
	// realistic nonzero port must complete, a different port is ignored.
	port := ack(11, 0)
	binary.NativeEndian.PutUint32(port[12:16], 12345)
	if done, err := ParseDeleteAck(port, 11, 12345); !done || err != nil {
		t.Fatalf("ack addressed to local port 12345: done=%v err=%v", done, err)
	}
	if done, err := ParseDeleteAck(ack(11, int32(syscall.ENOENT)), 11, 12345); !done || !errors.Is(err, ErrNotFound) {
		t.Fatalf("pid-0 header with known local port: done=%v err=%v", done, err)
	}
	spoof := ack(11, 0)
	binary.NativeEndian.PutUint32(spoof[12:16], 4242)
	if done, _ := ParseDeleteAck(spoof, 11, 12345); done {
		t.Fatal("ack addressed to another port must not complete")
	}
	if done, _ := ParseDeleteAck(port, 11, 0); done {
		t.Fatal("nonzero port with unknown local port must not complete")
	}
	// Positive errno is malformed.
	bad := ack(12, 0)
	binary.NativeEndian.PutUint32(bad[16:20], 5)
	if done, err := ParseDeleteAck(bad, 12, 0); !done || err == nil {
		t.Fatalf("positive errno: done=%v err=%v", done, err)
	}
	// Echoed header seq mismatch.
	mis := ack(13, 0)
	binary.NativeEndian.PutUint32(mis[20+8:20+12], 99)
	if done, err := ParseDeleteAck(mis, 13, 0); !done || err == nil {
		t.Fatalf("echo mismatch: done=%v err=%v", done, err)
	}
}

// TestParseTimestampPadding covers L2: CTA_TIMESTAMP_PAD and unknown nested
// timestamp attributes must not discard a valid flow.
func TestParseTimestampPadding(t *testing.T) {
	var ab attrBuilder
	ab.tuple(ctaTupleOrig, tup(ProtoTCP, "192.0.2.10", 40000, "198.51.100.7", 443))
	ab.tuple(ctaTupleReply, inverse(tup(ProtoTCP, "192.0.2.10", 40000, "198.51.100.7", 443)))
	ab.nested(ctaTimestamp, func(ts *attrBuilder) {
		ts.put(3, nil) // CTA_TIMESTAMP_PAD
		ts.be64(ctaTimestampStart, t0ns)
		ts.put(3, nil)
		ts.be64(ctaTimestampStop, t0ns+5e9)
		ts.put(9, []byte{1, 2}) // unknown future attribute
	})
	res := ParseMessages(buildCTMessage(uint8(MsgDestroy), 0, 0, afInet, ab.b))
	if res.Malformed != 0 || len(res.Flows) != 1 {
		t.Fatalf("padded timestamp: malformed=%d flows=%d", res.Malformed, len(res.Flows))
	}
	f := res.Flows[0]
	if got := f.Stop.Sub(f.Start); got != 5*time.Second {
		t.Fatalf("duration %v", got)
	}
}

func TestDeleterInterface(t *testing.T) {
	var _ Deleter = NewDeleter()
}
