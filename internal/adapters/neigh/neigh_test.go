package neigh

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildTestNeighMsg(family byte, ifIndex int32, state uint16, dst []byte, lladdr []byte) []byte {
	var attrs []byte
	appendAttr := func(typ uint16, val []byte) {
		if len(val) == 0 {
			return
		}
		al := rtattrLen + len(val)
		b := make([]byte, align4(al))
		binary.NativeEndian.PutUint16(b[0:2], uint16(al))
		binary.NativeEndian.PutUint16(b[2:4], typ)
		copy(b[4:], val)
		attrs = append(attrs, b...)
	}
	appendAttr(ndaDst, dst)
	appendAttr(ndaLLAddr, lladdr)

	totalLen := nlmsgHdrLen + ndmsgLen + len(attrs)
	msg := make([]byte, align4(totalLen))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(totalLen))
	binary.NativeEndian.PutUint16(msg[4:6], rtmNewNeigh)
	msg[16] = family
	binary.NativeEndian.PutUint32(msg[20:24], uint32(ifIndex))
	binary.NativeEndian.PutUint16(msg[24:26], state)
	copy(msg[nlmsgHdrLen+ndmsgLen:], attrs)
	return msg
}

func buildTestDoneMsg() []byte {
	msg := make([]byte, nlmsgHdrLen)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:6], nlmsgDone)
	return msg
}

func TestNetlinkWireParseAndWatcherLifecycle(t *testing.T) {
	req := buildGetNeighRequest(7)
	if len(req) != nlmsgHdrLen+ndmsgLen {
		t.Fatalf("unexpected RTM_GETNEIGH len: %d", len(req))
	}
	if binary.NativeEndian.Uint16(req[4:6]) != rtmGetNeigh {
		t.Fatalf("unexpected request type")
	}

	mac1 := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	mac2 := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x99}
	zeroMAC := []byte{0, 0, 0, 0, 0, 0}

	var stream []byte
	// 1. Valid IPv4 REACHABLE on lan0 (ifIndex 2)
	stream = append(stream, buildTestNeighMsg(afInet, 2, nudReachable, netip.MustParseAddr("192.0.2.10").AsSlice(), mac1)...)
	// 2. Valid IPv6 SLAAC privacy address STALE on lan0
	stream = append(stream, buildTestNeighMsg(afInet6, 2, nudStale, netip.MustParseAddr("2001:db8:1::abcd:1234").AsSlice(), mac1)...)
	// 3. Link-local IPv6 (filtered out by Watcher)
	stream = append(stream, buildTestNeighMsg(afInet6, 2, nudReachable, netip.MustParseAddr("fe80::1234").AsSlice(), mac1)...)
	// 4. FAILED state (ignored by parseNDMsg)
	stream = append(stream, buildTestNeighMsg(afInet, 2, 0x20, netip.MustParseAddr("192.0.2.99").AsSlice(), mac1)...)
	// 5. All-zero MAC (ignored)
	stream = append(stream, buildTestNeighMsg(afInet, 2, nudReachable, netip.MustParseAddr("192.0.2.88").AsSlice(), zeroMAC)...)
	// 6. Wrong interface wan0 (ifIndex 3, filtered out by Watcher)
	stream = append(stream, buildTestNeighMsg(afInet, 3, nudReachable, netip.MustParseAddr("192.0.2.77").AsSlice(), mac1)...)
	// 7. Outside local_cidrs on lan0 (filtered out by Watcher)
	stream = append(stream, buildTestNeighMsg(afInet, 2, nudReachable, netip.MustParseAddr("203.0.113.5").AsSlice(), mac1)...)
	// 8. NLMSG_DONE terminator
	stream = append(stream, buildTestDoneMsg()...)

	resolve := func(idx int) string {
		switch idx {
		case 2:
			return "lan0"
		case 3:
			return "wan0"
		default:
			return ""
		}
	}

	entries, done, nlErr := parseNetlinkMessages(stream, resolve)
	if !done || nlErr != 0 {
		t.Fatalf("expected done=true err=0, got done=%v err=%d", done, nlErr)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 parsed active entries before CIDR/iface filtering, got %d: %+v", len(entries), entries)
	}

	w, err := NewWatcher([]string{"lan0"}, []string{"192.0.2.0/24", "2001:db8:1::/64"}, 5*time.Minute, "sensor-1", "lan0")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if added := w.IngestEntries(entries, now); added != 2 {
		t.Fatalf("expected 2 accepted local lan0 bindings, got %d", added)
	}
	evs := w.Drain(100)
	if len(evs) != 2 {
		t.Fatalf("expected 2 drained events, got %d", len(evs))
	}
	if evs[0].HostBinding.IP != "192.0.2.10" || evs[0].HostBinding.MAC != "aa:bb:cc:dd:ee:01" || evs[0].HostBinding.State != "REACHABLE" {
		t.Fatalf("unexpected evs[0]: %+v", evs[0].HostBinding)
	}
	if evs[1].HostBinding.IP != "2001:db8:1::abcd:1234" || evs[1].HostBinding.MAC != "aa:bb:cc:dd:ee:01" || evs[1].HostBinding.State != "STALE" {
		t.Fatalf("unexpected evs[1]: %+v", evs[1].HostBinding)
	}

	// Duplicate snapshot emits zero events.
	if added := w.IngestEntries(entries, now.Add(10*time.Second)); added != 0 {
		t.Fatalf("expected 0 duplicate events, got %d", added)
	}

	// Real-time MAC update on existing IP emits 1 new binding event.
	updateMsg := buildTestNeighMsg(afInet6, 2, nudReachable, netip.MustParseAddr("2001:db8:1::abcd:1234").AsSlice(), mac2)
	updEntries, _, _ := parseNetlinkMessages(updateMsg, resolve)
	if added := w.IngestEntries(updEntries, now.Add(20*time.Second)); added != 1 {
		t.Fatalf("expected 1 updated binding event, got %d", added)
	}
	updEvs := w.Drain(100)
	if len(updEvs) != 1 || updEvs[0].HostBinding.MAC != "aa:bb:cc:dd:ee:99" {
		t.Fatalf("unexpected update event: %+v", updEvs)
	}
}
