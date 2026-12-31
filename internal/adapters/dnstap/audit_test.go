package dnstap

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestInvalidSensorTimestamp covers H3: a dnstap timestamp outside the JSON /
// RFC 3339 year range never yields an unencodable event; it falls back to
// receipt time and is counted.
func TestInvalidSensorTimestamp(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, sec := range []uint64{
		uint64(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()),
		1 << 63, // wraps int64
		^uint64(0),
	} {
		fr := &Frame{Type: dnstapTypeMessage, Message: &Message{Type: MessageClientResponse, QueryAddress: addrBytes(clientV4),
			ResponseMessage: BuildDNSResponse(1, 0, "a.example.org", TypeA, nil), ResponseTimeSec: sec}}
		ev, ok, err := r.Convert(fr, now)
		if err != nil || !ok {
			t.Fatalf("sec=%d: %v %v", sec, ok, err)
		}
		if !ev.ObservedAt.Equal(now) {
			t.Fatalf("sec=%d: observed_at %v, want receipt time", sec, ev.ObservedAt)
		}
		if _, err := json.Marshal(ev); err != nil {
			t.Fatalf("sec=%d: event must stay serializable: %v", sec, err)
		}
	}
	// nsec out of range is invalid too.
	fr := &Frame{Type: dnstapTypeMessage, Message: &Message{Type: MessageClientResponse, QueryAddress: addrBytes(clientV4),
		ResponseMessage: BuildDNSResponse(1, 0, "a.example.org", TypeA, nil), ResponseTimeSec: 1767225600, ResponseTimeNsec: 2e9}}
	if ev, ok, _ := r.Convert(fr, now); !ok || !ev.ObservedAt.Equal(now) {
		t.Fatalf("nsec overflow: %v", ev.ObservedAt)
	}
	if r.InvalidTimes() != 4 {
		t.Fatalf("invalid_time = %d, want 4", r.InvalidTimes())
	}
	// Receipt-time fallback is informational only.
	if st := r.Status(); st.Status != "ok" || st.Counters["invalid_time"] != 4 {
		t.Fatalf("status %+v", st)
	}
}

// TestDNSAdmissionAndAttribution covers M8: only single-question IN responses
// are admitted, and unrelated (injected) answer owners are dropped.
func TestDNSAdmissionAndAttribution(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0")
	now := time.Now().UTC()
	conv := func(msg []byte) (bool, error) {
		fr := &Frame{Type: dnstapTypeMessage, Message: &Message{Type: MessageClientResponse, QueryAddress: addrBytes(clientV4), ResponseMessage: msg}}
		_, ok, err := r.Convert(fr, now)
		return ok, err
	}
	resp := BuildDNSResponse(1, 0, "a.example.org", TypeA, []RR{{Name: "a.example.org", Type: TypeA, TTL: 5, Addr: netip.MustParseAddr("198.51.100.1")}})
	query := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(query[2:], 0x0100) // QR=0
	two := BuildDNSResponse(1, 0, "a.example.org", TypeA, nil)
	binary.BigEndian.PutUint16(two[4:], 2)
	two = appendName(two, "b.example.org")
	two = binary.BigEndian.AppendUint16(two, TypeA)
	two = binary.BigEndian.AppendUint16(two, classIN)
	chaos := BuildDNSResponse(1, 0, "a.example.org", TypeA, nil)
	binary.BigEndian.PutUint16(chaos[len(chaos)-2:], 3) // CH class
	zero := append([]byte(nil), resp[:12]...)
	binary.BigEndian.PutUint16(zero[4:], 0)
	binary.BigEndian.PutUint16(zero[6:], 0)
	for name, msg := range map[string][]byte{"query": query, "qdcount2": two, "chaos": chaos, "noquestion": zero} {
		if ok, err := conv(msg); ok || !errors.Is(err, ErrNotResponse) {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}
	if ok, err := conv(resp); !ok || err != nil {
		t.Fatalf("valid response: %v %v", ok, err)
	}

	// Injected RRs with unrelated owners are not attributed to the qname.
	msg := BuildDNSResponse(2, 0, "www.example.com", TypeA, []RR{
		{Name: "evil.example.net", Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("203.0.113.66")},
		{Name: "www.example.com", Type: TypeCNAME, TTL: 60, Target: "edge.example.net"},
		{Name: "other.example.org", Type: TypeCNAME, TTL: 60, Target: "x.example.org"},
		{Name: "edge.example.net", Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("203.0.113.10")},
		{Name: "x.example.org", Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("203.0.113.77")},
	})
	fr := &Frame{Type: dnstapTypeMessage, Message: &Message{Type: MessageClientResponse, QueryAddress: addrBytes(clientV4), ResponseMessage: msg}}
	ev, ok, err := r.Convert(fr, now)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if len(ev.DNS.Answers) != 1 || ev.DNS.Answers[0].RData != "203.0.113.10" || ev.DNS.Answers[0].Owner != "edge.example.net" {
		t.Fatalf("answers: %+v", ev.DNS.Answers)
	}
	if len(ev.DNS.CNAMEChain) != 1 || ev.DNS.CNAMEChain[0] != "edge.example.net" {
		t.Fatalf("chain: %v", ev.DNS.CNAMEChain)
	}
	if r.UnrelatedRRs() != 3 {
		t.Fatalf("unrelated = %d", r.UnrelatedRRs())
	}
}

// TestTCPLoopbackOnly covers M8 transport trust.
func TestTCPLoopbackOnly(t *testing.T) {
	for _, la := range []string{"tcp://0.0.0.0:6000", "tcp://192.0.2.1:6000", "tcp://[::]:6000", "tcp://:6000"} {
		if _, err := New(Options{ListenAddr: la}); err == nil {
			t.Fatalf("%s must be refused without allow_remote_tcp", la)
		}
		if _, err := New(Options{ListenAddr: la, AllowRemoteTCP: true}); err != nil {
			t.Fatalf("%s with allow_remote_tcp: %v", la, err)
		}
	}
	for _, la := range []string{"tcp://127.0.0.1:6000", "tcp://[::1]:6000", "tcp://localhost:6000"} {
		if _, err := New(Options{ListenAddr: la}); err != nil {
			t.Fatalf("%s: %v", la, err)
		}
	}
}

// TestPartialFrameTimesOut covers M8: once a frame has started it must
// complete within the frame timeout, while an idle stream stays open.
func TestPartialFrameTimesOut(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0")
	r.frameTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	if err := r.Start(ctx, &wg); err != nil {
		t.Fatal(err)
	}
	s := dial(t, "tcp", r.Addr().String())
	s.write(t, EncodeControl(ControlStart, ContentType))
	time.Sleep(400 * time.Millisecond) // idle between frames is fine
	s.write(t, EncodeDataFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())))
	waitFor(t, func() bool { return r.Pending() == 1 }, "first event")
	full := EncodeDataFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg()))
	s.write(t, full[:len(full)/2]) // partial frame, then stall
	_ = s.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("partial frame must be closed by the receiver, got %v", err)
	}
	if r.FrameErrors() == 0 {
		t.Fatal("partial-frame timeout should count a frame error")
	}
	cancel()
	wg.Wait()
}

// TestListenDoesNotDisplaceActiveSocket covers L4.
func TestListenDoesNotDisplaceActiveSocket(t *testing.T) {
	dir := shortSockDir(t)
	path := filepath.Join(dir, "d.sock")
	r1 := newTestReceiver(t, "unix://"+path)
	if err := r1.Listen(); err != nil {
		t.Fatal(err)
	}
	r2 := newTestReceiver(t, "unix://"+path)
	if err := r2.Listen(); err == nil {
		t.Fatal("second receiver must not replace an active socket")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("active socket was unlinked: %v", err)
	}
	// The first receiver still accepts connections.
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatalf("active receiver displaced: %v", err)
	}
	_ = c.Close()
	r1.Close()

	// A stale socket file (no listener) is replaced.
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("expected stale socket file: %v", err)
	}
	r3 := newTestReceiver(t, "unix://"+path)
	if err := r3.Listen(); err != nil {
		t.Fatalf("stale socket must be replaced: %v", err)
	}
	r3.Close()
}
