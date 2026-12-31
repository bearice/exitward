package dnstap

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

var (
	clientV4   = netip.MustParseAddr("192.0.2.21")
	clientV6   = netip.MustParseAddr("2001:db8:1::21")
	outsideV4  = netip.MustParseAddr("203.0.113.50")
	resolverV4 = netip.MustParseAddr("192.0.2.1")
	resolverV6 = netip.MustParseAddr("2001:db8:1::1")
)

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

func responseFrame(mtype int, client, resolver netip.Addr, dnsMsg []byte) []byte {
	fam := SocketFamilyINET
	if client.Is6() {
		fam = SocketFamilyINET6
	}
	return EncodeFrame(&Frame{
		Identity: []byte("resolver-1"),
		Version:  []byte("test"),
		Type:     dnstapTypeMessage,
		Message: &Message{
			Type: mtype, SocketFamily: fam, SocketProtocol: 1,
			QueryAddress: addrBytes(client), ResponseAddress: addrBytes(resolver),
			QueryPort: 53000, ResponsePort: 53,
			QueryTimeSec: 1767225600, QueryTimeNsec: 1000,
			ResponseTimeSec: 1767225600, ResponseTimeNsec: 2500000,
			ResponseMessage: dnsMsg,
		},
	})
}

func cnameChainMsg() []byte {
	return BuildDNSResponse(0x1234, 0, "WWW.Example.COM", TypeA, []RR{
		{Name: "www.example.com", Type: TypeCNAME, TTL: 300, Target: "edge.example.net"},
		{Name: "edge.example.net", Type: TypeCNAME, TTL: 120, Target: "pop1.cdn.example.org"},
		{Name: "pop1.cdn.example.org", Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("203.0.113.10")},
		{Name: "pop1.cdn.example.org", Type: TypeA, TTL: 30, Addr: netip.MustParseAddr("203.0.113.11")},
	})
}

func newTestReceiver(t *testing.T, listen string, opts ...func(*Options)) *Receiver {
	t.Helper()
	o := Options{ListenAddr: listen, LocalCIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}, SensorInstanceID: "s-dt", CapturePoint: "resolver"}
	for _, f := range opts {
		f(&o)
	}
	r, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// shortSockDir keeps unix socket paths under the 104-byte sun_path limit.
func shortSockDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "dt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// ---------------------------------------------------------------- decoding

func TestDNSWireDecoding(t *testing.T) {
	msg, err := ParseDNS(cnameChainMsg())
	if err != nil {
		t.Fatal(err)
	}
	if msg.ID != 0x1234 || !msg.Response || msg.RCode != 0 || msg.QName != "www.example.com" || msg.QType != TypeA {
		t.Fatalf("header/question mismatch: %+v", msg)
	}
	if len(msg.Answers) != 4 || msg.Answers[1].Target != "pop1.cdn.example.org" || msg.Answers[3].TTL != 30 {
		t.Fatalf("answers mismatch: %+v", msg.Answers)
	}

	// Compressed names: question at offset 12, answers point back into it.
	b := BuildDNSResponse(7, 0, "a.example.com", TypeAAAA, nil)
	binary.BigEndian.PutUint16(b[6:], 2) // ANCOUNT
	// CNAME a.example.com -> b.<example.com via pointer>
	b = append(b, 0xc0, 12) // owner: pointer to qname
	b = binary.BigEndian.AppendUint16(b, TypeCNAME)
	b = binary.BigEndian.AppendUint16(b, classIN)
	b = binary.BigEndian.AppendUint32(b, 99)
	b = binary.BigEndian.AppendUint16(b, 4)
	b = append(b, 1, 'b', 0xc0, 14) // "b" + pointer to "example.com"
	cnameTarget := len(b) - 4
	b = append(b, 0xc0, byte(cnameTarget)) // owner: pointer to the CNAME target
	b = binary.BigEndian.AppendUint16(b, TypeAAAA)
	b = binary.BigEndian.AppendUint16(b, classIN)
	b = binary.BigEndian.AppendUint32(b, 3600)
	b = binary.BigEndian.AppendUint16(b, 16)
	v6 := netip.MustParseAddr("2001:db8:ffff::10").As16()
	b = append(b, v6[:]...)
	msg, err = ParseDNS(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Answers) != 2 || msg.Answers[0].Name != "a.example.com" || msg.Answers[0].Target != "b.example.com" ||
		msg.Answers[1].Name != "b.example.com" || msg.Answers[1].Addr.String() != "2001:db8:ffff::10" || msg.Answers[1].TTL != 3600 {
		t.Fatalf("compressed decoding mismatch: %+v", msg.Answers)
	}

	// Malformed inputs are rejected, never panic.
	loop := BuildDNSResponse(1, 0, "x.example", TypeA, nil)
	binary.BigEndian.PutUint16(loop[6:], 1)
	loop = append(loop, 0xc0, byte(len(loop))) // self-pointer (forward/equal)
	loop = append(loop, make([]byte, 10)...)
	for name, bad := range map[string][]byte{
		"short header":      {0, 1, 2},
		"self pointer":      loop,
		"truncated rdata":   cnameChainMsg()[:len(cnameChainMsg())-2],
		"label overrun":     append(BuildDNSResponse(1, 0, "", TypeA, nil)[:12], 63, 'a'),
		"bad label type":    append(append(BuildDNSResponse(1, 0, "", TypeA, nil)[:12], 0x80), make([]byte, 8)...),
		"question truncate": BuildDNSResponse(1, 0, "x.example", TypeA, nil)[:20],
	} {
		if bad == nil {
			continue
		}
		hdr := bad
		if len(hdr) >= 12 && name != "self pointer" && name != "truncated rdata" {
			binary.BigEndian.PutUint16(hdr[4:], 1)
		}
		if _, err := ParseDNS(hdr); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Fuzz-ish: every truncation of a valid message must not panic.
	full := cnameChainMsg()
	for i := range full {
		_, _ = ParseDNS(full[:i])
	}
	if RCodeString(3) != "NXDOMAIN" || RCodeString(9) != "RCODE9" || TypeString(TypeHTTPS) != "HTTPS" || TypeString(999) != "TYPE999" {
		t.Fatal("mnemonic mapping broken")
	}
}

func TestProtobufRoundTripAndRobustness(t *testing.T) {
	raw := responseFrame(MessageClientResponse, clientV6, resolverV6, cnameChainMsg())
	fr, err := DecodeFrame(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := fr.Message
	if fr.Type != dnstapTypeMessage || string(fr.Identity) != "resolver-1" || m == nil || m.Type != MessageClientResponse ||
		m.SocketFamily != SocketFamilyINET6 || m.QueryPort != 53000 || m.ResponseTimeNsec != 2500000 || len(m.ResponseMessage) == 0 {
		t.Fatalf("round trip mismatch: %+v %+v", fr, m)
	}
	// Unknown fields of every wire type are skipped.
	extra := appendVarintField(nil, 99, 7)
	extra = binary.LittleEndian.AppendUint64(appendKey(extra, 98, wireFixed64), 1)
	extra = appendFixed32Field(extra, 97, 1)
	extra = appendBytesField(extra, 96, []byte("x"))
	if fr2, err := DecodeFrame(append(extra, raw...)); err != nil || fr2.Message == nil {
		t.Fatalf("unknown fields not skipped: %v", err)
	}
	// Groups, bad lengths and truncations are errors, never panics.
	for name, bad := range map[string][]byte{
		"group":       appendKey(nil, 5, 3),
		"overlong":    {0x0a, 0xff, 0x01, 0x00},
		"bad varint":  {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		"field zero":  {0x00, 0x01},
		"short fix32": {0x0d, 0x01},
	} {
		if _, err := DecodeFrame(bad); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	for i := range raw {
		_, _ = DecodeFrame(raw[:i])
	}
}

func TestConvertEvents(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0")
	now := time.Now().UTC()

	// IPv4 client, CNAME chain, TTLs, response timestamp.
	ev, ok, err := r.Convert(mustDecode(t, responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())), now)
	if err != nil || !ok {
		t.Fatalf("convert: ok=%v err=%v", ok, err)
	}
	d := ev.DNS
	if ev.Kind != protocol.EventKindDNSObservation || ev.SensorInstanceID != "s-dt" || ev.CapturePoint != "resolver" || ev.SensorRunID == "" || !strings.HasPrefix(ev.EventID, "dnstap-") {
		t.Fatalf("envelope mismatch: %+v", ev)
	}
	if !ev.ObservedAt.Equal(time.Unix(1767225600, 2500000).UTC()) {
		t.Fatalf("observed_at %v", ev.ObservedAt)
	}
	if d.ClientIP != "192.0.2.21" || d.ResolverIP != "192.0.2.1" || d.QName != "www.example.com" || d.RRType != "A" || d.RCode != "NOERROR" {
		t.Fatalf("dns fields mismatch: %+v", d)
	}
	if strings.Join(d.CNAMEChain, ",") != "edge.example.net,pop1.cdn.example.org" {
		t.Fatalf("cname chain %v", d.CNAMEChain)
	}
	if len(d.Answers) != 2 || d.Answers[0].RData != "203.0.113.10" || d.Answers[0].TTLSec != 60 || d.Answers[1].TTLSec != 30 || d.Answers[0].Owner != "pop1.cdn.example.org" {
		t.Fatalf("answers %+v", d.Answers)
	}

	// IPv6 client, AAAA, RESOLVER_RESPONSE accepted.
	aaaa := BuildDNSResponse(2, 0, "v6.example.com", TypeAAAA, []RR{{Name: "v6.example.com", Type: TypeAAAA, TTL: 86400, Addr: netip.MustParseAddr("2001:db8:ffff::1")}})
	ev, ok, err = r.Convert(mustDecode(t, responseFrame(MessageResolverResponse, clientV6, resolverV6, aaaa)), now)
	if err != nil || !ok || ev.DNS.ClientIP != "2001:db8:1::21" || ev.DNS.RRType != "AAAA" || ev.DNS.Answers[0].RData != "2001:db8:ffff::1" || ev.DNS.Answers[0].TTLSec != 86400 {
		t.Fatalf("ipv6 convert: ok=%v err=%v ev=%+v", ok, err, ev.DNS)
	}

	// NXDOMAIN: no answers, rcode preserved.
	nx := BuildDNSResponse(3, 3, "missing.example.com", TypeA, nil)
	ev, ok, _ = r.Convert(mustDecode(t, responseFrame(MessageClientResponse, clientV4, resolverV4, nx)), now)
	if !ok || ev.DNS.RCode != "NXDOMAIN" || len(ev.DNS.Answers) != 0 || ev.DNS.QName != "missing.example.com" {
		t.Fatalf("nxdomain: ok=%v %+v", ok, ev.DNS)
	}

	// Ignored: queries, non-local clients, bad addresses, missing response.
	for name, raw := range map[string][]byte{
		"client query":    responseFrame(MessageClientQuery, clientV4, resolverV4, cnameChainMsg()),
		"auth response":   responseFrame(MessageAuthResponse, clientV4, resolverV4, cnameChainMsg()),
		"non-local":       responseFrame(MessageClientResponse, outsideV4, resolverV4, cnameChainMsg()),
		"no response msg": responseFrame(MessageClientResponse, clientV4, resolverV4, nil),
	} {
		if _, ok, _ := r.Convert(mustDecode(t, raw), now); ok {
			t.Errorf("%s: should be ignored", name)
		}
	}
	bad := mustDecode(t, responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg()))
	bad.Message.QueryAddress = []byte{1, 2, 3}
	if _, ok, _ := r.Convert(bad, now); ok {
		t.Error("malformed client address must be ignored")
	}
	// Without local_cidrs every client is accepted.
	open := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.LocalCIDRs = nil })
	if _, ok, _ := open.Convert(mustDecode(t, responseFrame(MessageClientResponse, outsideV4, resolverV4, cnameChainMsg())), now); !ok {
		t.Error("empty local_cidrs must accept all clients")
	}
	// Answer cap.
	var many []RR
	for i := 0; i < MaxAnswers+10; i++ {
		many = append(many, RR{Name: "big.example.com", Type: TypeA, TTL: 5, Addr: netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})})
	}
	ev, ok, _ = r.Convert(mustDecode(t, responseFrame(MessageClientResponse, clientV4, resolverV4, BuildDNSResponse(4, 0, "big.example.com", TypeA, many))), now)
	if !ok || len(ev.DNS.Answers) != MaxAnswers {
		t.Fatalf("answers must be capped at %d, got %d", MaxAnswers, len(ev.DNS.Answers))
	}
	// Corrupt DNS payload counts as a parse error via HandleFrame.
	if r.HandleFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, []byte{1, 2, 3}), now) || r.ParseErrors() != 1 {
		t.Fatalf("corrupt dns must be a parse error (errors=%d)", r.ParseErrors())
	}
	if r.HandleFrame([]byte{0xff}, now) || r.ParseErrors() != 2 {
		t.Fatal("corrupt protobuf must be a parse error")
	}
}

func mustDecode(t *testing.T, raw []byte) *Frame {
	t.Helper()
	fr, err := DecodeFrame(raw)
	if err != nil {
		t.Fatal(err)
	}
	return fr
}

func TestQueueBoundAndDrain(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.MaxQueuedEvents = 3 })
	raw := responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())
	for i := 0; i < 5; i++ {
		r.HandleFrame(raw, time.Now())
	}
	if r.Pending() != 3 || r.Dropped() != 2 || r.EventsRead() != 3 {
		t.Fatalf("pending=%d dropped=%d read=%d", r.Pending(), r.Dropped(), r.EventsRead())
	}
	st := r.Status()
	// Two drops are below the loss minimum: visible, but not degraded.
	if st.Name != AdapterName || st.Status != "ok" || st.Drops != 2 || st.Counters["dropped"] != 2 {
		t.Fatalf("status %+v", st)
	}
	if got := r.Drain(2); len(got) != 2 || r.Pending() != 1 {
		t.Fatalf("drain 2: got %d pending %d", len(got), r.Pending())
	}
	if got := r.Drain(10); len(got) != 1 || r.Pending() != 0 || r.Drain(10) != nil || r.Drain(0) != nil {
		t.Fatal("drain remainder failed")
	}
}

// ---------------------------------------------------------------- sockets

type sender struct {
	c  net.Conn
	br *bufio.Reader
}

func dial(t *testing.T, network, addr string) *sender {
	t.Helper()
	c, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return &sender{c: c, br: bufio.NewReader(c)}
}

func (s *sender) write(t *testing.T, b []byte) {
	t.Helper()
	if _, err := s.c.Write(b); err != nil {
		t.Fatal(err)
	}
}

func (s *sender) readControl(t *testing.T) *ControlFrame {
	t.Helper()
	fr := newFrameReader(s.br, 1024)
	_, cf, err := fr.next()
	if err != nil || cf == nil {
		t.Fatalf("read control: %v %v", cf, err)
	}
	return cf
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestBidirectionalUnixSocket(t *testing.T) {
	sock := filepath.Join(shortSockDir(t), "dnstap.sock")
	// A stale socket left by a crashed agent is replaced.
	if stale, err := net.Listen("unix", sock); err == nil {
		stale.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = stale.Close()
	}
	r := newTestReceiver(t, "unix://"+sock, func(o *Options) { o.SocketMode = 0o600 })
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	if err := r.Start(ctx, &wg); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(sock)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", fi, err)
	}

	s := dial(t, "unix", sock)
	s.write(t, EncodeControl(ControlReady, "protobuf:other", ContentType))
	if cf := s.readControl(t); cf.Type != ControlAccept || len(cf.ContentTypes) != 1 || cf.ContentTypes[0] != ContentType {
		t.Fatalf("expected ACCEPT %s, got %+v", ContentType, cf)
	}
	s.write(t, EncodeControl(ControlStart, ContentType))
	s.write(t, EncodeDataFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())))
	s.write(t, EncodeDataFrame(responseFrame(MessageClientResponse, clientV6, resolverV6,
		BuildDNSResponse(9, 3, "nx.example.com", TypeAAAA, nil))))
	s.write(t, EncodeDataFrame(responseFrame(MessageClientQuery, clientV4, resolverV4, cnameChainMsg())))
	s.write(t, EncodeControl(ControlStop))
	if cf := s.readControl(t); cf.Type != ControlFinish {
		t.Fatalf("expected FINISH, got %+v", cf)
	}
	if _, err := s.br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("receiver should close after FINISH, got %v", err)
	}
	_ = s.c.Close()
	waitFor(t, func() bool { return r.Pending() == 2 }, "2 queued events")
	evs := r.Drain(10)
	if evs[0].DNS.QName != "www.example.com" || evs[1].DNS.RCode != "NXDOMAIN" || evs[1].DNS.ClientIP != "2001:db8:1::21" {
		t.Fatalf("events mismatch: %+v / %+v", evs[0].DNS, evs[1].DNS)
	}
	if r.FrameErrors() != 0 || r.ParseErrors() != 0 {
		t.Fatalf("unexpected errors frame=%d parse=%d last=%q", r.FrameErrors(), r.ParseErrors(), r.LastError())
	}

	// Clean shutdown: an idle open stream is closed, the socket file removed.
	idle := dial(t, "unix", sock)
	idle.write(t, EncodeControl(ControlStart))
	waitFor(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.conns) == 1 }, "idle conn registered")
	cancel()
	wg.Wait()
	if _, err := idle.br.ReadByte(); err == nil {
		t.Fatal("idle connection should be closed on shutdown")
	}
	_ = idle.c.Close()
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket file not removed on shutdown: %v", err)
	}
	if st := r.Status(); st.Status != "ok" || st.EventsRead != 2 {
		t.Fatalf("status after clean run: %+v", st)
	}
}

func TestUnidirectionalTCPAndLimits(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.MaxConns = 2 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	if err := r.Start(ctx, &wg); err != nil {
		t.Fatal(err)
	}
	addr := r.Addr().String()

	// Uni-directional: START, data, STOP, no replies expected.
	s := dial(t, "tcp", addr)
	s.write(t, EncodeControl(ControlStart, ContentType))
	for i := 0; i < 3; i++ {
		s.write(t, EncodeDataFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())))
	}
	s.write(t, EncodeControl(ControlStop))
	if _, err := s.br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("uni-directional STOP should just close, got %v", err)
	}
	_ = s.c.Close()
	waitFor(t, func() bool { return r.Pending() == 3 }, "3 events")

	// Oversized data frame: connection dropped, frame error counted, no event.
	big := dial(t, "tcp", addr)
	big.write(t, EncodeControl(ControlStart))
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], DefaultMaxFrameBytes+1)
	big.write(t, hdr[:])
	if _, err := big.br.ReadByte(); err == nil {
		t.Fatal("oversized frame must close the connection")
	}
	_ = big.c.Close()
	waitFor(t, func() bool { return r.FrameErrors() == 1 }, "frame error")
	if !strings.Contains(r.LastError(), "exceeds size limit") {
		t.Fatalf("last error %q", r.LastError())
	}

	// Oversized control frame and protocol violations.
	for name, payload := range map[string][]byte{
		"control too large": binary.BigEndian.AppendUint32([]byte{0, 0, 0, 0}, MaxControlFrameBytes+1),
		"data before start": EncodeDataFrame([]byte{1}),
		"wrong content":     EncodeControl(ControlStart, "protobuf:other"),
		"ready no match":    EncodeControl(ControlReady, "protobuf:other"),
		"stop first":        EncodeControl(ControlStop),
	} {
		before := r.FrameErrors()
		c := dial(t, "tcp", addr)
		c.write(t, payload)
		if _, err := c.br.ReadByte(); err == nil {
			t.Errorf("%s: connection should be closed", name)
		}
		_ = c.c.Close()
		waitFor(t, func() bool { return r.FrameErrors() == before+1 }, name+" frame error")
	}

	// Connection limit: a third concurrent stream is refused.
	a := dial(t, "tcp", addr)
	a.write(t, EncodeControl(ControlStart))
	b := dial(t, "tcp", addr)
	b.write(t, EncodeControl(ControlStart))
	waitFor(t, func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.conns) == 2 }, "2 conns")
	c := dial(t, "tcp", addr)
	if _, err := c.br.ReadByte(); err == nil {
		t.Fatal("connection over the limit must be closed")
	}
	waitFor(t, func() bool { return r.RejectedConns() == 1 }, "rejected conn")
	for _, x := range []*sender{a, b, c} {
		_ = x.c.Close()
	}
	// A handful of protocol violations stays below the malformed minimum.
	if st := r.Status(); st.Status != "ok" || st.Counters["frame_errors"] == 0 || st.Counters["rejected_conns"] != 1 {
		t.Fatalf("status %+v", st)
	}
	cancel()
	wg.Wait()
	if _, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		t.Fatal("listener still accepting after shutdown")
	}
}

func TestListenAddrParsingAndSafety(t *testing.T) {
	for raw, want := range map[string][2]string{
		"unix:///run/exitward/dnstap.sock": {"unix", "/run/exitward/dnstap.sock"},
		"/run/exitward/dnstap.sock":        {"unix", "/run/exitward/dnstap.sock"},
		"tcp://127.0.0.1:6000":             {"tcp", "127.0.0.1:6000"},
		"tcp://[::1]:6000":                 {"tcp", "[::1]:6000"},
	} {
		n, a, err := ParseListenAddr(raw)
		if err != nil || n != want[0] || a != want[1] {
			t.Errorf("ParseListenAddr(%q) = %q %q %v", raw, n, a, err)
		}
	}
	for _, raw := range []string{"", "unix://", "tcp://127.0.0.1", "udp://127.0.0.1:6000"} {
		if _, _, err := ParseListenAddr(raw); err == nil {
			t.Errorf("ParseListenAddr(%q) should fail", raw)
		}
	}
	if _, err := New(Options{ListenAddr: "tcp://127.0.0.1:0", LocalCIDRs: []string{"bogus"}}); err == nil {
		t.Error("invalid local_cidr must be rejected")
	}
	// A regular file at the socket path is never deleted.
	path := filepath.Join(shortSockDir(t), "not-a-socket")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newTestReceiver(t, path)
	if err := r.Listen(); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("expected not-a-socket error, got %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatal("regular file was clobbered")
	}
}

func TestControlFrameCodec(t *testing.T) {
	raw := EncodeControl(ControlReady, ContentType, "x")
	if binary.BigEndian.Uint32(raw) != 0 || int(binary.BigEndian.Uint32(raw[4:])) != len(raw)-8 {
		t.Fatal("control framing header wrong")
	}
	cf, err := DecodeControl(raw[8:])
	if err != nil || cf.Type != ControlReady || len(cf.ContentTypes) != 2 || cf.ContentTypes[1] != "x" {
		t.Fatalf("decode control: %+v %v", cf, err)
	}
	for _, bad := range [][]byte{{0, 0}, {0, 0, 0, 4, 0, 0, 0, 1}, {0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 9, 'a'}} {
		if _, err := DecodeControl(bad); err == nil {
			t.Errorf("DecodeControl(%v) should fail", bad)
		}
	}
}
