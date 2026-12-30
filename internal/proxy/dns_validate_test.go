package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockRR struct {
	owner  string
	typ    uint16
	ttl    uint32
	addr   string
	target string
}

type mockAnswer struct {
	rrs      []mockRR
	rcode    int
	udpTC    bool // set TC on UDP; full answer only via TCP
	wrongID  bool
	noAnswer bool
}

type mockDNS struct {
	mu      sync.Mutex
	answers map[string]mockAnswer // key: qname|qtype
	udp     net.PacketConn
	tcp     net.Listener
	udpQ    atomic.Int64
	tcpQ    atomic.Int64
}

func key(name string, qtype uint16) string { return strings.ToLower(name) + "|" + itoa(int(qtype)) }
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func newMockDNS(t *testing.T) *mockDNS {
	t.Helper()
	m := &mockDNS{answers: map[string]mockAnswer{}}
	for i := 0; i < 20; i++ {
		u, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", u.LocalAddr().String())
		if err != nil {
			u.Close()
			continue
		}
		m.udp, m.tcp = u, l
		break
	}
	if m.udp == nil {
		t.Fatal("could not bind mock dns")
	}
	go m.serveUDP()
	go m.serveTCP()
	t.Cleanup(func() { m.udp.Close(); m.tcp.Close() })
	return m
}

func (m *mockDNS) addr() netip.AddrPort {
	return netip.MustParseAddrPort(m.udp.LocalAddr().String())
}

func (m *mockDNS) set(name string, qtype uint16, a mockAnswer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.answers[key(name, qtype)] = a
}

func (m *mockDNS) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, from, err := m.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		m.udpQ.Add(1)
		resp := m.respond(buf[:n], false)
		if resp != nil {
			m.udp.WriteTo(resp, from)
		}
	}
}

func (m *mockDNS) serveTCP() {
	for {
		c, err := m.tcp.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			var lb [2]byte
			if _, err := io.ReadFull(c, lb[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			m.tcpQ.Add(1)
			resp := m.respond(q, true)
			out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
			c.Write(append(out, resp...))
		}()
	}
}

func (m *mockDNS) respond(q []byte, viaTCP bool) []byte {
	name, end, err := readName(q, 12)
	if err != nil || end+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[end:])
	m.mu.Lock()
	a, ok := m.answers[key(name, qtype)]
	m.mu.Unlock()
	if !ok {
		a = mockAnswer{rcode: 3}
	}
	id := binary.BigEndian.Uint16(q)
	if a.wrongID {
		id++
	}
	flags := uint16(0x8180) | uint16(a.rcode)
	tc := a.udpTC && !viaTCP
	if tc {
		flags |= 0x0200
	}
	out := binary.BigEndian.AppendUint16(nil, id)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 1)
	rrs := a.rrs
	if tc {
		rrs = nil
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(rrs)))
	out = append(out, 0, 0, 0, 0)
	out = append(out, q[12:end+4]...)
	for _, rr := range rrs {
		on, _ := encodeName(rr.owner)
		out = append(out, on...)
		out = binary.BigEndian.AppendUint16(out, rr.typ)
		out = binary.BigEndian.AppendUint16(out, dnsClassIN)
		out = binary.BigEndian.AppendUint32(out, rr.ttl)
		var rd []byte
		switch rr.typ {
		case dnsTypeA, dnsTypeAAAA:
			rd = netip.MustParseAddr(rr.addr).AsSlice()
		case dnsTypeCNAME:
			rd, _ = encodeName(rr.target)
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
		out = append(out, rd...)
	}
	return out
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newValidator(m *mockDNS, clk *fakeClock) *DNSValidator {
	v := NewDNSValidator([]netip.AddrPort{m.addr()}, time.Second, 16)
	if clk != nil {
		v.Now = clk.Now
	}
	return v
}

var ctxbg = context.Background()

func TestDNSValidateAAndAAAA(t *testing.T) {
	m := newMockDNS(t)
	m.set("www.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "www.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.10"}, {owner: "www.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.11"}}})
	m.set("www.example.com", dnsTypeAAAA, mockAnswer{rrs: []mockRR{{owner: "www.example.com", typ: dnsTypeAAAA, ttl: 60, addr: "2001:db8::10"}}})
	v := newValidator(m, nil)
	if _, err := ValidateOriginalDst(ctxbg, v, "www.example.com", netip.MustParseAddr("203.0.113.11")); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateOriginalDst(ctxbg, v, "www.example.com", netip.MustParseAddr("2001:db8::10")); err != nil {
		t.Fatal(err)
	}
	// Mismatching destination is rejected, with exactly one fresh re-query.
	before := m.udpQ.Load()
	if _, err := ValidateOriginalDst(ctxbg, v, "www.example.com", netip.MustParseAddr("203.0.113.99")); !errors.Is(err, ErrDNSDstMismatch) {
		t.Fatalf("want mismatch, got %v", err)
	}
	if got := m.udpQ.Load() - before; got != 1 {
		t.Fatalf("mismatch must trigger one fresh query, got %d", got)
	}
	// An IPv4 destination is never validated by an AAAA answer and vice versa.
	if _, err := ValidateOriginalDst(ctxbg, v, "www.example.com", netip.MustParseAddr("2001:db8::99")); !errors.Is(err, ErrDNSDstMismatch) {
		t.Fatalf("v6 mismatch: %v", err)
	}
	// NXDOMAIN.
	if _, err := ValidateOriginalDst(ctxbg, v, "missing.example.com", netip.MustParseAddr("203.0.113.10")); !errors.Is(err, ErrDNSNoAnswer) {
		t.Fatalf("nxdomain: %v", err)
	}
}

func TestDNSCNAMEChainAndTTL(t *testing.T) {
	m := newMockDNS(t)
	// Chain split across two responses: the second link needs a re-query.
	m.set("app.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{
		{owner: "app.example.com", typ: dnsTypeCNAME, ttl: 30, target: "edge.example.net"},
		{owner: "edge.example.net", typ: dnsTypeCNAME, ttl: 300, target: "pop.example.org"},
	}})
	m.set("pop.example.org", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "pop.example.org", typ: dnsTypeA, ttl: 600, addr: "198.51.100.7"}}})
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	v := newValidator(m, clk)
	res, err := ValidateOriginalDst(ctxbg, v, "app.example.com", netip.MustParseAddr("198.51.100.7"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Chain, ",") != "edge.example.net,pop.example.org" {
		t.Fatalf("chain %v", res.Chain)
	}
	if res.Answers[0].TTL != 30*time.Second {
		t.Fatalf("ttl must be min across chain, got %v", res.Answers[0].TTL)
	}
	// Cached within TTL: no wire query.
	q := m.udpQ.Load()
	clk.Add(29 * time.Second)
	if res, err = ValidateOriginalDst(ctxbg, v, "app.example.com", netip.MustParseAddr("198.51.100.7")); err != nil || res.Fresh {
		t.Fatalf("expected cached answer: %v %+v", err, res)
	}
	if m.udpQ.Load() != q {
		t.Fatal("cache hit must not query")
	}
	// Expired: never stale, the entry is evicted and re-queried.
	clk.Add(1 * time.Second)
	m.set("pop.example.org", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "pop.example.org", typ: dnsTypeA, ttl: 600, addr: "198.51.100.8"}}})
	if _, err = ValidateOriginalDst(ctxbg, v, "app.example.com", netip.MustParseAddr("198.51.100.7")); !errors.Is(err, ErrDNSDstMismatch) {
		t.Fatalf("expired answer must not validate: %v", err)
	}
	if m.udpQ.Load() == q {
		t.Fatal("expiry must force a wire query")
	}
}

func TestDNSCNAMELoopAndDepth(t *testing.T) {
	m := newMockDNS(t)
	m.set("loop.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{
		{owner: "loop.example.com", typ: dnsTypeCNAME, ttl: 60, target: "b.example.com"},
		{owner: "b.example.com", typ: dnsTypeCNAME, ttl: 60, target: "loop.example.com"},
	}})
	v := newValidator(m, nil)
	if _, err := v.Resolve(ctxbg, "loop.example.com", false); !errors.Is(err, ErrDNSCNAMELoop) {
		t.Fatalf("want loop, got %v", err)
	}
	var rrs []mockRR
	for i := 0; i < MaxCNAMEDepth+2; i++ {
		rrs = append(rrs, mockRR{owner: "d" + itoa(i) + ".example.com", typ: dnsTypeCNAME, ttl: 60, target: "d" + itoa(i+1) + ".example.com"})
	}
	m.set("d0.example.com", dnsTypeA, mockAnswer{rrs: rrs})
	if _, err := v.Resolve(ctxbg, "d0.example.com", false); !errors.Is(err, ErrDNSCNAMEDepth) {
		t.Fatalf("want depth, got %v", err)
	}
	// A loop spread across separate responses is also caught.
	m.set("x.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "x.example.com", typ: dnsTypeCNAME, ttl: 60, target: "y.example.com"}}})
	m.set("y.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "y.example.com", typ: dnsTypeCNAME, ttl: 60, target: "x.example.com"}}})
	if _, err := v.Resolve(ctxbg, "x.example.com", false); !errors.Is(err, ErrDNSCNAMELoop) {
		t.Fatalf("want cross-response loop, got %v", err)
	}
}

func TestDNSTruncationRetriesOverTCP(t *testing.T) {
	m := newMockDNS(t)
	m.set("big.example.com", dnsTypeAAAA, mockAnswer{udpTC: true, rrs: []mockRR{{owner: "big.example.com", typ: dnsTypeAAAA, ttl: 60, addr: "2001:db8::42"}}})
	v := newValidator(m, nil)
	if _, err := ValidateOriginalDst(ctxbg, v, "big.example.com", netip.MustParseAddr("2001:db8::42")); err != nil {
		t.Fatal(err)
	}
	if m.tcpQ.Load() != 1 {
		t.Fatalf("expected one TCP retry, got %d", m.tcpQ.Load())
	}
}

func TestDNSZeroTTLNeverCached(t *testing.T) {
	m := newMockDNS(t)
	m.set("zero.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "zero.example.com", typ: dnsTypeA, ttl: 0, addr: "203.0.113.5"}}})
	v := newValidator(m, nil)
	for i := 0; i < 3; i++ {
		res, err := ValidateOriginalDst(ctxbg, v, "zero.example.com", netip.MustParseAddr("203.0.113.5"))
		if err != nil || !res.Fresh {
			t.Fatalf("zero-ttl answer valid only fresh: %v %+v", err, res)
		}
	}
	if m.udpQ.Load() != 3 || v.CacheLen() != 0 {
		t.Fatalf("zero-ttl must never be cached: queries=%d cache=%d", m.udpQ.Load(), v.CacheLen())
	}
	// A zero-TTL CNAME link makes the whole chain uncacheable.
	m.set("c0.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "c0.example.com", typ: dnsTypeCNAME, ttl: 0, target: "t.example.com"}, {owner: "t.example.com", typ: dnsTypeA, ttl: 3600, addr: "203.0.113.6"}}})
	if _, err := v.Resolve(ctxbg, "c0.example.com", false); err != nil {
		t.Fatal(err)
	}
	if v.CacheLen() != 0 {
		t.Fatal("zero-ttl cname link must not be cached")
	}
}

func TestDNSCacheBounded(t *testing.T) {
	m := newMockDNS(t)
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	v := newValidator(m, clk)
	v.MaxEntries = 3
	for i := 0; i < 6; i++ {
		n := "h" + itoa(i) + ".example.com"
		m.set(n, dnsTypeA, mockAnswer{rrs: []mockRR{{owner: n, typ: dnsTypeA, ttl: uint32(100 + i), addr: "203.0.113.20"}}})
		if _, err := v.Resolve(ctxbg, n, false); err != nil {
			t.Fatal(err)
		}
		if v.CacheLen() > 3 {
			t.Fatalf("cache exceeded bound: %d", v.CacheLen())
		}
	}
}

func TestDNSRejectsBadResponses(t *testing.T) {
	m := newMockDNS(t)
	m.set("spoof.example.com", dnsTypeA, mockAnswer{wrongID: true, rrs: []mockRR{{owner: "spoof.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.1"}}})
	m.set("fail.example.com", dnsTypeA, mockAnswer{rcode: 2})
	m.set("both.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "both.example.com", typ: dnsTypeCNAME, ttl: 60, target: "x.example.com"}, {owner: "both.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.1"}}})
	v := NewDNSValidator([]netip.AddrPort{m.addr()}, 200*time.Millisecond, 16)
	if _, err := v.Resolve(ctxbg, "spoof.example.com", false); err == nil {
		t.Fatal("mismatched id must not be accepted")
	}
	if _, err := v.Resolve(ctxbg, "fail.example.com", false); !errors.Is(err, ErrDNSServFail) {
		t.Fatalf("servfail: %v", err)
	}
	if _, err := v.Resolve(ctxbg, "both.example.com", false); !errors.Is(err, ErrDNSBadResponse) {
		t.Fatalf("cname+a at owner: %v", err)
	}
}

func TestRedialValidated(t *testing.T) {
	m := newMockDNS(t)
	m.set("dual.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "dual.example.com", typ: dnsTypeA, ttl: 60, addr: "198.51.100.20"}}})
	m.set("v6only.example.com", dnsTypeAAAA, mockAnswer{rrs: []mockRR{{owner: "v6only.example.com", typ: dnsTypeAAAA, ttl: 60, addr: "2001:db8::20"}}})
	v := newValidator(m, nil)
	// Original destination not in DNS: redial picks a validated address.
	got, _, err := SelectRedialTarget(ctxbg, v, "dual.example.com", netip.MustParseAddr("203.0.113.250"))
	if err != nil || got != netip.MustParseAddr("198.51.100.20") {
		t.Fatalf("redial %v %v", got, err)
	}
	// Original destination validated: kept.
	got, _, err = SelectRedialTarget(ctxbg, v, "dual.example.com", netip.MustParseAddr("198.51.100.20"))
	if err != nil || got != netip.MustParseAddr("198.51.100.20") {
		t.Fatalf("redial keep %v %v", got, err)
	}
	// Dual-stack fallback to the other family.
	got, _, err = SelectRedialTarget(ctxbg, v, "v6only.example.com", netip.MustParseAddr("203.0.113.1"))
	if err != nil || got != netip.MustParseAddr("2001:db8::20") {
		t.Fatalf("redial v6 fallback %v %v", got, err)
	}
	if _, _, err = SelectRedialTarget(ctxbg, v, "none.example.com", netip.MustParseAddr("203.0.113.1")); err == nil {
		t.Fatal("unresolvable name must fail (no unvalidated fallback)")
	}
}
