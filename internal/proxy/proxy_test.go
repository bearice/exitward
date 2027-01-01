package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// ---------- signed bundle helpers ----------

func signEnvelope(t testing.TB, priv ed25519.PrivateKey, b protocol.AgentPolicyBundle) protocol.AgentPolicyEnvelope {
	t.Helper()
	var denies []protocol.PolicyMandatoryDeny
	for _, r := range b.Content.Rules {
		if r.Action == "deny" {
			denies = append(denies, protocol.PolicyMandatoryDeny{RuleID: r.ID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, MatchType: r.MatchType, Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, ExpiresAt: r.ExpiresAt})
		}
	}
	if denies == nil {
		denies = []protocol.PolicyMandatoryDeny{}
	}
	// Projection must be sorted by rule id.
	for i := 1; i < len(denies); i++ {
		for j := i; j > 0 && denies[j].RuleID < denies[j-1].RuleID; j-- {
			denies[j], denies[j-1] = denies[j-1], denies[j]
		}
	}
	b.Content.MandatoryDenies = denies
	var err error
	if b.PolicyContentSHA256, err = (protocol.PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}).ContentDigest(); err != nil {
		t.Fatal(err)
	}
	if b.ContentSHA256, err = b.Content.ContentDigest(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: hex.EncodeToString(sum[:]), SignatureEd25519: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))}
}

type bundleSpec struct {
	rev      int64
	issued   time.Time
	validFor time.Duration
	hosts    []protocol.PolicyHost
	addrs    []protocol.PolicyAddressBinding
	cidrs    []protocol.PolicyCIDRBinding
	rules    []protocol.PolicyRule
}

func mkBundle(pub ed25519.PublicKey, s bundleSpec) protocol.AgentPolicyBundle {
	if s.issued.IsZero() {
		s.issued = time.Now().UTC().Truncate(time.Second)
	}
	if s.validFor == 0 {
		s.validFor = time.Hour
	}
	if s.rev == 0 {
		s.rev = 1
	}
	if s.hosts == nil {
		s.hosts = []protocol.PolicyHost{}
	}
	if s.addrs == nil {
		s.addrs = []protocol.PolicyAddressBinding{}
	}
	if s.cidrs == nil {
		s.cidrs = []protocol.PolicyCIDRBinding{}
	}
	if s.rules == nil {
		s.rules = []protocol.PolicyRule{}
	}
	return protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-test", NetworkID: "net-test",
		PolicyRevision: s.rev, PolicyRevisionSHA256: "rev-" + itoa(int(s.rev)), StateVersion: s.rev,
		IssuedAt: s.issued.Format(time.RFC3339Nano), ValidUntil: s.issued.Add(s.validFor).Format(time.RFC3339Nano),
		KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: s.hosts, AddressBindings: s.addrs, CIDRBindings: s.cidrs, Rules: s.rules}}
}

func rule(id, scope, scopeID, action, match, pattern string) protocol.PolicyRule {
	return protocol.PolicyRule{ID: id, ScopeType: scope, ScopeID: scopeID, Action: action, MatchType: match, Pattern: pattern, L4Proto: "any", Kind: "manual"}
}

var (
	wsHost   = protocol.PolicyHost{ID: "ws-1", Role: "workstation", Mode: "enforce_whitelist"}
	obsHost  = protocol.PolicyHost{ID: "obs-1", Role: "workstation", Mode: "observe"}
	wsBind   = protocol.PolicyAddressBinding{HostID: "ws-1", IP: "127.0.0.1", Source: "static"}
	wsBindV4 = protocol.PolicyAddressBinding{HostID: "ws-1", IP: "192.0.2.10", Source: "static"}
)

func compile(t *testing.T, s bundleSpec) *Policy {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	env := signEnvelope(t, priv, mkBundle(pub, s))
	b, err := mustEdTrust(t, pub).VerifyAgentPolicyEnvelope(env, time.Now().UTC(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompilePolicy(b, env.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------- policy / pre-dial safety ----------

func TestPolicyPreDialSafety(t *testing.T) {
	now := time.Now().UTC()
	expired := now.Add(-time.Minute).Format(time.RFC3339Nano)
	future := now.Add(time.Hour).Format(time.RFC3339Nano)
	grantExpired := rule("r-grant-old", "host", "ws-1", "allow", "exact_domain", "old.example.com")
	grantExpired.ExpiresAt = expired
	grantLive := rule("r-grant-live", "host", "ws-1", "allow", "exact_domain", "live.example.com")
	grantLive.ExpiresAt = future
	p := compile(t, bundleSpec{
		hosts: []protocol.PolicyHost{wsHost, obsHost},
		addrs: []protocol.PolicyAddressBinding{wsBindV4, {HostID: "obs-1", IP: "192.0.2.20", Source: "static"}},
		rules: []protocol.PolicyRule{
			rule("r-allow-api", "host", "ws-1", "allow", "exact_domain", "api.example.com"),
			rule("r-allow-cdn", "role", "workstation", "allow", "suffix_domain", "*.cdn.example.net"),
			rule("r-deny-net", "global", "", "deny", "ip_cidr", "198.51.100.0/24"),
			rule("r-deny-dom", "global", "", "deny", "suffix_domain", "*.bad.example.org"),
			rule("r-override", "host", "ws-1", "override_allow", "exact_domain", "x.bad.example.org"),
			rule("r-override-ok", "host", "ws-1", "override_allow", "exact_domain", "special.example.com"),
			grantExpired, grantLive,
		},
	})
	h, ok := p.ResolveHost(netip.MustParseAddr("192.0.2.10"))
	if !ok || h.ID != "ws-1" {
		t.Fatalf("resolve host %v %+v", ok, h)
	}
	public := netip.MustParseAddrPort("203.0.113.10:443")
	ap := func(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
	localCIDRs := []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")}
	cases := []struct {
		name   string
		host   string
		names  []string
		dst    netip.AddrPort
		verd   string
		reason string
		rule   string
	}{
		{"allowed sni public ip", "ws-1", []string{"api.example.com"}, public, VerdictAllow, "allow", "r-allow-api"},
		{"suffix allow", "ws-1", []string{"img.cdn.example.net"}, public, VerdictAllow, "allow", "r-allow-cdn"},
		{"allowed sni to denied ip", "ws-1", []string{"api.example.com"}, ap("198.51.100.5:443"), VerdictDeny, ReasonMandatoryDeny, "r-deny-net"},
		{"allowed sni to rfc1918", "ws-1", []string{"api.example.com"}, ap("10.1.2.3:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to 192.168", "ws-1", []string{"api.example.com"}, ap("192.168.1.1:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to loopback", "ws-1", []string{"api.example.com"}, ap("127.0.0.1:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to v6 loopback", "ws-1", []string{"api.example.com"}, ap("[::1]:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to ula", "ws-1", []string{"api.example.com"}, ap("[fd00::1]:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to link-local", "ws-1", []string{"api.example.com"}, ap("[fe80::1]:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to mapped v4", "ws-1", []string{"api.example.com"}, ap("[::ffff:203.0.113.10]:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to nat64", "ws-1", []string{"api.example.com"}, ap("[64:ff9b::a00:1]:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to cgnat", "ws-1", []string{"api.example.com"}, ap("100.64.0.1:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to multicast", "ws-1", []string{"api.example.com"}, ap("[ff02::1]:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"allowed sni to local cidr", "ws-1", []string{"api.example.com"}, ap("203.0.113.200:443"), VerdictDeny, ReasonProhibitedDst, ""},
		{"whitelist default deny", "ws-1", []string{"other.example.com"}, public, VerdictDeny, ReasonDefaultDeny, ""},
		{"override_allow cannot beat mandatory deny", "ws-1", []string{"x.bad.example.org"}, public, VerdictDeny, ReasonMandatoryDeny, "r-deny-dom"},
		{"override_allow beats default", "ws-1", []string{"special.example.com"}, public, VerdictAllow, "override_allow", "r-override-ok"},
		{"cname into denied domain", "ws-1", []string{"api.example.com", "edge.bad.example.org"}, public, VerdictDeny, ReasonMandatoryDeny, "r-deny-dom"},
		{"expired temp grant", "ws-1", []string{"old.example.com"}, public, VerdictDeny, ReasonDefaultDeny, ""},
		{"live temp grant", "ws-1", []string{"live.example.com"}, public, VerdictAllow, "allow", "r-grant-live"},
		{"observe host default allow", "obs-1", []string{"other.example.com"}, public, VerdictAllow, "host_mode_observe", ""},
		{"observe host still mandatory deny", "obs-1", []string{"api.example.com"}, ap("198.51.100.5:443"), VerdictDeny, ReasonMandatoryDeny, "r-deny-net"},
		{"observe host still prohibited", "obs-1", []string{"api.example.com"}, ap("10.0.0.1:443"), VerdictDeny, ReasonProhibitedDst, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hc := p.hosts[tc.host]
			d := p.Evaluate(hc, tc.names, tc.dst, localCIDRs, now)
			if d.Verdict != tc.verd || d.Reason != tc.reason || d.MatchedRuleID != tc.rule {
				t.Fatalf("got %+v", d)
			}
		})
	}
	if _, ok := p.ResolveHost(netip.MustParseAddr("192.0.2.99")); ok {
		t.Fatal("unknown source must not resolve")
	}
}

func TestResolveHostAmbiguityFailsClosed(t *testing.T) {
	p := compile(t, bundleSpec{
		hosts: []protocol.PolicyHost{wsHost, {ID: "ws-2", Role: "workstation", Mode: "enforce_whitelist"}},
		cidrs: []protocol.PolicyCIDRBinding{{HostID: "ws-1", CIDR: "192.0.2.0/25"}, {HostID: "ws-2", CIDR: "192.0.2.0/25"}, {HostID: "ws-2", CIDR: "192.0.2.64/26"}},
	})
	if h, ok := p.ResolveHost(netip.MustParseAddr("192.0.2.70")); !ok || h.ID != "ws-2" {
		t.Fatalf("longest prefix: %v %+v", ok, h)
	}
	if _, ok := p.ResolveHost(netip.MustParseAddr("192.0.2.10")); ok {
		t.Fatal("ambiguous binding must fail closed")
	}
}

func TestProhibitedRangesTable(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "10.0.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.168.0.1", "100.64.1.1",
		"224.0.0.1", "255.255.255.255", "198.18.0.1", "::", "::1", "fe80::1", "fc00::1", "fd12::1", "ff05::2", "::ffff:8.8.8.8",
		"64:ff9b::808:808", "2002:c000:204::1", "2001::1"} {
		if !IsProhibitedDestination(netip.MustParseAddr(s), nil) {
			t.Errorf("%s must be prohibited", s)
		}
	}
	for _, s := range []string{"203.0.113.10", "198.51.100.1", "2001:db8::1"} {
		if IsProhibitedDestination(netip.MustParseAddr(s), nil) {
			t.Errorf("%s must not be prohibited by default", s)
		}
	}
}

// ---------- end-to-end ----------

type recConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}
func (c *recConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		c.buf.Write(b[:n])
		c.mu.Unlock()
	}
	return n, err
}
func (c *recConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func selfSigned(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type e2e struct {
	t        *testing.T
	srv      *Server
	pub      ed25519.PublicKey
	priv     ed25519.PrivateKey
	proxyLn  net.Listener
	dns      *mockDNS
	origDst  atomic.Value // netip.AddrPort
	upstream map[string]string
	upMu     sync.Mutex
	upConns  []*recConn
	records  chan ConnectionRecord
	dialed   atomic.Int64
}

func newE2E(t *testing.T, mode, ech string) *e2e {
	t.Helper()
	return newE2EClock(t, mode, ech, nil)
}

func newE2EClock(t *testing.T, mode, ech string, now func() time.Time, mods ...func(*Options)) *e2e {
	t.Helper()
	e := &e2e{t: t, upstream: map[string]string{}, records: make(chan ConnectionRecord, 16)}
	e.pub, e.priv, _ = ed25519.GenerateKey(rand.Reader)
	e.dns = newMockDNS(t)
	res := NewDNSValidator([]netip.AddrPort{e.dns.addr()}, time.Second, 64)
	opts := Options{
		PublicKey: e.pub, MaxClockSkew: time.Minute, DNSMode: mode, ECHPolicy: ech, Resolver: res,
		ExtraProhibited:  []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")},
		HandshakeTimeout: 2 * time.Second, DialTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second,
		OrigDst: func(net.Conn) (netip.AddrPort, error) { return e.origDst.Load().(netip.AddrPort), nil },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, err := netip.ParseAddrPort(addr); err != nil {
				t.Errorf("non-literal dial %q", addr)
			}
			e.dialed.Add(1)
			e.upMu.Lock()
			real, ok := e.upstream[addr]
			e.upMu.Unlock()
			if !ok {
				return nil, &net.OpError{Op: "dial", Err: io.ErrClosedPipe}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, real)
		},
		Sink: func(r ConnectionRecord) { e.records <- r },
		Now:  now,
	}
	for _, m := range mods {
		m(&opts)
	}
	srv, err := NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	e.proxyLn, err = ListenDirect(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(e.proxyLn)
	t.Cleanup(func() { srv.Close() })
	return e
}

func (e *e2e) activate(s bundleSpec) protocol.AgentPolicyEnvelope {
	env := signEnvelope(e.t, e.priv, mkBundle(e.pub, s))
	if d, err := e.srv.ActivateEnvelope(env); err != nil || d != env.SHA256 {
		e.t.Fatalf("activate: %v %s", err, d)
	}
	return env
}

// upstreamTLS starts a recording TLS echo server reachable as pinned.
func (e *e2e) upstreamTLS(pinned string, cert tls.Certificate) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { ln.Close() })
	e.upMu.Lock()
	e.upstream[pinned] = ln.Addr().String()
	e.upMu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rc := &recConn{Conn: c}
			e.upMu.Lock()
			e.upConns = append(e.upConns, rc)
			e.upMu.Unlock()
			go func() {
				tc := tls.Server(rc, &tls.Config{Certificates: []tls.Certificate{cert}})
				defer tc.Close()
				io.Copy(tc, tc)
			}()
		}
	}()
}

// upstreamRaw starts a raw TCP server that records everything and, on
// client half-close, answers "bye" and closes.
func (e *e2e) upstreamRaw(pinned string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { ln.Close() })
	e.upMu.Lock()
	e.upstream[pinned] = ln.Addr().String()
	e.upMu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rc := &recConn{Conn: c}
			e.upMu.Lock()
			e.upConns = append(e.upConns, rc)
			e.upMu.Unlock()
			go func() {
				defer c.Close()
				io.Copy(io.Discard, rc)
				c.Write([]byte("bye"))
			}()
		}
	}()
}

func (e *e2e) record() ConnectionRecord {
	select {
	case r := <-e.records:
		return r
	case <-time.After(5 * time.Second):
		e.t.Fatal("no telemetry record")
	}
	return ConnectionRecord{}
}

func (e *e2e) dialProxy() *recConn {
	c, err := net.Dial("tcp", e.proxyLn.Addr().String())
	if err != nil {
		e.t.Fatal(err)
	}
	return &recConn{Conn: c}
}

func TestEndToEndTLSProxy(t *testing.T) {
	e := newE2E(t, DNSModeValidateOriginalDst, ECHAllowApprovedOuterSNI)
	e.dns.set("api.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "api.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.10"}}})
	cert, pool := selfSigned(t, "api.example.com")
	e.upstreamTLS("203.0.113.10:443", cert)

	// No policy yet: fail closed, never dial.
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.10:443"))
	c := e.dialProxy()
	if err := tls.Client(c, &tls.Config{ServerName: "api.example.com", RootCAs: pool}).Handshake(); err == nil {
		t.Fatal("handshake must fail without policy")
	}
	c.Close()
	if r := e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonPolicyUnavailable || r.ProxyConnectionID == "" {
		t.Fatalf("record %+v", r)
	}

	env := e.activate(bundleSpec{hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r-api", "host", "ws-1", "allow", "exact_domain", "api.example.com")}})

	// Allowed: full TLS through the proxy.
	c = e.dialProxy()
	tc := tls.Client(c, &tls.Config{ServerName: "api.example.com", RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	payload := bytes.Repeat([]byte("exitward-"), 4096)
	go tc.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tc, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo: %v", err)
	}
	tc.Close()
	r := e.record()
	if r.Verdict != VerdictAllow || r.DialOutcome != DialOK || r.ValidatedSNI != "api.example.com" || r.MatchedRuleID != "r-api" ||
		r.ProxyEgressDst != netip.MustParseAddrPort("203.0.113.10:443") || r.OrigDst != netip.MustParseAddrPort("203.0.113.10:443") ||
		r.PolicyRevision != 1 || r.BundleSHA256 != env.SHA256 || r.HostID != "ws-1" || r.BytesOut < int64(len(payload)) || r.BytesIn < int64(len(payload)) ||
		r.ProxyConnectionID == "" || !r.ClientSrc.Addr().IsLoopback() {
		t.Fatalf("allow record %+v", r)
	}
	// The ClientHello reached upstream byte-for-byte.
	e.upMu.Lock()
	up := e.upConns[len(e.upConns)-1].bytes()
	e.upMu.Unlock()
	cli := c.bytes()
	hello, err := ParseClientHello(firstRecords(t, cli))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(up, hello.Raw) {
		t.Fatal("raw ClientHello was not replayed intact")
	}

	// Denied by whitelist default: never dialled.
	dialed := e.dialed.Load()
	c = e.dialProxy()
	if err := tls.Client(c, &tls.Config{ServerName: "blocked.example.org", InsecureSkipVerify: true}).Handshake(); err == nil {
		t.Fatal("blocked handshake must fail")
	}
	c.Close()
	r = e.record()
	if r.Verdict != VerdictDeny || r.DenyReason != ReasonDefaultDeny || r.DialOutcome != DialNotAttempted || r.ValidatedSNI != "blocked.example.org" || r.ProxyConnectionID == "" {
		t.Fatalf("deny record %+v", r)
	}
	if e.dialed.Load() != dialed {
		t.Fatal("denied connection must not dial")
	}

	// Allowed SNI but the original destination is not in DNS.
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.99:443"))
	c = e.dialProxy()
	_ = tls.Client(c, &tls.Config{ServerName: "api.example.com", RootCAs: pool}).Handshake()
	c.Close()
	if r = e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonDstNotInDNS {
		t.Fatalf("dns mismatch record %+v", r)
	}

	// Allowed SNI whose DNS points into a configured local CIDR.
	e.dns.set("api.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "api.example.com", typ: dnsTypeA, ttl: 0, addr: "203.0.113.200"}}})
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.200:443"))
	c = e.dialProxy()
	_ = tls.Client(c, &tls.Config{ServerName: "api.example.com", RootCAs: pool}).Handshake()
	c.Close()
	if r = e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonProhibitedDst {
		t.Fatalf("local cidr record %+v", r)
	}

	// Non-TLS bytes.
	c = e.dialProxy()
	c.Write([]byte("GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n"))
	io.Copy(io.Discard, c)
	c.Close()
	if r = e.record(); r.Verdict != VerdictDeny || r.DenyReason != "not_tls" {
		t.Fatalf("non-tls record %+v", r)
	}
	if acc, den := e.srv.Counters(); acc != 1 || den != 5 {
		t.Fatalf("counters %d %d", acc, den)
	}
}

// firstRecords returns the leading TLS handshake records carrying the
// first ClientHello from a captured client byte stream.
func firstRecords(t *testing.T, b []byte) []byte {
	t.Helper()
	off := 0
	var hs []byte
	for {
		if len(b) < off+5 {
			t.Fatal("short capture")
		}
		n := int(b[off+3])<<8 | int(b[off+4])
		hs = append(hs, b[off+5:off+5+n]...)
		off += 5 + n
		if len(hs) >= 4 && len(hs) >= 4+(int(hs[1])<<16|int(hs[2])<<8|int(hs[3])) {
			return b[:off]
		}
	}
}

func TestEndToEndECHAndHalfClose(t *testing.T) {
	hello := helloRecords(sniExt("outer.example.com"), testExt{extEncryptedClientHello, []byte{0, 1, 2, 3}})
	spec := bundleSpec{hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r-outer", "host", "ws-1", "allow", "exact_domain", "outer.example.com")}}

	t.Run("allow approved outer sni", func(t *testing.T) {
		e := newE2E(t, DNSModeValidateOriginalDst, ECHAllowApprovedOuterSNI)
		e.dns.set("outer.example.com", dnsTypeAAAA, mockAnswer{rrs: []mockRR{{owner: "outer.example.com", typ: dnsTypeAAAA, ttl: 60, addr: "2001:db8::443"}}})
		e.upstreamRaw("[2001:db8::443]:443")
		e.activate(spec)
		e.origDst.Store(netip.MustParseAddrPort("[2001:db8::443]:443"))
		c := e.dialProxy()
		c.Write(hello)
		c.Write([]byte("tail"))
		c.Conn.(*net.TCPConn).CloseWrite()
		resp, _ := io.ReadAll(c)
		c.Close()
		if string(resp) != "bye" {
			t.Fatalf("half-close response %q", resp)
		}
		r := e.record()
		if r.Verdict != VerdictAllow || !r.ECH || r.ValidatedSNI != "outer.example.com" || r.BytesOut != int64(len(hello)+4) || r.BytesIn != 3 {
			t.Fatalf("record %+v", r)
		}
		e.upMu.Lock()
		up := e.upConns[0].bytes()
		e.upMu.Unlock()
		if !bytes.Equal(up, append(append([]byte(nil), hello...), "tail"...)) {
			t.Fatal("upstream did not receive exact bytes")
		}
	})
	t.Run("reject_ech", func(t *testing.T) {
		e := newE2E(t, DNSModeValidateOriginalDst, ECHReject)
		e.activate(spec)
		e.origDst.Store(netip.MustParseAddrPort("[2001:db8::443]:443"))
		c := e.dialProxy()
		c.Write(hello)
		io.Copy(io.Discard, c)
		c.Close()
		if r := e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonECHRejected || !r.ECH {
			t.Fatalf("record %+v", r)
		}
	})
	t.Run("ech with unapproved outer sni", func(t *testing.T) {
		e := newE2E(t, DNSModeValidateOriginalDst, ECHAllowApprovedOuterSNI)
		e.activate(spec)
		e.origDst.Store(netip.MustParseAddrPort("[2001:db8::443]:443"))
		c := e.dialProxy()
		c.Write(helloRecords(sniExt("cover.example.net"), testExt{extEncryptedClientHello, []byte{9}}))
		io.Copy(io.Discard, c)
		c.Close()
		if r := e.record(); r.Verdict != VerdictDeny || !r.ECH {
			t.Fatalf("record %+v", r)
		}
	})
}

func TestEndToEndRedialValidated(t *testing.T) {
	e := newE2E(t, DNSModeRedialValidated, "")
	e.dns.set("svc.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "svc.example.com", typ: dnsTypeA, ttl: 60, addr: "198.51.100.44"}}})
	e.upstreamRaw("198.51.100.44:443")
	e.activate(bundleSpec{hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r-svc", "host", "ws-1", "allow", "exact_domain", "svc.example.com")}})
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.77:443")) // client-chosen IP, not in DNS
	c := e.dialProxy()
	c.Write(helloRecords(sniExt("svc.example.com")))
	c.Conn.(*net.TCPConn).CloseWrite()
	io.ReadAll(c)
	c.Close()
	r := e.record()
	if r.Verdict != VerdictAllow || r.ProxyEgressDst != netip.MustParseAddrPort("198.51.100.44:443") || r.OrigDst.Addr() != netip.MustParseAddr("203.0.113.77") {
		t.Fatalf("redial record %+v", r)
	}
}

func TestActivateEnvelopeGuards(t *testing.T) {
	e := newE2E(t, "", "")
	now := time.Now().UTC().Truncate(time.Second)
	spec := bundleSpec{rev: 2, issued: now, hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind}}
	env2 := e.activate(spec)
	// Older revision: refused, active generation unchanged.
	old := signEnvelope(t, e.priv, mkBundle(e.pub, bundleSpec{rev: 1, issued: now.Add(-time.Minute)}))
	if d, err := e.srv.ActivateEnvelope(old); err == nil || !strings.Contains(err.Error(), "rollback") || d != env2.SHA256 {
		t.Fatalf("rollback: %v %s", err, d)
	}
	// Wrong key.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged := signEnvelope(t, otherPriv, mkBundle(e.pub, bundleSpec{rev: 3, issued: now}))
	if _, err := e.srv.ActivateEnvelope(forged); err == nil {
		t.Fatal("forged envelope accepted")
	}
	// Same generation, different content: equivocation.
	eq := spec
	eq.rules = []protocol.PolicyRule{rule("r-x", "global", "", "allow", "exact_domain", "x.example.com")}
	if _, err := e.srv.ActivateEnvelope(signEnvelope(t, e.priv, mkBundle(e.pub, eq))); err == nil || !strings.Contains(err.Error(), "equivocation") {
		t.Fatalf("equivocation: %v", err)
	}
	// Idempotent re-activation.
	if d, err := e.srv.ActivateEnvelope(env2); err != nil || d != env2.SHA256 {
		t.Fatalf("re-activate: %v", err)
	}
	if e.srv.ActiveBundleSHA256() != env2.SHA256 {
		t.Fatal("active generation changed")
	}
}

func TestExpiredPolicyFailsClosed(t *testing.T) {
	clock := &fakeClock{t: time.Now().UTC()}
	e := newE2EClock(t, "", "", clock.Now)
	e.activate(bundleSpec{issued: clock.Now().Truncate(time.Second), validFor: time.Minute, hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r", "global", "", "allow", "suffix_domain", "*.example.com")}})
	clock.Add(2 * time.Minute)
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.10:443"))
	c := e.dialProxy()
	c.Write(helloRecords(sniExt("a.example.com")))
	io.Copy(io.Discard, c)
	c.Close()
	if r := e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonPolicyExpired {
		t.Fatalf("record %+v", r)
	}
}

func TestUnknownSourceFailsClosed(t *testing.T) {
	e := newE2E(t, "", "")
	e.activate(bundleSpec{hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBindV4},
		rules: []protocol.PolicyRule{rule("r", "global", "", "allow", "suffix_domain", "*.example.com")}})
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.10:443"))
	c := e.dialProxy() // from 127.0.0.1, which is not bound
	c.Write(helloRecords(sniExt("a.example.com")))
	io.Copy(io.Discard, c)
	c.Close()
	if r := e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonUnknownSource {
		t.Fatalf("record %+v", r)
	}
}

func TestCloseCancelsInflight(t *testing.T) {
	e := newE2E(t, "", "")
	e.dns.set("hold.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "hold.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.30"}}})
	e.upstreamRaw("203.0.113.30:443")
	e.activate(bundleSpec{hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r", "global", "", "allow", "exact_domain", "hold.example.com")}})
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.30:443"))
	c := e.dialProxy()
	defer c.Close()
	c.Write(helloRecords(sniExt("hold.example.com")))
	deadline := time.Now().Add(2 * time.Second)
	for e.dialed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	done := make(chan struct{})
	go func() { e.srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not cancel in-flight splice")
	}
	if r := e.record(); r.Verdict != VerdictAllow || r.DialOutcome != DialOK {
		t.Fatalf("record %+v", r)
	}
	if e.srv.Healthy() == nil {
		t.Fatal("closed server must be unhealthy")
	}
}

func mustEdTrust(t testing.TB, pub ed25519.PublicKey) *protocol.PolicyTrust {
	t.Helper()
	tr, err := protocol.Ed25519Trust(pub)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}
