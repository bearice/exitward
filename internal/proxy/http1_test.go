package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

func head(lines ...string) []byte { return []byte(strings.Join(lines, "\r\n") + "\r\n\r\n") }

func TestParseHTTP1RequestRejects(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"connect", head("CONNECT api.example.com:443 HTTP/1.1", "Host: api.example.com:443"), ErrHTTPConnect},
		{"websocket upgrade", head("GET /ws HTTP/1.1", "Host: api.example.com", "Connection: Upgrade", "Upgrade: websocket"), ErrHTTPUpgrade},
		{"h2c upgrade", head("GET / HTTP/1.1", "Host: api.example.com", "Connection: Upgrade, HTTP2-Settings", "HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA"), ErrHTTPUpgrade},
		{"connection upgrade token only", head("GET / HTTP/1.1", "Host: api.example.com", "Connection: upgrade"), ErrHTTPUpgrade},
		{"h2 prior knowledge", []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), ErrHTTP2Preface},
		{"http2 version", head("GET / HTTP/2.0", "Host: api.example.com"), ErrHTTP2Preface},
		{"http/1.2", head("GET / HTTP/1.2", "Host: api.example.com"), ErrHTTPVersion},
		{"http/0.9 style", []byte("GET /\r\n\r\n"), ErrHTTPMalformed},
		{"absolute form", head("GET http://api.example.com/ HTTP/1.1", "Host: api.example.com"), ErrHTTPTargetForm},
		{"authority form", head("OPTIONS api.example.com:80 HTTP/1.1", "Host: api.example.com"), ErrHTTPTargetForm},
		{"asterisk form", head("OPTIONS * HTTP/1.1", "Host: api.example.com"), ErrHTTPTargetForm},
		{"network-path target", head("GET //evil.example/ HTTP/1.1", "Host: api.example.com"), ErrHTTPTargetForm},
		{"fragment in target", head("GET /a#b HTTP/1.1", "Host: api.example.com"), ErrHTTPTargetForm},
		{"missing host", head("GET / HTTP/1.1", "Accept: */*"), ErrHTTPMissingHost},
		{"empty host", head("GET / HTTP/1.1", "Host: "), ErrHTTPMissingHost},
		{"duplicate host", head("GET / HTTP/1.1", "Host: api.example.com", "Host: api.example.com"), ErrHTTPMultipleHost},
		{"conflicting host", head("GET / HTTP/1.1", "Host: api.example.com", "host: evil.example.org"), ErrHTTPMultipleHost},
		{"comma host", head("GET / HTTP/1.1", "Host: api.example.com, evil.example.org"), ErrHTTPMultipleHost},
		{"ipv4 host", head("GET / HTTP/1.1", "Host: 203.0.113.10"), ErrHTTPIPLiteralHost},
		{"ipv4 host port", head("GET / HTTP/1.1", "Host: 203.0.113.10:80"), ErrHTTPIPLiteralHost},
		{"ipv6 host", head("GET / HTTP/1.1", "Host: [2001:db8::1]:80"), ErrHTTPIPLiteralHost},
		{"dotted numeric host", head("GET / HTTP/1.1", "Host: 1.2.3"), ErrHTTPIPLiteralHost},
		{"userinfo host", head("GET / HTTP/1.1", "Host: user@api.example.com"), ErrHTTPInvalidHost},
		{"underscore host", head("GET / HTTP/1.1", "Host: bad_name.example.com"), ErrHTTPInvalidHost},
		{"bad port", head("GET / HTTP/1.1", "Host: api.example.com:http"), ErrHTTPInvalidHost},
		{"port zero", head("GET / HTTP/1.1", "Host: api.example.com:0"), ErrHTTPInvalidHost},
		{"te and cl", head("POST / HTTP/1.1", "Host: api.example.com", "Transfer-Encoding: chunked", "Content-Length: 5"), ErrHTTPFraming},
		{"cl differing", head("POST / HTTP/1.1", "Host: api.example.com", "Content-Length: 5", "Content-Length: 6"), ErrHTTPFraming},
		{"cl list differing", head("POST / HTTP/1.1", "Host: api.example.com", "Content-Length: 5, 6"), ErrHTTPFraming},
		{"cl signed", head("POST / HTTP/1.1", "Host: api.example.com", "Content-Length: +5"), ErrHTTPFraming},
		{"te gzip", head("POST / HTTP/1.1", "Host: api.example.com", "Transfer-Encoding: gzip, chunked"), ErrHTTPFraming},
		{"te twice", head("POST / HTTP/1.1", "Host: api.example.com", "Transfer-Encoding: chunked", "Transfer-Encoding: chunked"), ErrHTTPFraming},
		{"te on http/1.0", head("POST / HTTP/1.0", "Host: api.example.com", "Transfer-Encoding: chunked"), ErrHTTPFraming},
		{"connection names framing", head("POST / HTTP/1.1", "Host: api.example.com", "Connection: content-length", "Content-Length: 1"), ErrHTTPFraming},
		{"connection names host", head("GET / HTTP/1.1", "Host: api.example.com", "Connection: host"), ErrHTTPMultipleHost},
		{"bare lf", []byte("GET / HTTP/1.1\nHost: api.example.com\r\n\r\n"), ErrHTTPMalformed},
		{"bare cr in value", head("GET / HTTP/1.1", "Host: api.example.com", "X-A: a\rb"), ErrHTTPMalformed},
		{"obs fold", head("GET / HTTP/1.1", "Host: api.example.com", "X-A: a", " continued"), ErrHTTPMalformed},
		{"space before colon", head("GET / HTTP/1.1", "Host : api.example.com"), ErrHTTPMalformed},
		{"double space request line", head("GET  / HTTP/1.1", "Host: api.example.com"), ErrHTTPMalformed},
		{"nul in value", head("GET / HTTP/1.1", "Host: api.example.com", "X-A: a\x00b"), ErrHTTPMalformed},
		{"expect other", head("GET / HTTP/1.1", "Host: api.example.com", "Expect: something"), ErrHTTPExpect},
		{"not terminated", []byte("GET / HTTP/1.1\r\nHost: api.example.com\r\n"), ErrHTTPMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseHTTP1Request(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %+v, %v; want %v", r, err, tc.want)
			}
			if HTTPReason(err) == "" {
				t.Fatal("empty reason")
			}
		})
	}
}

func TestParseHTTP1RequestCanonical(t *testing.T) {
	raw := head("POST /upload?x=1 HTTP/1.1",
		"host: API.Example.COM:80",
		"Connection: keep-alive, X-Hop",
		"x-hop: secret",
		"Keep-Alive: timeout=5",
		"Proxy-Connection: keep-alive",
		"Proxy-Authorization: Basic Zm9vOmJhcg==",
		"TE: trailers",
		"accept:   */*  ",
		"Content-Length: 5",
		"content-length: 5",
		"Expect: 100-continue")
	r, err := ParseHTTP1Request(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Host != "api.example.com" || r.Port != 0 || r.ContentLength != 5 || r.Chunked || r.Close || !r.ExpectContinue {
		t.Fatalf("parsed %+v", r)
	}
	want := "POST /upload?x=1 HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\nContent-Length: 5\r\n\r\n"
	if got := string(r.Serialize()); got != want {
		t.Fatalf("serialize:\n%q\nwant\n%q", got, want)
	}

	r, err = ParseHTTP1Request(head("GET / HTTP/1.0", "Host: www.example.com:8080"))
	if err != nil || r.Port != 8080 || !r.Close || r.HostHeader() != "www.example.com:8080" {
		t.Fatalf("1.0: %+v %v", r, err)
	}
	r, err = ParseHTTP1Request(head("DELETE /a HTTP/1.1", "Host: www.example.com", "Connection: close", "Transfer-Encoding: Chunked"))
	if err != nil || !r.Close || !r.Chunked || r.ContentLength != -1 {
		t.Fatalf("chunked: %+v %v", r, err)
	}
	if got := string(r.Serialize()); got != "DELETE /a HTTP/1.1\r\nHost: www.example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" {
		t.Fatalf("serialize %q", got)
	}
}

func TestReadHTTP1RequestBounds(t *testing.T) {
	long := "GET /" + strings.Repeat("a", MaxHTTPRequestLine) + " HTTP/1.1\r\nHost: a.example\r\n\r\n"
	if _, err := ReadHTTP1Request(bufio.NewReaderSize(strings.NewReader(long), 4096)); !errors.Is(err, ErrHTTPTooLarge) {
		t.Fatalf("long line: %v", err)
	}
	var b strings.Builder
	b.WriteString("GET / HTTP/1.1\r\nHost: a.example\r\n")
	for i := 0; i < MaxHTTPHeaders+5; i++ {
		fmt.Fprintf(&b, "X-%d: v\r\n", i)
	}
	b.WriteString("\r\n")
	if _, err := ReadHTTP1Request(bufio.NewReader(strings.NewReader(b.String()))); !errors.Is(err, ErrHTTPTooLarge) {
		t.Fatalf("many headers: %v", err)
	}
	if _, err := ReadHTTP1Request(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, ErrHTTPEOF) {
		t.Fatalf("eof: %v", err)
	}
	if _, err := ReadHTTP1Request(bufio.NewReader(strings.NewReader("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))); !errors.Is(err, ErrHTTP2Preface) {
		t.Fatalf("preface: %v", err)
	}
	// Two pipelined requests come out one at a time.
	br := bufio.NewReader(strings.NewReader(string(head("GET /1 HTTP/1.1", "Host: a.example")) + string(head("GET /2 HTTP/1.1", "Host: b.example"))))
	r1, err1 := ReadHTTP1Request(br)
	r2, err2 := ReadHTTP1Request(br)
	if err1 != nil || err2 != nil || r1.Target != "/1" || r2.Host != "b.example" {
		t.Fatalf("pipelined %v %v", err1, err2)
	}
}

// FuzzParseHTTP1Request checks that the parser never panics, that every
// accepted request re-serializes to a head the parser accepts again with
// identical semantics (canonical form is a fixed point), and that accepted
// requests never carry a hop-by-hop, framing or Host field through.
func FuzzParseHTTP1Request(f *testing.F) {
	seeds := [][]byte{
		head("GET / HTTP/1.1", "Host: api.example.com"),
		head("POST /x?y=1 HTTP/1.1", "Host: api.example.com:8080", "Content-Length: 3", "Connection: close"),
		head("PUT /c HTTP/1.1", "Host: a.example", "Transfer-Encoding: chunked", "Expect: 100-continue"),
		head("GET / HTTP/1.0", "Host: a.example", "Connection: keep-alive, X-A", "X-A: 1", "X-B: 2"),
		head("CONNECT a.example:443 HTTP/1.1", "Host: a.example:443"),
		head("GET / HTTP/1.1", "Host: a.example", "Upgrade: h2c", "Connection: Upgrade, HTTP2-Settings"),
		head("GET / HTTP/1.1", "Host: a.example", "Content-Length: 1", "Transfer-Encoding: chunked"),
		[]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
		[]byte("GET / HTTP/1.1\nHost: a.example\n\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := ParseHTTP1Request(raw)
		if err != nil {
			if r != nil {
				t.Fatal("non-nil request with error")
			}
			if HTTPReason(err) == "" {
				t.Fatal("error without reason")
			}
			return
		}
		if r.Method == http.MethodConnect || r.Host == "" || !strings.HasPrefix(r.Target, "/") {
			t.Fatalf("accepted unsafe request %+v", r)
		}
		if _, err := netip.ParseAddr(r.Host); err == nil {
			t.Fatalf("accepted IP literal host %q", r.Host)
		}
		for _, h := range r.Headers {
			if hopByHop[h.Name] || h.Name == "Upgrade" || h.Name == "Http2-Settings" {
				t.Fatalf("forwarded hop-by-hop / framing field %q", h.Name)
			}
		}
		out := r.Serialize()
		r2, err := ParseHTTP1Request(out)
		if err != nil {
			if errors.Is(err, ErrHTTPTooLarge) {
				return // canonical spacing can grow a head that was at the limit
			}
			t.Fatalf("re-parse of canonical form failed: %v\n%q", err, out)
		}
		r.ExpectContinue = false // answered locally, never forwarded
		if !reflect.DeepEqual(r, r2) && !(len(r.Headers) == 0 && len(r2.Headers) == 0) {
			t.Fatalf("canonical form changed semantics:\n%+v\n%+v", r, r2)
		}
		if !bytes.Equal(out, r2.Serialize()) {
			t.Fatalf("serialization not a fixed point:\n%q\n%q", out, r2.Serialize())
		}
	})
}

// ---------- end-to-end ----------

// upstreamHTTP starts a recording HTTP/1.1 origin reachable as pinned.
// Every response echoes the request's Host, path, body and framing.
func (e *e2e) upstreamHTTP(pinned string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.upMu.Lock()
	e.upstream[pinned] = ln.Addr().String()
	e.upMu.Unlock()
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen-Host", r.Host)
		fmt.Fprintf(w, "host=%s path=%s body=%s te=%v ua=%q", r.Host, r.URL.RequestURI(), body, r.TransferEncoding, r.Header.Get("User-Agent"))
	})}
	go hs.Serve(&recListener{Listener: ln, e: e})
	e.t.Cleanup(func() { hs.Close() })
}

type recListener struct {
	net.Listener
	e *e2e
}

func (l *recListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	rc := &recConn{Conn: c}
	l.e.upMu.Lock()
	l.e.upConns = append(l.e.upConns, rc)
	l.e.upMu.Unlock()
	return rc, nil
}

func newHTTPE2E(t *testing.T, now func() time.Time) *e2e {
	return newE2EClock(t, DNSModeValidateOriginalDst, ECHAllowApprovedOuterSNI, now, func(o *Options) { o.Protocol = ProtocolHTTP })
}

type httpClient struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func (e *e2e) dialHTTP() *httpClient {
	c := e.dialProxy()
	return &httpClient{t: e.t, c: c, br: bufio.NewReader(c)}
}

func (h *httpClient) do(raw string) (*http.Response, string) {
	h.t.Helper()
	_ = h.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(h.c, raw); err != nil {
		return nil, ""
	}
	resp, err := http.ReadResponse(h.br, nil)
	if err != nil {
		return nil, ""
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (h *httpClient) closed() bool {
	_ = h.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := h.br.ReadByte()
	return err != nil
}

func TestEndToEndHTTPProxyKeepAliveReauthorization(t *testing.T) {
	var clock atomic.Pointer[time.Time]
	start := time.Now().UTC()
	clock.Store(&start)
	e := newHTTPE2E(t, func() time.Time { return *clock.Load() })
	e.dns.set("www.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "www.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.20"}}})
	e.dns.set("cdn.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "cdn.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.20"}}})
	e.dns.set("other.example.net", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "other.example.net", typ: dnsTypeA, ttl: 60, addr: "203.0.113.20"}}})
	e.upstreamHTTP("203.0.113.20:80")
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.20:80"))

	grant := rule("r-cdn-temp", "host", "ws-1", "allow", "exact_domain", "cdn.example.com")
	grant.ExpiresAt = start.Add(time.Minute).Format(time.RFC3339Nano)
	spec := bundleSpec{issued: start, hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r-www", "host", "ws-1", "allow", "exact_domain", "www.example.com"), grant}}
	env := e.activate(spec)

	h := e.dialHTTP()
	resp, body := h.do("GET /a?q=1 HTTP/1.1\r\nHost: WWW.example.com:80\r\nConnection: keep-alive, X-Secret\r\nX-Secret: s\r\n\r\n")
	if resp == nil || resp.StatusCode != 200 || body != `host=www.example.com path=/a?q=1 body= te=[] ua=""` {
		t.Fatalf("first: %v %q", resp, body)
	}
	// Chunked upload on the same connection, re-framed canonically.
	resp, body = h.do("POST /up HTTP/1.1\r\nHost: www.example.com\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\nX-Trailer: t\r\n\r\n")
	if resp == nil || resp.StatusCode != 200 || body != `host=www.example.com path=/up body=abcde te=[chunked] ua=""` {
		t.Fatalf("chunked: %v %q", resp, body)
	}
	// Expect: 100-continue is answered by the proxy and stripped upstream.
	_ = h.c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(h.c, "PUT /e HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n")
	if line, _ := h.br.ReadString('\n'); line != "HTTP/1.1 100 Continue\r\n" {
		t.Fatalf("interim %q", line)
	}
	h.br.ReadString('\n')
	resp, body = h.do("ok")
	if resp == nil || resp.StatusCode != 200 || !strings.Contains(body, "body=ok") {
		t.Fatalf("expect: %v %q", resp, body)
	}
	// A temporary grant on another virtual host behind the same IP.
	resp, body = h.do("GET /c HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n")
	if resp == nil || resp.StatusCode != 200 || !strings.HasPrefix(body, "host=cdn.example.com") {
		t.Fatalf("grant: %v %q", resp, body)
	}
	// The grant expires: the next request on the same connection is refused.
	later := start.Add(2 * time.Minute)
	clock.Store(&later)
	resp, _ = h.do("GET /c2 HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n")
	if resp == nil || resp.StatusCode != http.StatusForbidden || !h.closed() {
		t.Fatalf("expired grant must 403 and close: %v", resp)
	}
	r := e.record()
	if r.AppProto != ProtocolHTTP || r.Verdict != VerdictDeny || r.DenyReason != ReasonDefaultDeny || r.Requests != 5 ||
		!reflect.DeepEqual(r.HTTPHosts, []string{"www.example.com", "cdn.example.com"}) || r.BundleSHA256 != env.SHA256 ||
		r.ProxyEgressDst != netip.MustParseAddrPort("203.0.113.20:80") || r.DialOutcome != DialOK || r.BytesOut == 0 || r.BytesIn == 0 {
		t.Fatalf("record %+v", r)
	}
	// Exactly one upstream connection carried every authorized request, and
	// hop-by-hop / Connection-listed fields never reached it.
	e.upMu.Lock()
	ups := len(e.upConns)
	upRaw := string(e.upConns[0].bytes())
	e.upMu.Unlock()
	if ups != 1 || strings.Contains(upRaw, "X-Secret") || strings.Contains(upRaw, "Expect") || strings.Contains(upRaw, "X-Trailer") ||
		!strings.HasPrefix(upRaw, "GET /a?q=1 HTTP/1.1\r\nHost: www.example.com\r\n\r\n") || strings.Contains(upRaw, "/c2") {
		t.Fatalf("upstream saw %d conns:\n%q", ups, upRaw)
	}

	// Host switches to an unauthorized name on a keep-alive connection.
	h = e.dialHTTP()
	if resp, _ = h.do("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("pre-switch %v", resp)
	}
	if resp, _ = h.do("GET / HTTP/1.1\r\nHost: other.example.net\r\n\r\n"); resp == nil || resp.StatusCode != http.StatusForbidden || !h.closed() {
		t.Fatalf("host switch must 403: %v", resp)
	}
	if r = e.record(); r.Verdict != VerdictDeny || r.DenyReason != ReasonDefaultDeny || r.Requests != 2 {
		t.Fatalf("switch record %+v", r)
	}

	// Policy changes while a connection is kept alive: the allow is revoked.
	h = e.dialHTTP()
	if resp, _ = h.do("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("pre-revoke %v", resp)
	}
	clock.Store(&start)
	spec2 := spec
	spec2.rev, spec2.issued = 2, start.Add(time.Second)
	spec2.rules = []protocol.PolicyRule{grant}
	later2 := start.Add(2 * time.Second)
	clock.Store(&later2)
	e.activate(spec2)
	if resp, _ = h.do("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"); resp == nil || resp.StatusCode != http.StatusForbidden || !h.closed() {
		t.Fatalf("revoked allow must 403: %v", resp)
	}
	if r = e.record(); r.Verdict != VerdictDeny || r.PolicyRevision != 2 {
		t.Fatalf("revoke record %+v", r)
	}
}

func TestEndToEndHTTPProxyRejections(t *testing.T) {
	e := newHTTPE2E(t, nil)
	e.dns.set("www.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "www.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.20"}}})
	e.upstreamHTTP("203.0.113.20:80")
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.20:80"))
	e.activate(bundleSpec{hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{rule("r-www", "host", "ws-1", "allow", "exact_domain", "www.example.com"),
			rule("r-deny", "global", "", "deny", "exact_domain", "blocked.example.com")}})
	cases := []struct {
		raw    string
		status int
		reason string
	}{
		{"CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\n\r\n", 403, "http_connect_rejected"},
		{"GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", 403, "http_upgrade_rejected"},
		{"GET http://www.example.com/ HTTP/1.1\r\nHost: www.example.com\r\n\r\n", 400, "http_non_origin_form"},
		{"GET / HTTP/1.1\r\nHost: 203.0.113.20\r\n\r\n", 400, "http_ip_literal_host"},
		{"GET / HTTP/1.1\r\nHost: www.example.com:8080\r\n\r\n", 400, "http_host_port_mismatch"},
		{"POST / HTTP/1.1\r\nHost: www.example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", 400, "http_framing_rejected"},
		{"GET / HTTP/1.1\r\nHost: blocked.example.com\r\n\r\n", 403, ReasonMandatoryDeny},
		{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 0, "http2_prior_knowledge"},
	}
	dialed := e.dialed.Load()
	for _, tc := range cases {
		h := e.dialHTTP()
		resp, _ := h.do(tc.raw)
		if tc.status == 0 {
			if resp != nil {
				t.Fatalf("%q: unexpected response %v", tc.raw, resp.Status)
			}
		} else if resp == nil || resp.StatusCode != tc.status {
			t.Fatalf("%q: got %v want %d", tc.raw, resp, tc.status)
		}
		if r := e.record(); r.Verdict != VerdictDeny || r.DenyReason != tc.reason || r.DialOutcome != DialNotAttempted {
			t.Fatalf("%q: record %+v", tc.raw, r)
		}
	}
	if e.dialed.Load() != dialed {
		t.Fatal("rejected requests must never dial")
	}
}

func TestEvictDisallowedClosesEstablishedConnections(t *testing.T) {
	var clock atomic.Pointer[time.Time]
	start := time.Now().UTC()
	clock.Store(&start)
	e := newHTTPE2E(t, func() time.Time { return *clock.Load() })
	e.dns.set("www.example.com", dnsTypeA, mockAnswer{rrs: []mockRR{{owner: "www.example.com", typ: dnsTypeA, ttl: 60, addr: "203.0.113.20"}}})
	e.upstreamHTTP("203.0.113.20:80")
	e.origDst.Store(netip.MustParseAddrPort("203.0.113.20:80"))
	grant := rule("r-temp", "host", "ws-1", "allow", "exact_domain", "www.example.com")
	grant.ExpiresAt = start.Add(time.Minute).Format(time.RFC3339Nano)
	e.activate(bundleSpec{issued: start, hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind},
		rules: []protocol.PolicyRule{grant}})
	h := e.dialHTTP()
	if resp, _ := h.do("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"); resp == nil || resp.StatusCode != 200 {
		t.Fatalf("allowed %v", resp)
	}
	if n := e.srv.EvictDisallowed(start); n != 0 || e.srv.LiveConns() != 1 {
		t.Fatalf("nothing to evict yet: %d live %d", n, e.srv.LiveConns())
	}
	if n := e.srv.EvictDisallowed(start.Add(2 * time.Minute)); n != 1 {
		t.Fatalf("expired grant must evict: %d", n)
	}
	if !h.closed() {
		t.Fatal("evicted connection must close")
	}
	r := e.record()
	if r.EvictReason != ReasonDefaultDeny || e.srv.Evicted() != 1 {
		t.Fatalf("evict record %+v", r)
	}
	deadline := time.Now().Add(2 * time.Second)
	for e.srv.LiveConns() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if e.srv.LiveConns() != 0 {
		t.Fatal("evicted connection still tracked")
	}
}
