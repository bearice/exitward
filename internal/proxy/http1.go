package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HTTP/1.x origin-form proxy (ARCHITECTURE.md §4.1 "TCP 80", Phase 3D).
//
// The proxy never trusts the client's framing: every request head is parsed
// by a strict, bounded parser and re-serialized canonically before it is
// forwarded, and every request on a keep-alive connection is re-authorized
// with the same pre-dial pipeline as the TLS-SNI proxy (policy generation,
// source host, mandatory denies, DNS validation, prohibited ranges).

// Bounds on one request head.
const (
	MaxHTTPRequestLine = 8 << 10
	MaxHTTPHeaderLine  = 8 << 10
	MaxHTTPHeaderBytes = 32 << 10
	MaxHTTPHeaders     = 100
	// maxHTTPContentLength bounds a declared Content-Length (1 TiB): larger
	// values are treated as framing attacks rather than real uploads.
	maxHTTPContentLength = 1 << 40
	maxHTTPTrailerBytes  = 8 << 10
)

// HTTP/1.x request rejections. Each maps to a stable deny_reason.
var (
	ErrHTTPMalformed     = errors.New("malformed HTTP/1.x request")
	ErrHTTPTooLarge      = errors.New("HTTP/1.x request head exceeds size limit")
	ErrHTTPVersion       = errors.New("unsupported HTTP version")
	ErrHTTP2Preface      = errors.New("HTTP/2 prior-knowledge preface")
	ErrHTTPConnect       = errors.New("HTTP CONNECT is not proxied")
	ErrHTTPUpgrade       = errors.New("HTTP Upgrade / h2c is not proxied")
	ErrHTTPTargetForm    = errors.New("HTTP request target is not origin-form")
	ErrHTTPMissingHost   = errors.New("HTTP request has no Host")
	ErrHTTPMultipleHost  = errors.New("HTTP request has duplicate or conflicting Host")
	ErrHTTPInvalidHost   = errors.New("HTTP Host is not a valid hostname")
	ErrHTTPIPLiteralHost = errors.New("HTTP Host is an IP literal")
	ErrHTTPHostPort      = errors.New("HTTP Host port does not match the original destination")
	ErrHTTPFraming       = errors.New("ambiguous or unsupported HTTP message framing")
	ErrHTTPExpect        = errors.New("unsupported HTTP Expect")
	ErrHTTPTimeout       = errors.New("timed out reading HTTP request")
	ErrHTTPEOF           = errors.New("connection closed before an HTTP request")
)

// HTTPReason maps a request read/parse error to its telemetry deny_reason.
func HTTPReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrHTTP2Preface):
		return "http2_prior_knowledge"
	case errors.Is(err, ErrHTTPConnect):
		return "http_connect_rejected"
	case errors.Is(err, ErrHTTPUpgrade):
		return "http_upgrade_rejected"
	case errors.Is(err, ErrHTTPTargetForm):
		return "http_non_origin_form"
	case errors.Is(err, ErrHTTPMissingHost):
		return "http_missing_host"
	case errors.Is(err, ErrHTTPMultipleHost):
		return "http_conflicting_host"
	case errors.Is(err, ErrHTTPIPLiteralHost):
		return "http_ip_literal_host"
	case errors.Is(err, ErrHTTPInvalidHost):
		return "http_invalid_host"
	case errors.Is(err, ErrHTTPHostPort):
		return "http_host_port_mismatch"
	case errors.Is(err, ErrHTTPFraming):
		return "http_framing_rejected"
	case errors.Is(err, ErrHTTPExpect):
		return "http_expect_rejected"
	case errors.Is(err, ErrHTTPVersion):
		return "http_unsupported_version"
	case errors.Is(err, ErrHTTPTooLarge):
		return "http_request_too_large"
	case errors.Is(err, ErrHTTPTimeout):
		return "http_request_timeout"
	case errors.Is(err, ErrHTTPEOF):
		return "http_no_request"
	default:
		return "http_malformed"
	}
}

// HTTPHeader is one forwarded header field (canonical name, trimmed value).
type HTTPHeader struct {
	Name  string
	Value string
}

// HTTP1Request is a strictly validated HTTP/1.x origin-form request head.
type HTTP1Request struct {
	Method string
	Target string // origin-form: absolute-path [ "?" query ]
	Proto  string // "HTTP/1.0" or "HTTP/1.1"
	Host   string // canonical lowercase hostname (never an IP literal)
	Port   int    // explicit Host port; 0 when absent or the default :80
	// Headers are the end-to-end fields in wire order, excluding Host,
	// framing (Content-Length / Transfer-Encoding) and hop-by-hop fields.
	Headers []HTTPHeader
	// ContentLength is the declared body length, or -1 when the body is
	// chunked; 0 when the request has no body.
	ContentLength int64
	Chunked       bool
	// ExpectContinue is set for "Expect: 100-continue"; the proxy answers
	// the interim response itself and strips the field upstream.
	ExpectContinue bool
	// Close is set when the connection must close after this exchange
	// (HTTP/1.0, or "Connection: close").
	Close bool
}

// hopByHop lists fields that are never forwarded (RFC 9110 §7.6.1), plus
// the framing fields the serializer regenerates.
var hopByHop = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Connection": true, "Te": true, "Trailer": true,
	"Upgrade": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Content-Length": true, "Transfer-Encoding": true, "Expect": true, "Host": true,
}

func isTChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTChar(s[i]) {
			return false
		}
	}
	return true
}

// validFieldValue rejects CTLs (except HTAB), DEL and every CR / LF / NUL.
func validFieldValue(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

func validOriginTarget(t string) bool {
	if len(t) == 0 || t[0] != '/' || strings.HasPrefix(t, "//") {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if c <= 0x20 || c >= 0x7f || c == '#' {
			return false
		}
	}
	return true
}

// splitLines splits a request head on CRLF, rejecting bare CR or LF.
func splitLines(head []byte) ([]string, error) {
	if !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		return nil, ErrHTTPMalformed
	}
	body := head[:len(head)-4]
	var lines []string
	for len(body) > 0 || lines == nil {
		i := bytes.Index(body, []byte("\r\n"))
		var line []byte
		if i < 0 {
			line, body = body, nil
		} else {
			line, body = body[:i], body[i+2:]
		}
		if bytes.IndexByte(line, '\r') >= 0 || bytes.IndexByte(line, '\n') >= 0 {
			return nil, ErrHTTPMalformed
		}
		lines = append(lines, string(line))
		if i < 0 {
			break
		}
	}
	return lines, nil
}

// ParseHostHeader validates a Host field value: a strict LDH hostname with
// an optional decimal port. IP literals (IPv4, bracketed IPv6, dotted
// numeric) and userinfo are refused. The default port :80 is reported as 0.
func ParseHostHeader(v string) (string, int, error) {
	if v == "" {
		return "", 0, ErrHTTPMissingHost
	}
	if strings.ContainsAny(v, "@/\\?# \t") {
		return "", 0, ErrHTTPInvalidHost
	}
	host, port := v, 0
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return "", 0, ErrHTTPInvalidHost
		}
		if _, err := netip.ParseAddr(v[1:end]); err == nil {
			return "", 0, ErrHTTPIPLiteralHost
		}
		return "", 0, ErrHTTPInvalidHost
	}
	if i := strings.LastIndexByte(v, ':'); i >= 0 {
		host = v[:i]
		ps := v[i+1:]
		if ps == "" || len(ps) > 5 {
			return "", 0, ErrHTTPInvalidHost
		}
		for j := 0; j < len(ps); j++ {
			if ps[j] < '0' || ps[j] > '9' {
				return "", 0, ErrHTTPInvalidHost
			}
		}
		n, _ := strconv.Atoi(ps)
		if n < 1 || n > 65535 {
			return "", 0, ErrHTTPInvalidHost
		}
		if n != 80 {
			port = n
		}
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err == nil {
			return "", 0, ErrHTTPIPLiteralHost
		}
		return "", 0, ErrHTTPInvalidHost
	}
	name, err := ValidateSNIHostname(host)
	switch {
	case errors.Is(err, ErrIPLiteralSNI):
		return "", 0, ErrHTTPIPLiteralHost
	case errors.Is(err, ErrMissingSNI):
		return "", 0, ErrHTTPMissingHost
	case err != nil:
		return "", 0, ErrHTTPInvalidHost
	}
	return name, port, nil
}

// ParseHTTP1Request strictly parses one complete request head (request
// line, header fields and the terminating empty line, CRLF only). It
// rejects CONNECT, Upgrade / h2c, the HTTP/2 preface, every non-origin-form
// target, missing / duplicate / conflicting / IP-literal / invalid Host,
// obsolete line folding, and any Transfer-Encoding / Content-Length
// combination that two parsers could frame differently.
func ParseHTTP1Request(head []byte) (*HTTP1Request, error) {
	if len(head) > MaxHTTPHeaderBytes+MaxHTTPRequestLine {
		return nil, ErrHTTPTooLarge
	}
	if bytes.HasPrefix(head, []byte("PRI * HTTP/2.0")) {
		return nil, ErrHTTP2Preface
	}
	lines, err := splitLines(head)
	if err != nil {
		return nil, err
	}
	if len(lines[0]) > MaxHTTPRequestLine {
		return nil, ErrHTTPTooLarge
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 {
		return nil, ErrHTTPMalformed
	}
	r := &HTTP1Request{Method: parts[0], Target: parts[1], Proto: parts[2]}
	if !isToken(r.Method) {
		return nil, ErrHTTPMalformed
	}
	switch r.Proto {
	case "HTTP/1.1", "HTTP/1.0":
	case "HTTP/2.0", "HTTP/2":
		return nil, ErrHTTP2Preface
	default:
		if strings.HasPrefix(r.Proto, "HTTP/") {
			return nil, ErrHTTPVersion
		}
		return nil, ErrHTTPMalformed
	}
	if r.Method == http.MethodConnect {
		return nil, ErrHTTPConnect
	}
	if r.Target == "*" || !validOriginTarget(r.Target) {
		return nil, ErrHTTPTargetForm
	}
	if len(lines)-1 > MaxHTTPHeaders {
		return nil, ErrHTTPTooLarge
	}

	var hosts, cls, tes []string
	var connTokens []string
	expect := ""
	for _, line := range lines[1:] {
		if len(line) > MaxHTTPHeaderLine {
			return nil, ErrHTTPTooLarge
		}
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			return nil, ErrHTTPMalformed // obs-fold or stray empty line
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, ErrHTTPMalformed
		}
		rawName := line[:colon]
		if !isToken(rawName) {
			return nil, ErrHTTPMalformed // includes whitespace before ':'
		}
		value := strings.Trim(line[colon+1:], " \t")
		if !validFieldValue(value) {
			return nil, ErrHTTPMalformed
		}
		name := textproto.CanonicalMIMEHeaderKey(rawName)
		switch name {
		case "Host":
			hosts = append(hosts, value)
			continue
		case "Content-Length":
			cls = append(cls, value)
			continue
		case "Transfer-Encoding":
			tes = append(tes, value)
			continue
		case "Upgrade", "Http2-Settings":
			return nil, ErrHTTPUpgrade
		case "Connection", "Proxy-Connection":
			for _, tok := range strings.Split(value, ",") {
				if tok = strings.ToLower(strings.Trim(tok, " \t")); tok != "" {
					connTokens = append(connTokens, tok)
				}
			}
			continue
		case "Expect":
			if expect != "" {
				return nil, ErrHTTPExpect
			}
			expect = strings.ToLower(value)
			continue
		}
		if hopByHop[name] {
			continue
		}
		r.Headers = append(r.Headers, HTTPHeader{Name: name, Value: value})
	}

	// Host: exactly one field, one valid hostname.
	switch len(hosts) {
	case 0:
		return nil, ErrHTTPMissingHost
	case 1:
	default:
		return nil, ErrHTTPMultipleHost
	}
	if strings.Contains(hosts[0], ",") {
		return nil, ErrHTTPMultipleHost
	}
	if r.Host, r.Port, err = ParseHostHeader(hosts[0]); err != nil {
		return nil, err
	}

	// Connection options: "upgrade" is refused; listed fields are hop-by-hop.
	r.Close = r.Proto == "HTTP/1.0"
	drop := map[string]bool{}
	for _, tok := range connTokens {
		switch tok {
		case "upgrade", "http2-settings":
			return nil, ErrHTTPUpgrade
		case "close":
			r.Close = true
		case "keep-alive":
		default:
			if !isToken(tok) {
				return nil, ErrHTTPMalformed
			}
			switch canon := textproto.CanonicalMIMEHeaderKey(tok); canon {
			case "Host":
				return nil, ErrHTTPMultipleHost
			case "Content-Length", "Transfer-Encoding":
				return nil, ErrHTTPFraming
			default:
				drop[canon] = true
			}
		}
	}
	if len(drop) > 0 {
		kept := r.Headers[:0]
		for _, h := range r.Headers {
			if !drop[h.Name] {
				kept = append(kept, h)
			}
		}
		r.Headers = kept
	}

	switch expect {
	case "":
	case "100-continue":
		if r.Proto == "HTTP/1.0" {
			return nil, ErrHTTPExpect
		}
		r.ExpectContinue = true
	default:
		return nil, ErrHTTPExpect
	}

	// Framing: chunked alone, or one Content-Length value, never both.
	if len(tes) > 0 {
		if len(tes) != 1 || len(cls) != 0 || r.Proto != "HTTP/1.1" || !strings.EqualFold(tes[0], "chunked") {
			return nil, ErrHTTPFraming
		}
		r.Chunked, r.ContentLength = true, -1
	} else if len(cls) > 0 {
		var n int64 = -1
		for _, field := range cls {
			for _, v := range strings.Split(field, ",") {
				v = strings.Trim(v, " \t")
				if v == "" || len(v) > 13 {
					return nil, ErrHTTPFraming
				}
				for i := 0; i < len(v); i++ {
					if v[i] < '0' || v[i] > '9' {
						return nil, ErrHTTPFraming
					}
				}
				x, err := strconv.ParseInt(v, 10, 64)
				if err != nil || x > maxHTTPContentLength || (n >= 0 && x != n) {
					return nil, ErrHTTPFraming
				}
				n = x
			}
		}
		r.ContentLength = n
	}
	return r, nil
}

// HostHeader is the canonical Host value forwarded upstream.
func (r *HTTP1Request) HostHeader() string {
	if r.Port != 0 {
		return r.Host + ":" + strconv.Itoa(r.Port)
	}
	return r.Host
}

// Serialize writes the canonical request head: request line, Host, the
// end-to-end fields in order, regenerated framing and connection option.
// Parsing the output yields the same request.
func (r *HTTP1Request) Serialize() []byte {
	var b bytes.Buffer
	b.WriteString(r.Method + " " + r.Target + " " + r.Proto + "\r\n")
	b.WriteString("Host: " + r.HostHeader() + "\r\n")
	for _, h := range r.Headers {
		b.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	switch {
	case r.Chunked:
		b.WriteString("Transfer-Encoding: chunked\r\n")
	case r.ContentLength > 0:
		b.WriteString("Content-Length: " + strconv.FormatInt(r.ContentLength, 10) + "\r\n")
	}
	if r.Close && r.Proto == "HTTP/1.1" {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// readHTTP1Head reads one request head (up to and including the empty
// line) from br, bounded by the request-line / header-line / total limits.
func readHTTP1Head(br *bufio.Reader) ([]byte, error) {
	var head []byte
	lineStart := 0
	lines := 0
	for {
		frag, err := br.ReadSlice('\n')
		head = append(head, frag...)
		limit := MaxHTTPHeaderLine
		if lines == 0 {
			limit = MaxHTTPRequestLine
		}
		if len(head)-lineStart > limit+2 || len(head) > MaxHTTPHeaderBytes+MaxHTTPRequestLine {
			return nil, ErrHTTPTooLarge
		}
		if lines == 0 && bytes.HasPrefix(head, []byte("PRI * HTTP/2.0")) {
			return nil, ErrHTTP2Preface
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout():
				if len(head) == 0 {
					return nil, errors.Join(ErrHTTPTimeout, ErrHTTPEOF)
				}
				return nil, ErrHTTPTimeout
			case len(head) == 0:
				return nil, ErrHTTPEOF
			default:
				return nil, ErrHTTPMalformed
			}
		}
		line := head[lineStart:]
		lines++
		if lines > MaxHTTPHeaders+2 {
			return nil, ErrHTTPTooLarge
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			if lines == 1 {
				return nil, ErrHTTPMalformed // leading empty line
			}
			return head, nil
		}
		lineStart = len(head)
	}
}

// ReadHTTP1Request reads and strictly parses one request head from br.
func ReadHTTP1Request(br *bufio.Reader) (*HTTP1Request, error) {
	head, err := readHTTP1Head(br)
	if err != nil {
		return nil, err
	}
	return ParseHTTP1Request(head)
}

// countConn counts bytes read from and written to the wrapped conn.
type countConn struct {
	net.Conn
	read, written *atomic.Int64
}

func (c countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

func (c countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.written.Add(int64(n))
	return n, err
}

// deadlineWriter refreshes the write deadline before every write.
type deadlineWriter struct {
	c    net.Conn
	idle time.Duration
}

func (w deadlineWriter) Write(b []byte) (int, error) {
	_ = w.c.SetWriteDeadline(time.Now().Add(w.idle))
	return w.c.Write(b)
}

// refreshReader refreshes the conn read deadline before every read while
// idle > 0 (body / response streaming); with idle == 0 the caller's fixed
// deadline applies (request head reads).
type refreshReader struct {
	c    net.Conn
	idle atomic.Int64
}

func (r *refreshReader) Read(b []byte) (int, error) {
	if d := r.idle.Load(); d > 0 {
		_ = r.c.SetReadDeadline(time.Now().Add(time.Duration(d)))
	}
	return r.c.Read(b)
}

func writeHTTPError(c net.Conn, code int) {
	body := http.StatusText(code) + "\n"
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

// copyRequestBody forwards the request body re-framed canonically: an exact
// Content-Length copy, or chunked decoded and re-encoded (trailer fields
// are consumed and dropped, bounded).
func copyRequestBody(dst io.Writer, src *bufio.Reader, req *HTTP1Request) error {
	switch {
	case req.Chunked:
		cw := httputil.NewChunkedWriter(dst)
		if _, err := io.Copy(cw, httputil.NewChunkedReader(src)); err != nil {
			return errors.Join(ErrHTTPFraming, err)
		}
		if err := cw.Close(); err != nil {
			return err
		}
		// Trailer section: lines until an empty line.
		total := 0
		for {
			line, err := src.ReadSlice('\n')
			total += len(line)
			if err != nil || total > maxHTTPTrailerBytes || !bytes.HasSuffix(line, []byte("\r\n")) {
				return ErrHTTPFraming
			}
			if len(line) == 2 {
				break
			}
		}
		_, err := io.WriteString(dst, "\r\n")
		return err
	case req.ContentLength > 0:
		n, err := io.CopyN(dst, src, req.ContentLength)
		if err != nil || n != req.ContentLength {
			return errors.Join(ErrHTTPFraming, err)
		}
	}
	return nil
}

// handleHTTP serves one intercepted HTTP/1.x connection: per request it
// parses strictly, re-authorizes, reserializes canonically, forwards the
// body and relays exactly one framed final response.
func (s *Server) handleHTTP(c net.Conn) {
	rec := s.baseRecord(c)
	var outBytes, inBytes atomic.Int64 // client->upstream, upstream->client
	finish := func() {
		rec.BytesOut, rec.BytesIn = outBytes.Load(), inBytes.Load()
		s.emit(rec)
	}
	denyWith := func(reason, rule string, status int) {
		rec.Verdict, rec.DenyReason, rec.MatchedRuleID = VerdictDeny, reason, rule
		if status != 0 {
			writeHTTPError(c, status)
		}
		abortConn(c)
		finish()
	}
	dst, err := s.opts.OrigDst(c)
	if err != nil || !dst.Addr().IsValid() || dst.Port() == 0 {
		denyWith(ReasonInvalidOrigDst, "", 0)
		return
	}
	rec.OrigDst = dst

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	var upMu sync.Mutex
	var up net.Conn
	var upBR *bufio.Reader
	var upEgress netip.AddrPort
	closeUp := func() {
		upMu.Lock()
		if up != nil {
			up.Close()
			up, upBR = nil, nil
		}
		upMu.Unlock()
	}
	defer closeUp()
	stop := context.AfterFunc(ctx, func() { c.Close(); closeUp() })
	defer stop()
	lc, untrack := s.track(rec.ClientSrc.Addr(), cancel)
	defer untrack()

	cr := &refreshReader{c: c}
	br := bufio.NewReaderSize(cr, 4096)
	cw := deadlineWriter{c: countConn{Conn: c, read: &atomic.Int64{}, written: &inBytes}, idle: s.opts.IdleTimeout}
	for {
		wait := s.opts.HandshakeTimeout
		if rec.Requests > 0 {
			wait = s.opts.IdleTimeout
		}
		cr.idle.Store(0)
		_ = c.SetReadDeadline(time.Now().Add(wait))
		req, err := ReadHTTP1Request(br)
		if err != nil {
			if rec.Requests > 0 && (errors.Is(err, ErrHTTPEOF) || ctx.Err() != nil) {
				break // clean keep-alive close, idle timeout or eviction between requests
			}
			status := http.StatusBadRequest
			switch {
			case errors.Is(err, ErrHTTP2Preface), errors.Is(err, ErrHTTPEOF), errors.Is(err, ErrHTTPTimeout):
				status = 0
			case errors.Is(err, ErrHTTPTooLarge):
				status = http.StatusRequestHeaderFieldsTooLarge
			case errors.Is(err, ErrHTTPConnect), errors.Is(err, ErrHTTPUpgrade):
				status = http.StatusForbidden
			case errors.Is(err, ErrHTTPExpect):
				status = http.StatusExpectationFailed
			}
			denyWith(HTTPReason(err), "", status)
			return
		}
		rec.Requests++
		if req.Port != 0 && req.Port != int(dst.Port()) {
			denyWith(HTTPReason(ErrHTTPHostPort), "", http.StatusBadRequest)
			return
		}
		auth, reason, ruleID := s.authorize(ctx, rec, req.Host, dst, false)
		if reason != "" {
			// Keep-alive re-authorization: a revoked grant, a changed
			// policy or an unauthorized Host closes the connection.
			denyWith(reason, ruleID, http.StatusForbidden)
			return
		}
		if !containsStr(rec.HTTPHosts, req.Host) {
			rec.HTTPHosts = append(rec.HTTPHosts, req.Host)
		}
		rec.Verdict, rec.DenyReason = VerdictAllow, ""
		rec.ProxyEgressDst = auth.egress
		lc.set(auth.names, auth.egress)

		upMu.Lock()
		reuse := up != nil && upEgress == auth.egress
		upMu.Unlock()
		if !reuse {
			closeUp()
			dctx, dcancel := context.WithTimeout(ctx, s.opts.DialTimeout)
			conn, err := s.opts.Dial(dctx, "tcp", auth.egress.String())
			dcancel()
			if err != nil {
				rec.DialOutcome = DialFailed
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
					rec.DialOutcome = DialTimeout
				}
				writeHTTPError(c, http.StatusBadGateway)
				abortConn(c)
				finish()
				return
			}
			rec.DialOutcome = DialOK
			ur := &refreshReader{c: conn}
			ur.idle.Store(int64(s.opts.IdleTimeout))
			upMu.Lock()
			up = countConn{Conn: conn, read: &atomic.Int64{}, written: &outBytes}
			upBR = bufio.NewReaderSize(ur, 32<<10)
			upEgress = auth.egress
			upMu.Unlock()
			if ctx.Err() != nil {
				closeUp()
				break
			}
		}
		upMu.Lock()
		curUp, curBR := up, upBR
		upMu.Unlock()
		if curUp == nil {
			break
		}
		cr.idle.Store(int64(s.opts.IdleTimeout))
		if err := s.forwardExchange(cw, br, curUp, curBR, req); err != nil {
			if ctx.Err() == nil && errors.Is(err, ErrHTTPFraming) {
				rec.Verdict, rec.DenyReason = VerdictDeny, HTTPReason(err)
				abortConn(c)
			}
			break
		}
		if req.Close || ctx.Err() != nil {
			break
		}
	}
	rec.EvictReason = lc.evictReason()
	_ = c.Close()
	finish()
}

// forwardExchange sends one canonical request upstream and relays the
// framed response (interim 1xx responses included) back to the client.
func (s *Server) forwardExchange(cw io.Writer, br *bufio.Reader, up net.Conn, upBR *bufio.Reader, req *HTTP1Request) error {
	uw := deadlineWriter{c: up, idle: s.opts.IdleTimeout}
	if req.ExpectContinue {
		if _, err := io.WriteString(cw, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return err
		}
	}
	if _, err := uw.Write(req.Serialize()); err != nil {
		return err
	}
	if req.ContentLength != 0 {
		if err := copyRequestBody(uw, br, req); err != nil {
			return err
		}
	}
	hreq := &http.Request{Method: req.Method, Proto: req.Proto}
	for {
		resp, err := http.ReadResponse(upBR, hreq)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			resp.Body.Close()
			return ErrHTTPUpgrade
		}
		if resp.StatusCode >= 100 && resp.StatusCode < 200 {
			resp.Body.Close()
			if resp.StatusCode == http.StatusContinue && req.ExpectContinue {
				continue // already answered locally
			}
			if err := resp.Write(cw); err != nil {
				return err
			}
			continue
		}
		err = resp.Write(cw)
		resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.Close {
			req.Close = true
		}
		return nil
	}
}
