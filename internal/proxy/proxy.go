package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// Dial outcomes recorded in telemetry.
const (
	DialNotAttempted = "not_attempted"
	DialOK           = "ok"
	DialFailed       = "failed"
	DialTimeout      = "timeout"
)

// ConnectionRecord is the per-connection telemetry linkage emitted for
// every accepted or denied proxy connection (ARCHITECTURE.md §4.2).
type ConnectionRecord struct {
	ProxyConnectionID string
	StartedAt         time.Time
	EndedAt           time.Time
	ClientSrc         netip.AddrPort
	OrigDst           netip.AddrPort
	ValidatedSNI      string // set only once the SNI passed strict parsing
	ECH               bool
	ProxyEgressDst    netip.AddrPort // pinned literal dialled (zero if none)
	PolicyRevision    int64
	BundleSHA256      string
	HostID            string
	Verdict           string
	DenyReason        string
	MatchedRuleID     string
	DialOutcome       string
	BytesOut          int64 // client -> upstream, including the replayed ClientHello
	BytesIn           int64 // upstream -> client
	DurationSec       float64
}

// Sink receives connection records. It must not block for long.
type Sink func(ConnectionRecord)

// DialFunc dials the pinned upstream. The address is always a literal
// IP:port; the default is a fresh net.Dialer with no proxy environment.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// OrigDstFunc returns the original destination of an accepted connection.
// With Linux TPROXY this is conn.LocalAddr().
type OrigDstFunc func(net.Conn) (netip.AddrPort, error)

// ListenDirect opens a plain, non-transparent TCP listener. Combined with an
// injected Options.OrigDst it runs the full proxy path without TPROXY or
// privileges (tests, macOS development).
func ListenDirect(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}

// LocalAddrOrigDst is the TPROXY original-destination extractor.
func LocalAddrOrigDst(c net.Conn) (netip.AddrPort, error) {
	return addrPortOf(c.LocalAddr())
}

func addrPortOf(a net.Addr) (netip.AddrPort, error) {
	if ta, ok := a.(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// Options configures a Server.
type Options struct {
	PublicKey        ed25519.PublicKey
	MaxClockSkew     time.Duration
	DNSMode          string
	ECHPolicy        string
	Resolver         Resolver
	ExtraProhibited  []netip.Prefix // configured local_cidrs + prohibited_cidrs
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	IdleTimeout      time.Duration
	MaxConns         int
	Dial             DialFunc
	OrigDst          OrigDstFunc
	Sink             Sink
	Now              func() time.Time
}

// Server is the transparent TLS-SNI proxy. The active policy generation is
// swapped atomically; each connection evaluates against one snapshot.
type Server struct {
	opts   Options
	active atomic.Pointer[Policy]
	sem    chan struct{}

	mu        sync.Mutex
	listeners []net.Listener
	serving   int
	closed    bool
	lastErr   string
	hwm       *protocol.AgentPolicyBundle

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	accepted atomic.Int64
	denied   atomic.Int64
}

// NewServer validates options and returns an idle server.
func NewServer(opts Options) (*Server, error) {
	if len(opts.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("proxy: pinned ed25519 public key required")
	}
	if opts.Resolver == nil {
		return nil, errors.New("proxy: resolver required")
	}
	switch opts.DNSMode {
	case "":
		opts.DNSMode = DNSModeValidateOriginalDst
	case DNSModeValidateOriginalDst, DNSModeRedialValidated:
	default:
		return nil, fmt.Errorf("proxy: unknown dns validation mode %q", opts.DNSMode)
	}
	switch opts.ECHPolicy {
	case "":
		opts.ECHPolicy = ECHAllowApprovedOuterSNI
	case ECHAllowApprovedOuterSNI, ECHReject:
	default:
		return nil, fmt.Errorf("proxy: unknown ech policy %q", opts.ECHPolicy)
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 5 * time.Second
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 5 * time.Minute
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 1024
	}
	if opts.Dial == nil {
		opts.Dial = cleanDialer(opts.DialTimeout)
	}
	if opts.OrigDst == nil {
		opts.OrigDst = LocalAddrOrigDst
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{opts: opts, sem: make(chan struct{}, opts.MaxConns), ctx: ctx, cancel: cancel}, nil
}

// cleanDialer never consults HTTP_PROXY/ALL_PROXY (it is a raw TCP dialer)
// and never reuses connections: each call opens a new socket to a literal.
func cleanDialer(timeout time.Duration) DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, fmt.Errorf("proxy: refusing non-literal dial target %q", addr)
		}
		d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, ap.String())
	}
}

// ActivateEnvelope verifies env with the proxy's own pinned key and swaps
// it in as the active generation. Rollbacks and same-generation
// equivocation are refused. It returns the active bundle digest.
func (s *Server) ActivateEnvelope(env protocol.AgentPolicyEnvelope) (string, error) {
	now := s.opts.Now()
	b, err := protocol.VerifyAgentPolicyEnvelope(s.opts.PublicKey, env, now, s.opts.MaxClockSkew)
	if err != nil {
		return s.ActiveBundleSHA256(), err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.hwm; h != nil {
		cur := s.active.Load()
		// Both timestamps come from verified bundles and parse cleanly.
		hi, _ := time.Parse(time.RFC3339Nano, h.IssuedAt)
		bi, _ := time.Parse(time.RFC3339Nano, b.IssuedAt)
		switch {
		case b.AgentID != h.AgentID || b.NetworkID != h.NetworkID:
			err = errors.New("proxy: policy identity mismatch")
		case b.PolicyRevision < h.PolicyRevision || b.StateVersion < h.StateVersion || bi.Before(hi):
			err = errors.New("proxy: policy rollback rejected")
		case b.PolicyRevision == h.PolicyRevision && b.PolicyRevisionSHA256 != h.PolicyRevisionSHA256:
			err = errors.New("proxy: policy revision equivocation rejected")
		case b.PolicyRevision == h.PolicyRevision && b.StateVersion == h.StateVersion && b.IssuedAt == h.IssuedAt && cur != nil && cur.BundleSHA256 != env.SHA256:
			err = errors.New("proxy: policy bundle equivocation rejected")
		}
		if err != nil {
			s.lastErr = err.Error()
			if cur != nil {
				return cur.BundleSHA256, err
			}
			return "", err
		}
	}
	p, err := CompilePolicy(b, env.SHA256)
	if err != nil {
		s.lastErr = err.Error()
		return s.ActiveBundleSHA256(), err
	}
	s.active.Store(p)
	s.hwm = b
	s.lastErr = ""
	return p.BundleSHA256, nil
}

// ActiveBundleSHA256 is the digest of the generation currently enforced.
func (s *Server) ActiveBundleSHA256() string {
	if p := s.active.Load(); p != nil {
		return p.BundleSHA256
	}
	return ""
}

// ActivePolicy returns the active compiled policy (nil if none).
func (s *Server) ActivePolicy() *Policy { return s.active.Load() }

// Serve accepts connections on ln until it is closed or the server stops.
func (s *Server) Serve(ln net.Listener) error {
	if err := s.register(ln); err != nil {
		return err
	}
	return s.serve(ln)
}

// Go registers ln synchronously (so Healthy reflects it immediately) and
// serves it on a goroutine tracked by wg. done receives Serve's result.
func (s *Server) Go(ln net.Listener, wg *sync.WaitGroup, done func(error)) error {
	if err := s.register(ln); err != nil {
		return err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := s.serve(ln)
		if done != nil {
			done(err)
		}
	}()
	return nil
}

func (s *Server) register(ln net.Listener) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		ln.Close()
		return net.ErrClosed
	}
	s.listeners = append(s.listeners, ln)
	s.serving++
	return nil
}

func (s *Server) serve(ln net.Listener) error {
	defer func() {
		s.mu.Lock()
		s.serving--
		s.mu.Unlock()
	}()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return net.ErrClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay *= 2; delay > time.Second {
					delay = time.Second
				}
				time.Sleep(delay)
				continue
			}
			s.mu.Lock()
			s.lastErr = "accept: " + err.Error()
			s.mu.Unlock()
			return err
		}
		delay = 0
		select {
		case s.sem <- struct{}{}:
		default:
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.reject(c, ReasonOverloaded) }()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.handle(c)
		}()
	}
}

// Healthy reports nil when at least one listener is serving.
func (s *Server) Healthy() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("tls proxy stopped")
	}
	if s.serving == 0 {
		if s.lastErr != "" {
			return errors.New("tls proxy not serving: " + s.lastErr)
		}
		return errors.New("tls proxy not serving")
	}
	return nil
}

// LastError returns the most recent activation or listener error.
func (s *Server) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

// Counters returns (accepted, denied) connection totals.
func (s *Server) Counters() (int64, int64) { return s.accepted.Load(), s.denied.Load() }

// Close stops listeners, cancels in-flight connections and waits for them.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	lns := s.listeners
	s.listeners = nil
	s.mu.Unlock()
	s.cancel()
	for _, ln := range lns {
		ln.Close()
	}
	s.wg.Wait()
	return nil
}

func newConnID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("pc-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (s *Server) emit(rec *ConnectionRecord) {
	rec.EndedAt = s.opts.Now()
	rec.DurationSec = rec.EndedAt.Sub(rec.StartedAt).Seconds()
	if rec.Verdict == VerdictDeny {
		s.denied.Add(1)
	} else {
		s.accepted.Add(1)
	}
	if s.opts.Sink != nil {
		s.opts.Sink(*rec)
	}
}

func (s *Server) baseRecord(c net.Conn) *ConnectionRecord {
	rec := &ConnectionRecord{ProxyConnectionID: newConnID(), StartedAt: s.opts.Now(), DialOutcome: DialNotAttempted}
	if src, err := addrPortOf(c.RemoteAddr()); err == nil {
		rec.ClientSrc = src
	}
	if p := s.active.Load(); p != nil {
		rec.PolicyRevision, rec.BundleSHA256 = p.Revision, p.BundleSHA256
	}
	return rec
}

func (s *Server) reject(c net.Conn, reason string) {
	defer c.Close()
	rec := s.baseRecord(c)
	if dst, err := s.opts.OrigDst(c); err == nil {
		rec.OrigDst = dst
	}
	rec.Verdict, rec.DenyReason = VerdictDeny, reason
	s.emit(rec)
}

func (s *Server) handle(c net.Conn) {
	rec := s.baseRecord(c)
	denyWith := func(reason, rule string) {
		rec.Verdict, rec.DenyReason, rec.MatchedRuleID = VerdictDeny, reason, rule
		abortConn(c)
		s.emit(rec)
	}
	dst, err := s.opts.OrigDst(c)
	if err != nil || !dst.Addr().IsValid() || dst.Port() == 0 {
		denyWith(ReasonInvalidOrigDst, "")
		return
	}
	rec.OrigDst = dst

	ch, err := ReadClientHello(c, s.opts.HandshakeTimeout)
	if err != nil {
		denyWith(HelloReason(err), "")
		return
	}
	rec.ValidatedSNI, rec.ECH = ch.SNI, ch.ECH

	pol := s.active.Load()
	if pol == nil {
		denyWith(ReasonPolicyUnavailable, "")
		return
	}
	rec.PolicyRevision, rec.BundleSHA256 = pol.Revision, pol.BundleSHA256
	now := s.opts.Now()
	if !now.Before(pol.ValidUntil) {
		denyWith(ReasonPolicyExpired, "")
		return
	}
	host, ok := pol.ResolveHost(rec.ClientSrc.Addr())
	if !ok {
		denyWith(ReasonUnknownSource, "")
		return
	}
	rec.HostID = host.ID
	if ch.ECH && s.opts.ECHPolicy == ECHReject {
		denyWith(ReasonECHRejected, "")
		return
	}
	// Step 1 (domain half) before any DNS traffic for a denied name.
	if d, hit := pol.CheckDomainDenies(host, []string{ch.SNI}, int(dst.Port()), now); hit {
		denyWith(d.Reason, d.MatchedRuleID)
		return
	}

	if !pol.MayAllow(host, ch.SNI, int(dst.Port()), now) {
		denyWith(ReasonDefaultDeny, "")
		return
	}

	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	var pinned netip.Addr
	var res *Resolution
	switch s.opts.DNSMode {
	case DNSModeRedialValidated:
		pinned, res, err = SelectRedialTarget(ctx, s.opts.Resolver, ch.SNI, dst.Addr())
		if err != nil {
			denyWith(ReasonDNSValidationFailed, "")
			return
		}
	default:
		res, err = ValidateOriginalDst(ctx, s.opts.Resolver, ch.SNI, dst.Addr())
		if errors.Is(err, ErrDNSDstMismatch) {
			denyWith(ReasonDstNotInDNS, "")
			return
		}
		if err != nil {
			denyWith(ReasonDNSValidationFailed, "")
			return
		}
		pinned = dst.Addr()
	}
	egress := netip.AddrPortFrom(pinned, dst.Port())
	names := append([]string{ch.SNI}, res.Chain...)

	// Re-check the active generation immediately before dialing: a swap
	// during DNS validation must not let a stale snapshot authorize a dial.
	if cur := s.active.Load(); cur != pol {
		pol = cur
		if pol == nil || !s.opts.Now().Before(pol.ValidUntil) {
			denyWith(ReasonPolicyExpired, "")
			return
		}
		rec.PolicyRevision, rec.BundleSHA256 = pol.Revision, pol.BundleSHA256
		if host, ok = pol.ResolveHost(rec.ClientSrc.Addr()); !ok {
			denyWith(ReasonUnknownSource, "")
			return
		}
		rec.HostID = host.ID
	}
	dec := pol.Evaluate(host, names, egress, s.opts.ExtraProhibited, s.opts.Now())
	rec.MatchedRuleID = dec.MatchedRuleID
	if dec.Verdict != VerdictAllow {
		denyWith(dec.Reason, dec.MatchedRuleID)
		return
	}

	rec.ProxyEgressDst = egress
	dctx, dcancel := context.WithTimeout(ctx, s.opts.DialTimeout)
	up, err := s.opts.Dial(dctx, "tcp", egress.String())
	dcancel()
	if err != nil {
		rec.DialOutcome = DialFailed
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			rec.DialOutcome = DialTimeout
		}
		rec.Verdict = VerdictAllow
		rec.DenyReason = ""
		abortConn(c)
		s.emit(rec)
		return
	}
	rec.DialOutcome = DialOK
	rec.Verdict = VerdictAllow
	out, in := s.splice(ctx, c, up, ch.Raw)
	rec.BytesOut, rec.BytesIn = out, in
	s.emit(rec)
}

// abortConn closes c with an immediate RST where possible.
func abortConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

type closeWriter interface{ CloseWrite() error }

// splice replays the ClientHello bytes upstream unmodified and then copies
// both directions with half-close propagation, an idle timeout shared by
// both directions, and context cancellation.
func (s *Server) splice(ctx context.Context, client, up net.Conn, hello []byte) (int64, int64) {
	defer client.Close()
	defer up.Close()
	var out, in atomic.Int64
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	idle := s.opts.IdleTimeout

	_ = up.SetWriteDeadline(time.Now().Add(idle))
	n, err := up.Write(hello)
	out.Add(int64(n))
	if err != nil {
		return out.Load(), in.Load()
	}
	stop := context.AfterFunc(ctx, func() {
		client.Close()
		up.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn, counter *atomic.Int64) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, rerr := src.Read(buf)
			if n > 0 {
				touch()
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				w, werr := dst.Write(buf[:n])
				counter.Add(int64(w))
				if werr != nil {
					client.Close()
					up.Close()
					return
				}
			}
			if rerr != nil {
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < idle {
					continue // the other direction is still active
				}
				if errors.Is(rerr, io.EOF) {
					if cw, ok := dst.(closeWriter); ok {
						_ = cw.CloseWrite()
						return
					}
				}
				client.Close()
				up.Close()
				return
			}
		}
	}
	go pipe(up, client, &out)
	go pipe(client, up, &in)
	wg.Wait()
	return out.Load(), in.Load()
}
