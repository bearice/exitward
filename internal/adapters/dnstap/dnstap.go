// Package dnstap is a dependency-free dnstap receiver for exitward-agent.
//
// It accepts Frame Streams connections (bi-directional READY/ACCEPT/START/
// STOP/FINISH handshake or uni-directional START/STOP) on a Unix domain socket
// or TCP address, decodes dnstap protobuf frames with a minimal hand-written
// wire decoder, parses the embedded DNS response, and turns CLIENT_RESPONSE /
// RESOLVER_RESPONSE messages from local_cidrs clients into dns_observation
// events. Events are buffered in a bounded queue; overflow is dropped and
// counted, never blocking the DNS server feeding the socket.
package dnstap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/bearice/exitward/internal/adapters/adapterhealth"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// AdapterName is reported in AgentHealth.AdapterStatuses.
const AdapterName = "dnstap"

// Defaults.
const (
	DefaultMaxQueuedEvents = 8192
	DefaultMaxConns        = 32
	handshakeTimeout       = 10 * time.Second
	writeTimeout           = 5 * time.Second
	// frameTimeout bounds how long one frame may take to arrive completely
	// once its first byte has been read.
	frameTimeout = 10 * time.Second
	// maxUnixSec is 9999-12-31T23:59:59Z, the last second representable in
	// RFC 3339 / JSON timestamps.
	maxUnixSec = 253402300799
)

var (
	// ErrNotResponse rejects DNS payloads that are not a well-formed
	// response with exactly one IN question.
	ErrNotResponse = errors.New("dnstap: dns payload is not a single-question IN response")
)

// Options configures a Receiver.
type Options struct {
	// ListenAddr: unix:///path, a plain filesystem path, or tcp://host:port.
	ListenAddr       string
	SocketMode       os.FileMode // unix socket permissions (default 0660)
	LocalCIDRs       []string    // client IP filter (empty = accept all)
	MaxQueuedEvents  int
	MaxFrameBytes    int
	MaxConns         int
	SensorInstanceID string
	CapturePoint     string
	// AllowRemoteTCP permits a tcp:// listen address on a non-loopback
	// interface and accepts non-loopback peers. dnstap carries no producer
	// authentication, so by default TCP is restricted to loopback.
	AllowRemoteTCP bool
	// SilenceAfter degrades the adapter when no dnstap frame has arrived
	// since start, or none for this long. 0 = DefaultSilenceAfter,
	// negative disables silence detection.
	SilenceAfter time.Duration
	// MalformedPolicy decides when parse/frame errors, invalid messages and
	// rejected connections are material relative to frames and connections
	// seen (zero fields: adapterhealth.DefaultMalformedPolicy).
	MalformedPolicy adapterhealth.ErrorPolicy
	// LossPolicy decides when queue-overflow drops are material relative to
	// events (zero fields: adapterhealth.DefaultLossPolicy).
	LossPolicy adapterhealth.ErrorPolicy
}

// DefaultSilenceAfter: a resolver serving a LAN answers queries every few
// seconds, so 10 minutes without a single frame means the producer is not
// connected or has stopped sending.
const DefaultSilenceAfter = 10 * time.Minute

// Receiver listens for dnstap streams and queues dns_observation events.
type Receiver struct {
	opts     Options
	prefixes []netip.Prefix
	runID    string
	network  string
	address  string

	mu      sync.Mutex
	queue   []protocol.TelemetryEvent
	ln      net.Listener
	conns   map[net.Conn]struct{}
	lastErr string
	closed  bool

	connWG sync.WaitGroup
	// frameTimeout bounds completion of a started frame (tests shorten it).
	frameTimeout time.Duration

	eventsRead  atomic.Int64
	dropped     atomic.Int64
	parseErrors atomic.Int64
	frameErrors atomic.Int64
	rejected    atomic.Int64
	invalidTime atomic.Int64
	invalidMsg  atomic.Int64
	unrelated   atomic.Int64

	// Health: when listening began, when the last valid message arrived
	// (unix nanos, 0 = never), frames received, and the error-rate windows
	// (guarded by mu).
	startedAt   atomic.Int64
	lastFrameAt atomic.Int64
	framesRead  atomic.Int64
	malformWin  *adapterhealth.ErrorRate
	lossWin     *adapterhealth.ErrorRate
}

// isLoopbackHost reports whether a listen host is a loopback literal or localhost.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && a.Unmap().IsLoopback()
}

// ValidateTCPListen rejects a non-loopback tcp:// listen_addr unless
// allowRemote is set.
func ValidateTCPListen(listenAddr string, allowRemote bool) error {
	network, address, err := ParseListenAddr(listenAddr)
	if err != nil || network != "tcp" || allowRemote {
		return err
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("dnstap: tcp listen_addr %q is not loopback; dnstap is unauthenticated, use a unix socket or set allow_remote_tcp", listenAddr)
	}
	return nil
}

// ParseListenAddr splits a listen_addr into (network, address).
func ParseListenAddr(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "":
		return "", "", errors.New("dnstap: empty listen_addr")
	case strings.HasPrefix(raw, "unix://"):
		p := strings.TrimPrefix(raw, "unix://")
		if p == "" {
			return "", "", errors.New("dnstap: empty unix socket path")
		}
		return "unix", p, nil
	case strings.HasPrefix(raw, "tcp://"):
		hp := strings.TrimPrefix(raw, "tcp://")
		if _, _, err := net.SplitHostPort(hp); err != nil {
			return "", "", fmt.Errorf("dnstap: invalid tcp listen_addr %q: %w", raw, err)
		}
		return "tcp", hp, nil
	case strings.Contains(raw, "://"):
		return "", "", fmt.Errorf("dnstap: unsupported listen_addr scheme %q", raw)
	}
	return "unix", raw, nil
}

// New validates opts. Call Listen (or Start) to open the socket.
func New(opts Options) (*Receiver, error) {
	network, address, err := ParseListenAddr(opts.ListenAddr)
	if err != nil {
		return nil, err
	}
	if err := ValidateTCPListen(opts.ListenAddr, opts.AllowRemoteTCP); err != nil {
		return nil, err
	}
	if opts.SocketMode == 0 {
		opts.SocketMode = 0o660
	}
	if opts.MaxQueuedEvents <= 0 {
		opts.MaxQueuedEvents = DefaultMaxQueuedEvents
	}
	if opts.MaxFrameBytes <= 0 {
		opts.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = DefaultMaxConns
	}
	var prefixes []netip.Prefix
	for _, c := range opts.LocalCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, fmt.Errorf("dnstap: invalid local_cidr %q: %w", c, err)
		}
		prefixes = append(prefixes, p)
	}
	return &Receiver{
		opts:     opts,
		prefixes: prefixes,
		runID:    uuid.NewString(),
		network:  network,
		address:  address,
		conns:    map[net.Conn]struct{}{},

		frameTimeout: frameTimeout,
	}, nil
}

// Listen opens the socket. An existing Unix socket file is removed only when
// it is owned by the current effective UID and verifiably stale (a dial is
// refused); a socket owned by another UID is never unlinked, a socket with a live listener
// (e.g. another receiver) is refused, and any other file type at the path is
// left alone and reported as an error.
func (r *Receiver) Listen() error {
	if r.network == "unix" {
		if fi, err := os.Lstat(r.address); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("dnstap: %s exists and is not a socket", r.address)
			}
			// Only a socket owned by our effective UID may be unlinked.
			if err := verifySocketOwner(r.address, fi); err != nil {
				return err
			}
			if err := probeStaleUnixSocket(r.address); err != nil {
				return err
			}
			// Re-check right before unlinking that the path still names the
			// same verified socket (it may have been replaced meanwhile).
			again, err := os.Lstat(r.address)
			if err != nil {
				return fmt.Errorf("dnstap: re-check stale socket: %w", err)
			}
			if !os.SameFile(fi, again) {
				return fmt.Errorf("dnstap: %s changed while verifying it is stale; refusing to remove it", r.address)
			}
			if err := os.Remove(r.address); err != nil {
				return fmt.Errorf("dnstap: remove stale socket: %w", err)
			}
		}
	}
	ln, err := net.Listen(r.network, r.address)
	if err != nil {
		return fmt.Errorf("dnstap: listen %s %s: %w", r.network, r.address, err)
	}
	if r.network == "unix" {
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(true)
		}
		if err := os.Chmod(r.address, r.opts.SocketMode); err != nil {
			_ = ln.Close()
			return fmt.Errorf("dnstap: chmod socket: %w", err)
		}
	}
	r.mu.Lock()
	r.ln = ln
	r.mu.Unlock()
	r.startedAt.Store(time.Now().UnixNano())
	return nil
}

// probeStaleUnixSocket dials path: a successful connect means another
// process is actively listening (refuse to displace it); only a refused
// connection (no listener bound) proves the socket file is stale.
func probeStaleUnixSocket(path string) error {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("dnstap: %s has an active listener; refusing to replace it", path)
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	}
	return fmt.Errorf("dnstap: cannot verify %s is stale: %w", path, err)
}

// Addr returns the bound listener address (nil before Listen).
func (r *Receiver) Addr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln == nil {
		return nil
	}
	return r.ln.Addr()
}

// Start listens (if not yet listening) and serves until ctx is done, then
// closes the listener and every connection. wg tracks the serving goroutine.
func (r *Receiver) Start(ctx context.Context, wg *sync.WaitGroup) error {
	if r.Addr() == nil {
		if err := r.Listen(); err != nil {
			r.setErr(err)
			return err
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				r.Close()
			case <-done:
			}
		}()
		r.serve()
		close(done)
		r.Close()
	}()
	return nil
}

// Close stops accepting, closes all connections and waits for handlers.
func (r *Receiver) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.connWG.Wait()
		return
	}
	r.closed = true
	ln := r.ln
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	r.connWG.Wait()
}

func (r *Receiver) serve() {
	r.mu.Lock()
	ln := r.ln
	r.mu.Unlock()
	if ln == nil {
		return
	}
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			r.setErr(fmt.Errorf("accept: %w", err))
			backoff = min(max(backoff*2, 5*time.Millisecond), time.Second)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		if !r.peerAllowed(c) {
			r.rejected.Add(1)
			_ = c.Close()
			continue
		}
		r.mu.Lock()
		if r.closed || len(r.conns) >= r.opts.MaxConns {
			r.mu.Unlock()
			r.rejected.Add(1)
			_ = c.Close()
			continue
		}
		r.conns[c] = struct{}{}
		r.connWG.Add(1)
		r.mu.Unlock()
		go func() {
			defer r.connWG.Done()
			defer func() {
				r.mu.Lock()
				delete(r.conns, c)
				r.mu.Unlock()
				_ = c.Close()
			}()
			if err := r.handleConn(c); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				r.setErr(err)
			}
		}()
	}
}

// peerAllowed restricts TCP producers to loopback unless AllowRemoteTCP.
// Unix sockets rely on filesystem permissions (socket_mode).
func (r *Receiver) peerAllowed(c net.Conn) bool {
	if r.network != "tcp" || r.opts.AllowRemoteTCP {
		return true
	}
	ta, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	a, ok := netip.AddrFromSlice(ta.IP)
	return ok && a.Unmap().IsLoopback()
}

// handleConn runs the Frame Streams state machine for one connection.
func (r *Receiver) handleConn(c net.Conn) error {
	fr := newFrameReader(c, r.opts.MaxFrameBytes)
	_ = c.SetReadDeadline(time.Now().Add(handshakeTimeout))

	_, ctrl, err := fr.next()
	if err != nil {
		return r.frameErr(err)
	}
	if ctrl == nil {
		r.frameErrors.Add(1)
		return fmt.Errorf("%w: data frame before START", ErrProtocol)
	}
	bidi := false
	if ctrl.Type == ControlReady {
		bidi = true
		if len(ctrl.ContentTypes) > 0 && !hasContentType(ctrl.ContentTypes, ContentType) {
			r.frameErrors.Add(1)
			return fmt.Errorf("%w: sender offers no %s content type", ErrProtocol, ContentType)
		}
		if err := writeControl(c, ControlAccept, ContentType); err != nil {
			return err
		}
		if _, ctrl, err = fr.next(); err != nil {
			return r.frameErr(err)
		}
		if ctrl == nil {
			r.frameErrors.Add(1)
			return fmt.Errorf("%w: data frame before START", ErrProtocol)
		}
	}
	if ctrl.Type != ControlStart {
		r.frameErrors.Add(1)
		return fmt.Errorf("%w: expected START, got control type %d", ErrProtocol, ctrl.Type)
	}
	if len(ctrl.ContentTypes) > 0 && !hasContentType(ctrl.ContentTypes, ContentType) {
		r.frameErrors.Add(1)
		return fmt.Errorf("%w: unsupported content type %q", ErrProtocol, ctrl.ContentTypes)
	}
	// Streams are long-lived and may idle between queries, but once a frame
	// has started it must complete within frameTimeout.
	_ = c.SetReadDeadline(time.Time{})
	fr.frameStart = func() { _ = c.SetReadDeadline(time.Now().Add(r.frameTimeout)) }
	fr.frameEnd = func() { _ = c.SetReadDeadline(time.Time{}) }

	for {
		data, ctrl, err := fr.next()
		if err != nil {
			return r.frameErr(err)
		}
		if ctrl != nil {
			if ctrl.Type == ControlStop {
				if bidi {
					return writeControl(c, ControlFinish)
				}
				return nil
			}
			r.frameErrors.Add(1)
			return fmt.Errorf("%w: unexpected control type %d mid-stream", ErrProtocol, ctrl.Type)
		}
		r.HandleFrame(data, time.Now().UTC())
	}
}

func (r *Receiver) frameErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return err
	}
	r.frameErrors.Add(1)
	return err
}

func writeControl(c net.Conn, typ uint32, contentTypes ...string) error {
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.Write(EncodeControl(typ, contentTypes...))
	_ = c.SetWriteDeadline(time.Time{})
	return err
}

// HandleFrame decodes one dnstap data frame and enqueues the resulting
// event, if any. It reports whether an event was queued.
func (r *Receiver) HandleFrame(data []byte, now time.Time) bool {
	r.framesRead.Add(1)
	fr, err := DecodeFrame(data)
	if err != nil {
		r.parseErrors.Add(1)
		return false
	}
	ev, ok, err := r.Convert(fr, now)
	if err != nil {
		if errors.Is(err, ErrNotResponse) {
			r.invalidMsg.Add(1)
		} else {
			r.parseErrors.Add(1)
		}
		return false
	}
	// Only valid messages (including intentionally ignored ones such as
	// queries) count as data for silence detection; garbage does not.
	r.lastFrameAt.Store(now.UnixNano())
	if !ok {
		return false
	}
	return r.enqueue(ev)
}

// Convert turns a dnstap frame into a dns_observation event. ok is false for
// frames that are intentionally ignored (queries, other message types,
// non-local clients, unusable names).
func (r *Receiver) Convert(fr *Frame, now time.Time) (protocol.TelemetryEvent, bool, error) {
	if fr == nil || fr.Message == nil || (fr.Type != 0 && fr.Type != dnstapTypeMessage) {
		return protocol.TelemetryEvent{}, false, nil
	}
	m := fr.Message
	if m.Type != MessageClientResponse && m.Type != MessageResolverResponse {
		return protocol.TelemetryEvent{}, false, nil
	}
	client, ok := addrFromBytes(m.QueryAddress)
	if !ok {
		return protocol.TelemetryEvent{}, false, nil
	}
	if len(r.prefixes) > 0 && !domain.InAnyPrefix(client, r.prefixes) {
		return protocol.TelemetryEvent{}, false, nil
	}
	if len(m.ResponseMessage) == 0 {
		return protocol.TelemetryEvent{}, false, nil
	}
	msg, err := ParseDNS(m.ResponseMessage)
	if err != nil {
		return protocol.TelemetryEvent{}, false, err
	}
	// Only a response (QR=1) to exactly one IN question is attributable.
	if !msg.Response || msg.QDCount != 1 || msg.QClass != classIN {
		return protocol.TelemetryEvent{}, false, ErrNotResponse
	}
	qname, err := domain.Normalize(msg.QName)
	if err != nil {
		return protocol.TelemetryEvent{}, false, nil
	}
	obs := &protocol.DNSObservation{
		ClientIP: client.String(),
		QName:    qname,
		RRType:   TypeString(msg.QType),
		RCode:    RCodeString(msg.RCode),
	}
	if resolver, ok := addrFromBytes(m.ResponseAddress); ok {
		obs.ResolverIP = resolver.String()
	}
	answers, chain, dropped := attributeAnswers(qname, msg.Answers)
	obs.Answers, obs.CNAMEChain = answers, chain
	if dropped > 0 {
		r.unrelated.Add(int64(dropped))
	}
	at := now
	sec, nsec := m.ResponseTimeSec, m.ResponseTimeNsec
	if sec == 0 {
		sec, nsec = m.QueryTimeSec, m.QueryTimeNsec
	}
	if sec > 0 {
		// Validate before integer conversion: values beyond year 9999 (or
		// wrapping int64) cannot be serialized as RFC 3339 and would poison
		// the agent spool. Invalid sensor time falls back to receipt time.
		if sec > maxUnixSec || nsec >= 1e9 {
			r.invalidTime.Add(1)
		} else {
			at = time.Unix(int64(sec), int64(nsec)).UTC()
		}
	}
	return protocol.TelemetryEvent{
		Kind:             protocol.EventKindDNSObservation,
		EventID:          "dnstap-" + uuid.NewString(),
		SensorInstanceID: r.opts.SensorInstanceID,
		SensorRunID:      r.runID,
		CapturePoint:     r.opts.CapturePoint,
		ObservedAt:       at,
		DNS:              obs,
	}, true, nil
}

// attributeAnswers keeps only answer records reachable from qname: A/AAAA
// records whose owner is qname or a CNAME target reachable from it, and the
// CNAME chain followed in order. Records with unrelated or unparsable owners
// (e.g. injected additional names) are dropped and counted.
func attributeAnswers(qname string, rrs []RR) ([]protocol.DNSRR, []string, int) {
	type norm struct {
		rr     RR
		owner  string
		target string
		ok     bool
	}
	ns := make([]norm, len(rrs))
	cnames := map[string]string{}
	for i, rr := range rrs {
		owner, err := domain.Normalize(rr.Name)
		if err != nil {
			continue
		}
		ns[i] = norm{rr: rr, owner: owner, ok: true}
		if rr.Type == TypeCNAME {
			t, err := domain.Normalize(rr.Target)
			if err != nil {
				ns[i].ok = false
				continue
			}
			ns[i].target = t
			if _, dup := cnames[owner]; !dup {
				cnames[owner] = t
			}
		}
	}
	reach := map[string]bool{qname: true}
	var chain []string
	for cur, hops := qname, 0; hops < maxPointerHops; hops++ {
		next, ok := cnames[cur]
		if !ok || reach[next] {
			break
		}
		reach[next] = true
		chain = append(chain, next)
		cur = next
	}
	var out []protocol.DNSRR
	dropped := 0
	for _, n := range ns {
		if !n.ok || !reach[n.owner] {
			dropped++
			continue
		}
		switch n.rr.Type {
		case TypeA, TypeAAAA:
			out = append(out, protocol.DNSRR{
				Owner:  n.owner,
				RRType: TypeString(n.rr.Type),
				RData:  n.rr.Addr.String(),
				TTLSec: int(min(n.rr.TTL, 1<<31-1)),
			})
		case TypeCNAME:
			if cnames[n.owner] != n.target {
				dropped++ // a second, conflicting CNAME for the same owner
			}
		}
	}
	return out, chain, dropped
}

func addrFromBytes(b []byte) (netip.Addr, bool) {
	switch len(b) {
	case 4:
		return netip.AddrFrom4([4]byte(b)), true
	case 16:
		return netip.AddrFrom16([16]byte(b)).Unmap(), true
	}
	return netip.Addr{}, false
}

func (r *Receiver) enqueue(ev protocol.TelemetryEvent) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.queue) >= r.opts.MaxQueuedEvents {
		r.dropped.Add(1)
		return false
	}
	r.queue = append(r.queue, ev)
	r.eventsRead.Add(1)
	return true
}

// Drain removes and returns up to maxEvents queued events (FIFO).
func (r *Receiver) Drain(maxEvents int) []protocol.TelemetryEvent {
	if maxEvents <= 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := min(maxEvents, len(r.queue))
	if n == 0 {
		return nil
	}
	out := make([]protocol.TelemetryEvent, n)
	copy(out, r.queue[:n])
	rest := len(r.queue) - n
	copy(r.queue, r.queue[n:])
	clear(r.queue[rest:])
	r.queue = r.queue[:rest]
	if rest == 0 && cap(r.queue) > 4*DefaultMaxQueuedEvents {
		r.queue = nil
	}
	return out
}

// Pending is the current queue depth.
func (r *Receiver) Pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue)
}

// EventsRead counts events accepted into the queue.
func (r *Receiver) EventsRead() int64 { return r.eventsRead.Load() }

// Dropped counts events discarded because the queue was full.
func (r *Receiver) Dropped() int64 { return r.dropped.Load() }

// ParseErrors counts undecodable dnstap/DNS payloads.
func (r *Receiver) ParseErrors() int64 { return r.parseErrors.Load() }

// FrameErrors counts Frame Streams violations (incl. oversized frames).
func (r *Receiver) FrameErrors() int64 { return r.frameErrors.Load() }

// RejectedConns counts connections refused over the connection limit.
func (r *Receiver) RejectedConns() int64 { return r.rejected.Load() }

// InvalidTimes counts frames whose sensor timestamp was outside the
// serializable range (receipt time was used instead).
func (r *Receiver) InvalidTimes() int64 { return r.invalidTime.Load() }

// InvalidMessages counts DNS payloads rejected as not a single-question IN
// response (QR=0, QDCOUNT != 1, or non-IN class).
func (r *Receiver) InvalidMessages() int64 { return r.invalidMsg.Load() }

// UnrelatedRRs counts answer records dropped because their owner was not
// the question name or a CNAME target reachable from it.
func (r *Receiver) UnrelatedRRs() int64 { return r.unrelated.Load() }

// LastError is the most recent listener/connection error.
func (r *Receiver) LastError() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

func (r *Receiver) setErr(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.lastErr = err.Error()
	r.mu.Unlock()
}

// Clients is the number of currently connected dnstap producers.
func (r *Receiver) Clients() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// LastFrameAt is when the last valid dnstap message arrived (zero if never).
func (r *Receiver) LastFrameAt() time.Time {
	if n := r.lastFrameAt.Load(); n != 0 {
		return time.Unix(0, n).UTC()
	}
	return time.Time{}
}

// Status summarizes receiver health for AgentHealth.AdapterStatuses.
func (r *Receiver) Status() protocol.Adapter { return r.StatusAt(time.Now()) }

// StatusAt summarizes receiver health at now. Rules, worst wins:
//   - error: the listener never bound;
//   - degraded: queue drops are material (default at least 3 and 0.5% of
//     events in 10 minutes);
//   - degraded: parse/frame errors, invalid messages and rejected
//     connections are material (default at least 20 and 5% of frames and
//     connections in 10 minutes). Isolated errors, e.g. a LAN host sending a
//     few bad messages, only show in Counters;
//   - degraded: no valid message since listening began, or none for
//     SilenceAfter.
func (r *Receiver) StatusAt(now time.Time) protocol.Adapter {
	st := protocol.Adapter{Name: AdapterName, Status: adapterhealth.StatusOK, EventsRead: r.EventsRead(), LastError: r.LastError(), Drops: r.Dropped()}
	clients := r.Clients()
	st.Clients = &clients
	// A receiver that never managed to bind is an error, not merely degraded.
	listenFailed := r.Addr() == nil && st.LastError != ""
	dropped, parse, frame, rejected, invalid := r.Dropped(), r.ParseErrors(), r.FrameErrors(), r.RejectedConns(), r.InvalidMessages()
	frames := r.framesRead.Load()
	st.Counters = map[string]int64{
		"dropped": dropped, "parse_errors": parse, "frame_errors": frame, "rejected_conns": rejected,
		"invalid_time": r.InvalidTimes(), "invalid_messages": invalid, "frames": frames,
	}
	started := time.Time{}
	if n := r.startedAt.Load(); n != 0 {
		started = time.Unix(0, n)
	}
	r.mu.Lock()
	if r.malformWin == nil {
		base := started
		if base.IsZero() {
			base = now
		}
		r.malformWin = adapterhealth.NewErrorRate(r.opts.MalformedPolicy.WithDefaults(adapterhealth.DefaultMalformedPolicy), base)
		r.lossWin = adapterhealth.NewErrorRate(r.opts.LossPolicy.WithDefaults(adapterhealth.DefaultLossPolicy), base)
	}
	lossReason, lossBad := r.lossWin.Check(now, dropped, r.EventsRead()+dropped, "queue drops")
	malReason, malBad := r.malformWin.Check(now, parse+frame+invalid+rejected, frames+frame+rejected, "malformed input")
	r.mu.Unlock()
	if lossBad {
		adapterhealth.Worsen(&st, adapterhealth.StatusDegraded, lossReason)
	}
	if malBad {
		adapterhealth.Worsen(&st, adapterhealth.StatusDegraded, malReason)
	}
	if listenFailed {
		adapterhealth.Worsen(&st, adapterhealth.StatusError, "listener not bound")
		return st
	}
	silence := r.opts.SilenceAfter
	if silence == 0 {
		silence = DefaultSilenceAfter
	}
	if silence > 0 && !started.IsZero() {
		last := r.LastFrameAt()
		before := st.Reason
		adapterhealth.Silence{Grace: silence, Quiet: silence}.Apply(&st, started, last, now)
		if st.Reason != before && clients == 0 {
			adapterhealth.Worsen(&st, adapterhealth.StatusDegraded, "no producer connected")
		}
	} else if last := r.LastFrameAt(); !last.IsZero() {
		st.LastEventAt = &last
	}
	return st
}
