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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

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
}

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

	eventsRead  atomic.Int64
	dropped     atomic.Int64
	parseErrors atomic.Int64
	frameErrors atomic.Int64
	rejected    atomic.Int64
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
	}, nil
}

// Listen opens the socket. A stale Unix socket file is replaced; any other
// file type at the path is left alone and reported as an error.
func (r *Receiver) Listen() error {
	if r.network == "unix" {
		if fi, err := os.Lstat(r.address); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("dnstap: %s exists and is not a socket", r.address)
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
	return nil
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
	// Streams are long-lived and may idle between queries.
	_ = c.SetReadDeadline(time.Time{})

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
	fr, err := DecodeFrame(data)
	if err != nil {
		r.parseErrors.Add(1)
		return false
	}
	ev, ok, err := r.Convert(fr, now)
	if err != nil {
		r.parseErrors.Add(1)
		return false
	}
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
	for _, rr := range msg.Answers {
		owner := qname
		if n, err := domain.Normalize(rr.Name); err == nil {
			owner = n
		}
		switch rr.Type {
		case TypeCNAME:
			if cn, err := domain.Normalize(rr.Target); err == nil {
				obs.CNAMEChain = append(obs.CNAMEChain, cn)
			}
		case TypeA, TypeAAAA:
			obs.Answers = append(obs.Answers, protocol.DNSRR{
				Owner:  owner,
				RRType: TypeString(rr.Type),
				RData:  rr.Addr.String(),
				TTLSec: int(min(rr.TTL, 1<<31-1)),
			})
		}
	}
	at := now
	switch {
	case m.ResponseTimeSec > 0:
		at = time.Unix(int64(m.ResponseTimeSec), int64(m.ResponseTimeNsec%1e9)).UTC()
	case m.QueryTimeSec > 0:
		at = time.Unix(int64(m.QueryTimeSec), int64(m.QueryTimeNsec%1e9)).UTC()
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

// Status summarizes receiver health for AgentHealth.AdapterStatuses.
func (r *Receiver) Status() protocol.Adapter {
	st := protocol.Adapter{Name: AdapterName, Status: "ok", EventsRead: r.EventsRead(), LastError: r.LastError()}
	// A receiver that never managed to bind is an error, not merely degraded.
	listenFailed := r.Addr() == nil && st.LastError != ""
	var notes []string
	if d := r.Dropped(); d > 0 {
		notes = append(notes, "dropped="+strconv.FormatInt(d, 10))
	}
	if p := r.ParseErrors(); p > 0 {
		notes = append(notes, "parse_errors="+strconv.FormatInt(p, 10))
	}
	if f := r.FrameErrors(); f > 0 {
		notes = append(notes, "frame_errors="+strconv.FormatInt(f, 10))
	}
	if rc := r.RejectedConns(); rc > 0 {
		notes = append(notes, "rejected_conns="+strconv.FormatInt(rc, 10))
	}
	if len(notes) > 0 {
		st.Status = "degraded"
		if st.LastError == "" {
			st.LastError = strings.Join(notes, " ")
		} else {
			st.LastError += " (" + strings.Join(notes, " ") + ")"
		}
	}
	if listenFailed {
		st.Status = "error"
	}
	return st
}
