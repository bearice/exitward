// Package conntrack observes Linux netfilter connection tracking through a
// pure-Go NETLINK_NETFILTER (ctnetlink) multicast subscription and emits
// outbound flow_summary telemetry. It also provides the wire encoder that
// Phase 3D enforcement uses to evict established flows (IPCTNL_MSG_CT_DELETE).
//
// Zero subprocesses and zero external dependencies. The wire codec is
// platform-independent; only socket I/O lives behind //go:build linux.
package conntrack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/bearice/exitward/internal/adapters/adapterhealth"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// AdapterName is the AgentHealth adapter status name.
const AdapterName = "conntrack_netlink"

// Defaults applied by NewWatcher when a Config field is zero.
const (
	DefaultReceiveBufferBytes = 4 << 20
	DefaultMaxQueuedEvents    = 4096
	// startCacheFactor sizes the start-time fallback cache relative to the
	// event queue; it only holds egress flows seen on NEW without kernel timestamps.
	startCacheFactor = 16
)

// Config configures a Watcher.
type Config struct {
	LocalCIDRs []string
	// EmitNew also emits State:"active" summaries on NEW events. By default
	// only DESTROY (State:"closed") summaries with final counters are emitted.
	EmitNew            bool
	ReceiveBufferBytes int
	MaxQueuedEvents    int
	SensorInstanceID   string
	SensorRunID        string
	CapturePoint       string
	// Observer, when set, sees every egress NEW and DESTROY flow (whatever
	// EmitNew says) so Phase 3D enforcement can track active tuples for
	// eviction. It runs on the receive goroutine and must not block.
	Observer func(Flow)
	// LossPolicy decides when lost notifications are material relative to
	// events seen (zero fields: adapterhealth.DefaultLossPolicy).
	LossPolicy adapterhealth.ErrorPolicy
}

// Deleter evicts a conntrack entry identified by its original-direction
// tuple. Phase 3 enforcement calls it when a temporary grant expires or a
// deny activates so established flows are cut, not just new ones blocked.
type Deleter interface {
	DeleteFlow(ctx context.Context, orig Tuple) error
}

// ErrNotFound is returned by DeleteFlow when no matching entry exists (ENOENT).
var ErrNotFound = errors.New("conntrack: entry not found")

// Watcher converts ctnetlink events into bounded, non-blocking flow_summary telemetry.
type Watcher struct {
	cfg      Config
	prefixes []netip.Prefix

	mu          sync.Mutex
	pending     []protocol.TelemetryEvent
	eventsRead  int64
	kernelDrops int64 // ENOBUFS: kernel dropped multicast notifications
	queueDrops  int64 // local queue overflow (newest dropped)
	malformed   int64
	lastErr     string
	startCache  map[uint32]time.Time
	createdAt   time.Time
	dropWin     *adapterhealth.ErrorRate
	overrunWin  *adapterhealth.ErrorRate
}

// NewWatcher validates cfg and applies defaults.
func NewWatcher(cfg Config) (*Watcher, error) {
	prefixes := make([]netip.Prefix, 0, len(cfg.LocalCIDRs))
	for _, c := range cfg.LocalCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("parse local cidr %q: %w", c, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	if cfg.ReceiveBufferBytes <= 0 {
		cfg.ReceiveBufferBytes = DefaultReceiveBufferBytes
	}
	if cfg.MaxQueuedEvents <= 0 {
		cfg.MaxQueuedEvents = DefaultMaxQueuedEvents
	}
	return &Watcher{
		cfg:        cfg,
		prefixes:   prefixes,
		startCache: make(map[uint32]time.Time),
		createdAt:  time.Now(),
	}, nil
}

// EventsRead is the cumulative number of flow_summary events queued.
func (w *Watcher) EventsRead() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.eventsRead
}

// Drops is the cumulative number of lost notifications: kernel ENOBUFS
// overruns plus local queue overflows.
func (w *Watcher) Drops() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.kernelDrops + w.queueDrops
}

// KernelDrops counts ENOBUFS receive overruns (each may represent many lost events).
func (w *Watcher) KernelDrops() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.kernelDrops
}

// QueueDrops counts events dropped because the in-memory queue was full.
func (w *Watcher) QueueDrops() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.queueDrops
}

// Malformed counts ctnetlink messages skipped as unparseable.
func (w *Watcher) Malformed() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.malformed
}

func (w *Watcher) LastError() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastErr
}

func (w *Watcher) setLastError(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err == nil {
		w.lastErr = ""
	} else {
		w.lastErr = err.Error()
	}
}

// Status reports the conntrack_netlink adapter health: "error" while the last
// socket operation failed, "degraded" while notification loss is material, else "ok".
func (w *Watcher) Status() protocol.Adapter { return w.StatusAt(time.Now()) }

// StatusAt reports "error" on socket failure, "degraded" when kernel ENOBUFS
// overruns reach the loss minimum count within the window (default 3 in 10
// minutes; each overrun may hide many lost events, so no ratio applies) or
// queue drops are material (default at least 3 and 0.5% of events in 10
// minutes), else "ok".
// Drops stays cumulative.
func (w *Watcher) StatusAt(now time.Time) protocol.Adapter {
	w.mu.Lock()
	defer w.mu.Unlock()
	drops := w.kernelDrops + w.queueDrops
	a := protocol.Adapter{
		Name:       AdapterName,
		Status:     adapterhealth.StatusOK,
		LastError:  w.lastErr,
		EventsRead: w.eventsRead,
		Drops:      drops,
		Counters:   map[string]int64{"kernel_drops": w.kernelDrops, "queue_drops": w.queueDrops},
	}
	if w.dropWin == nil {
		policy := w.cfg.LossPolicy.WithDefaults(adapterhealth.DefaultLossPolicy)
		w.dropWin = adapterhealth.NewErrorRate(policy, w.createdAt)
		w.overrunWin = adapterhealth.NewErrorRate(policy, w.createdAt)
	}
	// An ENOBUFS overrun may have lost any number of events, so overruns
	// are judged by count alone; queue drops are single events and use
	// count plus ratio.
	if reason, bad := w.overrunWin.CheckCount(now, w.kernelDrops, "kernel ENOBUFS overruns"); bad {
		adapterhealth.Worsen(&a, adapterhealth.StatusDegraded, reason)
	}
	if reason, bad := w.dropWin.Check(now, w.queueDrops, w.eventsRead+w.queueDrops, "queue drops"); bad {
		adapterhealth.Worsen(&a, adapterhealth.StatusDegraded, reason)
	}
	if w.lastErr != "" {
		adapterhealth.Worsen(&a, adapterhealth.StatusError, "")
	}
	return a
}

// Pending is the current queue depth.
func (w *Watcher) Pending() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.pending)
}

// Drain atomically removes and returns up to maxEvents queued events.
func (w *Watcher) Drain(maxEvents int) []protocol.TelemetryEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 {
		return nil
	}
	n := len(w.pending)
	if maxEvents > 0 && n > maxEvents {
		n = maxEvents
	}
	out := make([]protocol.TelemetryEvent, n)
	copy(out, w.pending[:n])
	clear(w.pending[:n])
	w.pending = w.pending[n:]
	if len(w.pending) == 0 {
		w.pending = nil
	}
	return out
}

// Ingest filters parsed flows to outbound egress traffic and enqueues
// flow_summary events. It never blocks: when the queue is full the newest
// event is dropped and counted. It returns the number of events enqueued.
func (w *Watcher) Ingest(flows []Flow, now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	added := 0
	for i := range flows {
		f := &flows[i]
		src, dst, ok := w.egress(f)
		if !ok {
			continue
		}
		start := w.flowStart(f, now)
		if w.cfg.Observer != nil {
			w.cfg.Observer(*f)
		}
		if f.Type == MsgNew && !w.cfg.EmitNew {
			continue
		}
		ev := w.toEvent(f, src, dst, start, now)
		if len(w.pending) >= w.cfg.MaxQueuedEvents {
			w.queueDrops++
			continue
		}
		w.pending = append(w.pending, ev)
		w.eventsRead++
		added++
	}
	return added
}

// egress applies local_cidrs filtering: the pre-NAT source must be inside
// local_cidrs (when configured) and the post-NAT destination must be public
// and outside local_cidrs.
func (w *Watcher) egress(f *Flow) (src, dst netip.Addr, ok bool) {
	if f.Family != afInet && f.Family != afInet6 {
		return src, dst, false
	}
	src, _ = f.PreNATSource()
	dst, _ = f.PostNATDestination()
	src, dst = src.Unmap(), dst.Unmap()
	if !src.IsValid() || !dst.IsValid() {
		return src, dst, false
	}
	if len(w.prefixes) > 0 {
		if !domain.InAnyPrefix(src, w.prefixes) || domain.InAnyPrefix(dst, w.prefixes) {
			return src, dst, false
		}
	}
	if !domain.IsPublicIP(dst) {
		return src, dst, false
	}
	return src, dst, true
}

// flowStart returns the kernel start timestamp when available. Without
// nf_conntrack_timestamp it falls back to a bounded cache of NEW observation
// times so NEW and DESTROY summaries share one SensorFlowID and a duration.
// Caller holds w.mu.
func (w *Watcher) flowStart(f *Flow, now time.Time) time.Time {
	if !f.Start.IsZero() {
		if f.HasID {
			delete(w.startCache, f.ID)
		}
		return f.Start
	}
	if !f.HasID {
		return now
	}
	switch f.Type {
	case MsgNew:
		if len(w.startCache) >= w.cfg.MaxQueuedEvents*startCacheFactor {
			for k := range w.startCache { // evict an arbitrary entry
				delete(w.startCache, k)
				break
			}
		}
		w.startCache[f.ID] = now
		return now
	default:
		if t, ok := w.startCache[f.ID]; ok {
			delete(w.startCache, f.ID)
			return t
		}
		return now
	}
}

func (w *Watcher) toEvent(f *Flow, src, dst netip.Addr, start, now time.Time) protocol.TelemetryEvent {
	_, srcPort := f.PreNATSource()
	_, dstPort := f.PostNATDestination()
	state := "active"
	end := now
	if f.Type == MsgDestroy {
		state = "closed"
		if !f.Stop.IsZero() {
			end = f.Stop
		}
	}
	if end.Before(start) {
		end = start
	}
	flowID := "ct-" + strconv.FormatUint(uint64(f.ID), 10) + "-" + strconv.FormatInt(start.UnixNano(), 10)
	fs := &protocol.FlowSummary{
		SrcIP:         src.String(),
		SrcPort:       int(srcPort),
		DstIP:         dst.String(),
		DstPort:       int(dstPort),
		L4Proto:       ProtoName(f.Orig.Proto),
		BytesOut:      clampInt64(f.OrigCounters.Bytes),
		BytesIn:       clampInt64(f.ReplyCounters.Bytes),
		PacketsOut:    clampInt64(f.OrigCounters.Packets),
		PacketsIn:     clampInt64(f.ReplyCounters.Packets),
		DurationSec:   int(end.Sub(start) / time.Second),
		StartedAt:     start,
		EndedAt:       end,
		State:         state,
		NATTranslated: f.NATTranslated(),
	}
	if f.HasTCPState {
		fs.TCPState = TCPStateName(f.TCPState)
	}
	sum := sha256.Sum256([]byte(flowID + "|" + state + "|" + strconv.FormatInt(now.UnixNano(), 10) + "|" +
		strconv.FormatUint(f.OrigCounters.Bytes, 10) + "|" + strconv.FormatUint(f.ReplyCounters.Bytes, 10)))
	return protocol.TelemetryEvent{
		Kind:             protocol.EventKindFlowSummary,
		EventID:          "ct-" + hex.EncodeToString(sum[:16]),
		SensorInstanceID: w.cfg.SensorInstanceID,
		SensorRunID:      w.cfg.SensorRunID,
		SensorFlowID:     flowID,
		CapturePoint:     w.cfg.CapturePoint,
		ObservedAt:       now,
		Flow:             fs,
	}
}

func clampInt64(v uint64) int64 {
	if v > 1<<63-1 {
		return 1<<63 - 1
	}
	return int64(v)
}

// recvFunc reads one netlink datagram into buf.
type recvFunc func(buf []byte) (int, error)

// recvAction classifies a receive error.
type recvAction int

const (
	recvRetry   recvAction = iota // timeout/interrupt: check ctx and read again
	recvOverrun                   // ENOBUFS: count a drop and keep reading
	recvBackoff                   // other error: record, back off, retry
)

func classifyRecvError(err error) recvAction {
	switch {
	case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EWOULDBLOCK), errors.Is(err, syscall.EINTR):
		return recvRetry
	case errors.Is(err, syscall.ENOBUFS):
		return recvOverrun
	default:
		return recvBackoff
	}
}

// runLoop drains the netlink socket until ctx is cancelled. recv is expected
// to return EAGAIN periodically (SO_RCVTIMEO) so cancellation is prompt.
// ENOBUFS never terminates the loop: it is counted and reading continues.
func (w *Watcher) runLoop(ctx context.Context, recv recvFunc, backoff time.Duration, now func() time.Time) {
	buf := make([]byte, 256*1024)
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := recv(buf)
		if err != nil {
			switch classifyRecvError(err) {
			case recvRetry:
				continue
			case recvOverrun:
				w.mu.Lock()
				w.kernelDrops++
				w.mu.Unlock()
				continue
			default:
				w.setLastError(err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				continue
			}
		}
		if n <= 0 {
			continue
		}
		res := ParseMessages(buf[:n])
		if res.Malformed > 0 {
			w.mu.Lock()
			w.malformed += int64(res.Malformed)
			w.mu.Unlock()
		}
		if len(res.Flows) > 0 {
			w.Ingest(res.Flows, now().UTC())
		}
		w.setLastError(nil)
	}
}
