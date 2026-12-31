package agent

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// Phase 4: relay observed DNS answers of enforce_whitelist hosts to
// exitward-nft-helper's POST /v1/dns-allow. The agent filter is a pure
// optimization: the helper re-verifies every answer against its own verified
// signed bundle and never trusts the agent.

const (
	DefaultDNSAllowQueue      = 4096
	DefaultDNSAllowBatch      = 32
	DefaultDNSAllowFlushEvery = 200 * time.Millisecond
)

// DNSAllowSender is the helper client (NFTClient in production).
type DNSAllowSender interface {
	DNSAllow(ctx context.Context, req protocol.NFTHelperDNSAllowRequest) (*protocol.NFTHelperDNSAllowResponse, error)
}

// PolicySnapshotSource yields the agent's current verified policy bundle.
type PolicySnapshotSource interface {
	Snapshot() (*protocol.AgentPolicyBundle, string)
}

// enforcedIndex is the agent's view of which client addresses belong to
// enforce_whitelist hosts in one policy bundle.
type enforcedIndex struct {
	sha     string
	addrs   map[netip.Addr]bool
	cidrs   []netip.Prefix
	present bool
}

func buildEnforcedIndex(b *protocol.AgentPolicyBundle, sha string) *enforcedIndex {
	idx := &enforcedIndex{sha: sha, addrs: map[netip.Addr]bool{}, present: b != nil}
	if b == nil {
		return idx
	}
	enforced := map[string]bool{}
	for _, h := range b.Content.Hosts {
		if h.Mode == "enforce_whitelist" {
			enforced[h.ID] = true
		}
	}
	for _, a := range b.Content.AddressBindings {
		if ip, err := netip.ParseAddr(a.IP); err == nil && enforced[a.HostID] {
			idx.addrs[ip.Unmap()] = true
		}
	}
	for _, c := range b.Content.CIDRBindings {
		if p, err := netip.ParsePrefix(c.CIDR); err == nil && enforced[c.HostID] {
			idx.cidrs = append(idx.cidrs, p.Masked())
		}
	}
	return idx
}

func (x *enforcedIndex) contains(ip netip.Addr) bool {
	if x.addrs[ip] {
		return true
	}
	for _, p := range x.cidrs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// DNSAllowSyncer taps DNS observation events into a bounded queue and
// flushes them to the helper in small batches.
type DNSAllowSyncer struct {
	sender     DNSAllowSender
	src        PolicySnapshotSource
	queue      chan protocol.NFTHelperDNSObservation
	batch      int
	flushEvery time.Duration
	timeout    time.Duration

	idxMu sync.Mutex
	idx   *enforcedIndex

	mu        sync.Mutex
	status    string
	lastError string
	queued    int64
	dropped   int64
	filtered  int64
	sent      int64
	applied   int64
	rejected  int64
}

// NewDNSAllowSyncer builds a syncer; zero sizes take the defaults.
func NewDNSAllowSyncer(sender DNSAllowSender, src PolicySnapshotSource, queueSize, batch int, flushEvery, timeout time.Duration) *DNSAllowSyncer {
	if queueSize <= 0 {
		queueSize = DefaultDNSAllowQueue
	}
	if batch <= 0 {
		batch = DefaultDNSAllowBatch
	}
	if flushEvery <= 0 {
		flushEvery = DefaultDNSAllowFlushEvery
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &DNSAllowSyncer{sender: sender, src: src, queue: make(chan protocol.NFTHelperDNSObservation, queueSize),
		batch: batch, flushEvery: flushEvery, timeout: timeout, status: "ok"}
}

func (s *DNSAllowSyncer) index() *enforcedIndex {
	b, sha := s.src.Snapshot()
	s.idxMu.Lock()
	defer s.idxMu.Unlock()
	if s.idx == nil || s.idx.sha != sha || s.idx.present != (b != nil) {
		s.idx = buildEnforcedIndex(b, sha)
	}
	return s.idx
}

// observationOf extracts the A/AAAA answers of a DNS observation event.
func observationOf(ev protocol.TelemetryEvent) (protocol.NFTHelperDNSObservation, netip.Addr, bool) {
	if ev.Kind != protocol.EventKindDNSObservation || ev.DNS == nil || ev.DNS.QName == "" {
		return protocol.NFTHelperDNSObservation{}, netip.Addr{}, false
	}
	client, err := netip.ParseAddr(strings.TrimSpace(ev.DNS.ClientIP))
	if err != nil {
		return protocol.NFTHelperDNSObservation{}, netip.Addr{}, false
	}
	client = client.Unmap()
	o := protocol.NFTHelperDNSObservation{ClientIP: client.String(), QName: ev.DNS.QName}
	for _, rr := range ev.DNS.Answers {
		if !strings.EqualFold(rr.RRType, "A") && !strings.EqualFold(rr.RRType, "AAAA") {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(rr.RData))
		if err != nil {
			continue
		}
		o.Answers = append(o.Answers, protocol.NFTHelperDNSAnswer{IP: ip.String(), TTLSec: int64(rr.TTLSec)})
		if len(o.Answers) == protocol.NFTHelperDNSAllowMaxAnswers {
			break
		}
	}
	if len(o.Answers) == 0 {
		return protocol.NFTHelperDNSObservation{}, netip.Addr{}, false
	}
	return o, client, true
}

// Offer taps a batch of collected telemetry events. It never blocks: when
// the queue is full the observation is dropped and counted.
func (s *DNSAllowSyncer) Offer(evs []protocol.TelemetryEvent) {
	var idx *enforcedIndex
	var queued, dropped, filtered int64
	for _, ev := range evs {
		o, client, ok := observationOf(ev)
		if !ok {
			continue
		}
		if idx == nil {
			idx = s.index()
		}
		if !idx.contains(client) {
			filtered++
			continue
		}
		select {
		case s.queue <- o:
			queued++
		default:
			dropped++
		}
	}
	if queued+dropped+filtered == 0 {
		return
	}
	s.mu.Lock()
	s.queued += queued
	s.dropped += dropped
	s.filtered += filtered
	s.mu.Unlock()
}

func (s *DNSAllowSyncer) flush(ctx context.Context, batch []protocol.NFTHelperDNSObservation, logger *slog.Logger) {
	if len(batch) == 0 {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	resp, err := s.sender.DNSAllow(cctx, protocol.NFTHelperDNSAllowRequest{Observations: batch})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.status, s.lastError = "degraded", err.Error()
		if logger != nil {
			logger.Warn("dns_allow relay failed", "err", err, "observations", len(batch))
		}
		return
	}
	s.sent += int64(len(batch))
	s.applied += int64(resp.Applied)
	s.rejected += int64(resp.Rejected)
	s.status, s.lastError = "ok", ""
	if resp.Disabled != "" {
		s.lastError = "helper: " + resp.Disabled
	}
}

// Run batches queued observations and flushes them every flushEvery or once
// batch observations are pending, until ctx is done.
func (s *DNSAllowSyncer) Run(ctx context.Context, logger *slog.Logger) {
	t := time.NewTicker(s.flushEvery)
	defer t.Stop()
	batch := make([]protocol.NFTHelperDNSObservation, 0, s.batch)
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-s.queue:
			batch = append(batch, o)
			if len(batch) >= s.batch {
				s.flush(ctx, batch, logger)
				batch = batch[:0]
			}
		case <-t.C:
			s.flush(ctx, batch, logger)
			batch = batch[:0]
		}
	}
}

// DNSAllowStats are cumulative syncer counters.
type DNSAllowStats struct {
	Queued, Dropped, Filtered, Sent, Applied, Rejected int64
}

func (s *DNSAllowSyncer) Stats() DNSAllowStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return DNSAllowStats{s.queued, s.dropped, s.filtered, s.sent, s.applied, s.rejected}
}

// Adapter reports the syncer for AgentHealth.
func (s *DNSAllowSyncer) Adapter() protocol.Adapter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return protocol.Adapter{Name: "dns_allow", Status: s.status, LastError: s.lastError, EventsRead: s.sent, Drops: s.dropped}
}
