package suricata

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// Suricata eve-log.ethernet L2 MAC attribution (Issue #15).
//
// With `outputs[].eve-log.ethernet: true` Suricata adds an `ether` object to
// every record. When enabled, the follower turns the local endpoint's
// (IP, MAC) pair into a synthetic host_binding event emitted immediately
// before its triggering record in the same batch, so the server attributes a
// brand-new IPv6 privacy / newly seen LAN address to its MAC host on the very
// first packet instead of racing neighbor / DHCP feeds.

// EtherBindingState is the host_binding State of synthetic L2 bindings.
const EtherBindingState = "suricata_ether"

const (
	defaultEtherMaxEntries = 8192
	defaultEtherTTL        = 5 * time.Minute
	// etherBindingApproxBytes charges a synthetic binding in the raw-line
	// byte approximation (callers without ReadLimits.EventSize).
	etherBindingApproxBytes = 256
)

// EthernetBinding configures Follower.EnableEthernetBinding.
type EthernetBinding struct {
	// CIDRs are the directly attached L2 prefixes whose addresses may be
	// bound to the frame MAC (required, normally ethernet_cidrs or
	// local_cidrs).
	CIDRs []string
	// IgnoreMACs are never bound (gateway, proxy-ARP responders).
	IgnoreMACs []string
	// MaxEntries / TTL bound the (ip, mac) dedup cache (defaults 8192 / 5m).
	MaxEntries int
	TTL        time.Duration
	// Now overrides the dedup clock (tests).
	Now func() time.Time
}

// EnableEthernetBinding turns on synthetic L2 host bindings. It must be called
// before the first read.
func (f *Follower) EnableEthernetBinding(cfg EthernetBinding) error {
	b := &etherBinder{
		ignore:     map[string]bool{},
		maxEntries: cfg.MaxEntries,
		ttl:        cfg.TTL,
		now:        cfg.Now,
		cache:      map[etherKey]*list.Element{},
		order:      list.New(),
	}
	if b.maxEntries <= 0 {
		b.maxEntries = defaultEtherMaxEntries
	}
	if b.ttl <= 0 {
		b.ttl = defaultEtherTTL
	}
	if b.now == nil {
		b.now = time.Now
	}
	for _, c := range cfg.CIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return fmt.Errorf("parse ethernet cidr %q: %w", c, err)
		}
		b.prefixes = append(b.prefixes, p.Masked())
	}
	if len(b.prefixes) == 0 {
		return fmt.Errorf("ethernet MAC binding requires at least one CIDR")
	}
	for _, raw := range cfg.IgnoreMACs {
		m, ok := domain.NormalizeUnicastMAC(raw)
		if !ok {
			return fmt.Errorf("invalid ethernet ignore mac %q", raw)
		}
		b.ignore[m] = true
	}
	f.ether = b
	return nil
}

type etherKey struct{ ip, mac string }

// etherEntry is a committed dedup entry: earliest is the earliest binding
// ObservedAt already delivered, at the wall-clock time it was (re)committed.
type etherEntry struct {
	key      etherKey
	earliest time.Time
	at       time.Time
}

// etherPending is a binding staged by an uncommitted read: it becomes a
// committed dedup entry only once CommitCursor passes end (the cursor right
// after its triggering line), so a refused line or a failed spool write that
// re-reads from an older cursor always re-emits the binding.
type etherPending struct {
	key        etherKey
	observedAt time.Time
	end        Cursor
}

type etherBinder struct {
	prefixes   []netip.Prefix
	ignore     map[string]bool
	maxEntries int
	ttl        time.Duration
	now        func() time.Time

	cache   map[etherKey]*list.Element // -> *etherEntry
	order   *list.List                 // committed entries, oldest commit first
	pending []etherPending
}

// beginRead prunes staged bindings that the read starting at start will
// produce again and returns the per-call dedup overlay (key -> earliest staged
// ObservedAt) for the still-staged ones.
func (b *etherBinder) beginRead(start Cursor, fromCommitted bool) map[etherKey]time.Time {
	if fromCommitted {
		b.pending = b.pending[:0]
	} else {
		kept := b.pending[:0]
		for _, p := range b.pending {
			if p.end.Inode == start.Inode && p.end.Offset <= start.Offset {
				kept = append(kept, p)
			}
		}
		b.pending = kept
	}
	overlay := make(map[etherKey]time.Time, len(b.pending))
	for _, p := range b.pending {
		if t, ok := overlay[p.key]; !ok || p.observedAt.Before(t) {
			overlay[p.key] = p.observedAt
		}
	}
	return overlay
}

// stage records an emitted binding (uncommitted) and updates the overlay.
func (b *etherBinder) stage(k etherKey, observedAt time.Time, end Cursor, overlay map[etherKey]time.Time) {
	b.pending = append(b.pending, etherPending{key: k, observedAt: observedAt, end: end})
	if t, ok := overlay[k]; !ok || observedAt.Before(t) {
		overlay[k] = observedAt
	}
}

// commit moves staged bindings at or before c into the bounded TTL cache.
func (b *etherBinder) commit(c Cursor) {
	if len(b.pending) == 0 {
		return
	}
	now := b.now()
	kept := b.pending[:0]
	for _, p := range b.pending {
		// A staged entry from another inode predates a rotation that the
		// follower only performs once everything before it is committed.
		if p.end.Inode != c.Inode || p.end.Offset <= c.Offset {
			b.remember(p.key, p.observedAt, now)
			continue
		}
		kept = append(kept, p)
	}
	b.pending = kept
}

func (b *etherBinder) remember(k etherKey, observedAt, now time.Time) {
	if el, ok := b.cache[k]; ok {
		e := el.Value.(*etherEntry)
		if now.Sub(e.at) >= b.ttl || observedAt.Before(e.earliest) {
			e.earliest = observedAt
		}
		e.at = now
		b.order.MoveToBack(el)
		return
	}
	b.cache[k] = b.order.PushBack(&etherEntry{key: k, earliest: observedAt, at: now})
	// Deterministic eviction: expired entries first, then the oldest commit.
	for b.order.Len() > b.maxEntries {
		front := b.order.Front()
		b.order.Remove(front)
		delete(b.cache, front.Value.(*etherEntry).key)
	}
	for front := b.order.Front(); front != nil; front = b.order.Front() {
		e := front.Value.(*etherEntry)
		if now.Sub(e.at) < b.ttl {
			break
		}
		b.order.Remove(front)
		delete(b.cache, e.key)
	}
}

// suppressed reports whether a binding for k observed at observedAt was
// already staged or committed (within the TTL) at the same or an earlier
// time. A strictly earlier observation (e.g. a backdated flow start) is
// emitted again so the server can extend the binding backwards.
func (b *etherBinder) suppressed(k etherKey, observedAt time.Time, overlay map[etherKey]time.Time) bool {
	if t, ok := overlay[k]; ok && !observedAt.Before(t) {
		return true
	}
	el, ok := b.cache[k]
	if !ok {
		return false
	}
	e := el.Value.(*etherEntry)
	if b.now().Sub(e.at) >= b.ttl {
		return false
	}
	return !observedAt.Before(e.earliest)
}

func (b *etherBinder) local(addr netip.Addr) bool {
	return domain.InAnyPrefix(addr, b.prefixes)
}

// bindingFor derives the synthetic binding for ev (or found=false). The local
// endpoint depends on the record type:
//   - tls / quic / http / flow: src_ip (the egress client); flow uses
//     src_macs[0] only when exactly one source MAC was seen;
//   - dns answers: the client picked by pickClientAndResolver, matched to the
//     frame side carrying that address;
//   - alert: whichever endpoint lies inside the ethernet CIDRs (src first).
func (b *etherBinder) bindingFor(raw *rawEveRecord, ev *protocol.TelemetryEvent, overlay map[etherKey]time.Time) (protocol.TelemetryEvent, etherKey, bool) {
	if raw == nil || raw.Ether == nil {
		return protocol.TelemetryEvent{}, etherKey{}, false
	}
	var ipRaw, macRaw string
	at := ev.ObservedAt
	switch {
	case ev.Kind == protocol.EventKindL7Observation && ev.L7 != nil:
		ipRaw, macRaw = ev.L7.SrcIP, raw.Ether.SrcMAC
	case ev.Kind == protocol.EventKindFlowSummary && ev.Flow != nil:
		if len(raw.Ether.SrcMACs) != 1 {
			return protocol.TelemetryEvent{}, etherKey{}, false
		}
		ipRaw, macRaw = ev.Flow.SrcIP, raw.Ether.SrcMACs[0]
		// Backdate to the flow start so the server's flow attribution at
		// flow.start already sees an open binding.
		if !ev.Flow.StartedAt.IsZero() && ev.Flow.StartedAt.Before(ev.ObservedAt) {
			at = ev.Flow.StartedAt
		}
	case ev.Kind == protocol.EventKindDNSObservation && ev.DNS != nil:
		client := ev.DNS.ClientIP
		if src, ok := domain.CanonicalIP(raw.SrcIP); ok && src.String() == client {
			ipRaw, macRaw = client, raw.Ether.SrcMAC
		} else if dst, ok := domain.CanonicalIP(raw.DestIP); ok && dst.String() == client {
			ipRaw, macRaw = client, raw.Ether.DestMAC
		}
	case ev.Kind == protocol.EventKindExternalSignal && ev.Signal != nil:
		if src, ok := domain.CanonicalIP(raw.SrcIP); ok && b.local(src) {
			ipRaw, macRaw = src.String(), raw.Ether.SrcMAC
		} else if dst, ok := domain.CanonicalIP(raw.DestIP); ok && b.local(dst) {
			ipRaw, macRaw = dst.String(), raw.Ether.DestMAC
		}
	}
	addr, ok := domain.CanonicalIP(ipRaw)
	if !ok || !b.local(addr) {
		return protocol.TelemetryEvent{}, etherKey{}, false
	}
	mac, ok := domain.NormalizeUnicastMAC(macRaw)
	if !ok || b.ignore[mac] {
		return protocol.TelemetryEvent{}, etherKey{}, false
	}
	k := etherKey{ip: addr.String(), mac: mac}
	if b.suppressed(k, at, overlay) {
		return protocol.TelemetryEvent{}, etherKey{}, false
	}
	sum := sha256.Sum256([]byte("ether:" + ev.EventID))
	return protocol.TelemetryEvent{
		EventID:          hex.EncodeToString(sum[:16]),
		Kind:             protocol.EventKindHostBinding,
		SensorInstanceID: ev.SensorInstanceID,
		SensorRunID:      ev.SensorRunID,
		CapturePoint:     ev.CapturePoint,
		ObservedAt:       at,
		HostBinding:      &protocol.HostBindingObservation{IP: k.ip, MAC: k.mac, State: EtherBindingState},
	}, k, true
}
