package neigh

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

type Entry struct {
	IP        string
	MAC       string
	Interface string
	State     string
}

// Watcher maintains real-time IP -> MAC neighbor bindings for local_cidrs using
// Linux NETLINK_ROUTE (initial RTM_GETNEIGH dump + RTNLGRP_NEIGH multicast stream
// with ENOBUFS automatic resync). Zero subprocesses or external binaries required.
type Watcher struct {
	interfaces       map[string]struct{}
	localPrefixes    []netip.Prefix
	sensorInstanceID string
	capturePoint     string
	resyncInterval   time.Duration

	mu         sync.Mutex
	lastSent   map[string]string // canonical IP -> normalized lowercase MAC
	pending    []protocol.TelemetryEvent
	eventsRead int64
	lastErr    string
}

func NewWatcher(interfaces []string, localCIDRs []string, resyncInterval time.Duration, sensorInstanceID, capturePoint string) (*Watcher, error) {
	prefixes := make([]netip.Prefix, 0, len(localCIDRs))
	for _, c := range localCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("parse local cidr %q: %w", c, err)
		}
		prefixes = append(prefixes, p)
	}
	ifSet := make(map[string]struct{}, len(interfaces))
	for _, iface := range interfaces {
		iface = strings.TrimSpace(iface)
		if iface != "" {
			ifSet[iface] = struct{}{}
		}
	}
	return &Watcher{
		interfaces:       ifSet,
		localPrefixes:    prefixes,
		sensorInstanceID: sensorInstanceID,
		capturePoint:     capturePoint,
		resyncInterval:   resyncInterval,
		lastSent:         make(map[string]string),
	}, nil
}

func (w *Watcher) EventsRead() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.eventsRead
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

// Pending is the number of buffered host_binding events.
func (w *Watcher) Pending() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.pending)
}

// Drain atomically removes and returns up to maxEvents buffered host_binding events.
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
	w.pending = w.pending[n:]
	return out
}

// StartupBackdate is how far the agent backdates bindings learned from its
// initial startup neighbor dump. Kernel neighbor entries already existed before
// the agent started, so flows that began shortly before startup (for example
// from rotating IPv6 SLAAC privacy addresses) resolve to the MAC-matched host
// instead of creating ghost unknown-* hosts.
const StartupBackdate = 10 * time.Minute

// IngestEntries filters and deduplicates entries, buffering new/changed IP -> MAC
// mappings into the pending queue for delivery.
func (w *Watcher) IngestEntries(entries []Entry, now time.Time) int {
	return w.ingest(entries, now, false)
}

// IngestInitialDump ingests the startup dump with ObservedAt backdated by
// StartupBackdate and InitialDump set on every emitted binding.
func (w *Watcher) IngestInitialDump(entries []Entry, now time.Time) int {
	return w.ingest(entries, now.Add(-StartupBackdate), true)
}

func (w *Watcher) ingest(entries []Entry, now time.Time, initial bool) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	added := 0
	for _, e := range entries {
		if !w.acceptEntry(e) {
			continue
		}
		if prev, ok := w.lastSent[e.IP]; ok && prev == e.MAC {
			continue
		}
		w.lastSent[e.IP] = e.MAC
		w.eventsRead++
		added++
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", e.IP, e.MAC, e.Interface, now.UnixNano())))
		w.pending = append(w.pending, protocol.TelemetryEvent{
			Kind:             protocol.EventKindHostBinding,
			EventID:          "neigh-" + hex.EncodeToString(sum[:8]),
			SensorInstanceID: w.sensorInstanceID,
			CapturePoint:     w.capturePoint,
			ObservedAt:       now,
			HostBinding: &protocol.HostBindingObservation{
				IP:          e.IP,
				MAC:         e.MAC,
				Interface:   e.Interface,
				State:       e.State,
				InitialDump: initial,
			},
		})
	}
	return added
}

func (w *Watcher) acceptEntry(e Entry) bool {
	if len(w.interfaces) > 0 {
		if _, ok := w.interfaces[e.Interface]; !ok {
			return false
		}
	}
	addr, ok := domain.CanonicalIP(e.IP)
	if !ok {
		return false
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsLoopback() || addr.IsUnspecified() {
		return false
	}
	if len(w.localPrefixes) > 0 && !domain.InAnyPrefix(addr, w.localPrefixes) {
		return false
	}
	_, ok = NormalizeMAC(e.MAC)
	return ok
}

func NormalizeMAC(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	hw, err := net.ParseMAC(s)
	if err != nil {
		return "", false
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}
