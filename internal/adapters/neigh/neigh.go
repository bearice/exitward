package neigh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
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

type rawNeighEntry struct {
	Dst    string   `json:"dst"`
	Dev    string   `json:"dev"`
	LLAddr string   `json:"lladdr"`
	State  []string `json:"state"`
}

// Watcher periodically reads the kernel ARP/NDP neighbor table via `ip -j neigh show`
// and emits EventKindHostBinding events whenever an IP -> MAC mapping appears or changes.
type Watcher struct {
	ipBinary         string
	interfaces       map[string]struct{}
	localPrefixes    []netip.Prefix
	sensorInstanceID string
	capturePoint     string

	lastSent   map[string]string // canonical IP -> normalized lowercase MAC
	eventsRead int64
}

func NewWatcher(ipBinary string, interfaces []string, localCIDRs []string, sensorInstanceID, capturePoint string) (*Watcher, error) {
	if strings.TrimSpace(ipBinary) == "" {
		ipBinary = "ip"
	}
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
		ipBinary:         ipBinary,
		interfaces:       ifSet,
		localPrefixes:    prefixes,
		sensorInstanceID: sensorInstanceID,
		capturePoint:     capturePoint,
		lastSent:         make(map[string]string),
	}, nil
}

func (w *Watcher) EventsRead() int64 { return w.eventsRead }

// Poll queries the kernel neighbor table and returns TelemetryEvents only for
// newly seen or changed IP -> MAC bindings within local_cidrs.
func (w *Watcher) Poll(ctx context.Context) ([]protocol.TelemetryEvent, error) {
	cmd := exec.CommandContext(ctx, w.ipBinary, "-j", "neigh", "show")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("run %s -j neigh show: %w", w.ipBinary, err)
	}
	entries, err := ParseNeighJSON(out, w.interfaces, w.localPrefixes)
	if err != nil {
		return nil, err
	}
	return w.DiffEvents(entries, time.Now().UTC()), nil
}

// DiffEvents compares a snapshot against previously emitted bindings and returns delta events.
func (w *Watcher) DiffEvents(entries []Entry, now time.Time) []protocol.TelemetryEvent {
	var events []protocol.TelemetryEvent
	for _, e := range entries {
		if prev, ok := w.lastSent[e.IP]; ok && prev == e.MAC {
			continue
		}
		w.lastSent[e.IP] = e.MAC
		w.eventsRead++
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", e.IP, e.MAC, e.Interface, now.UnixNano())))
		events = append(events, protocol.TelemetryEvent{
			Kind:             protocol.EventKindHostBinding,
			EventID:          "neigh-" + hex.EncodeToString(sum[:8]),
			SensorInstanceID: w.sensorInstanceID,
			CapturePoint:     w.capturePoint,
			ObservedAt:       now,
			HostBinding: &protocol.HostBindingObservation{
				IP:        e.IP,
				MAC:       e.MAC,
				Interface: e.Interface,
				State:     e.State,
			},
		})
	}
	return events
}

// ParseNeighJSON parses `ip -j neigh show` output, filtering to active IPv4/IPv6
// unicast entries inside localPrefixes and (when interfaces is non-empty) matching interfaces.
func ParseNeighJSON(data []byte, interfaces map[string]struct{}, localPrefixes []netip.Prefix) ([]Entry, error) {
	var raw []rawNeighEntry
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse ip neigh json: %w", err)
	}
	out := make([]Entry, 0, len(raw))
	for _, r := range raw {
		if len(interfaces) > 0 {
			if _, ok := interfaces[r.Dev]; !ok {
				continue
			}
		}
		state := pickActiveState(r.State)
		if state == "" {
			continue
		}
		mac, ok := NormalizeMAC(r.LLAddr)
		if !ok {
			continue
		}
		addr, ok := domain.CanonicalIP(r.Dst)
		if !ok {
			continue
		}
		if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		if len(localPrefixes) > 0 && !domain.InAnyPrefix(addr, localPrefixes) {
			continue
		}
		out = append(out, Entry{
			IP:        addr.String(),
			MAC:       mac,
			Interface: r.Dev,
			State:     state,
		})
	}
	return out, nil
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
	return strings.ToLower(hw.String()), true
}

func pickActiveState(states []string) string {
	for _, st := range states {
		switch strings.ToUpper(strings.TrimSpace(st)) {
		case "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT":
			return strings.ToUpper(strings.TrimSpace(st))
		}
	}
	return ""
}
