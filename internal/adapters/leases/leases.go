// Package leases turns DHCP server lease files (dnsmasq, ISC Kea memfile CSV)
// into host_binding events carrying the client's hostname. Pure Go: the lease
// file is stat-polled and re-parsed only when its mtime/size/inode change.
package leases

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// Supported lease file formats.
const (
	FormatAuto    = "auto"
	FormatDnsmasq = "dnsmasq"
	FormatKea     = "kea"
)

// MaxFileBytes bounds how much of a lease file is read per poll.
const MaxFileBytes = 32 << 20

// StartupBackdate mirrors neigh.StartupBackdate: leases present at agent start
// already existed, so the first poll's bindings are backdated.
const StartupBackdate = 10 * time.Minute

// Lease is one active DHCP lease with a usable Ethernet MAC.
type Lease struct {
	IP       string // canonical
	MAC      string // lowercase colon form, 48-bit
	Hostname string // sanitized; empty when unknown or "*"
	Expires  time.Time
}

// ---------------------------------------------------------------- parsing

// DetectFormat sniffs the first meaningful line of a lease file.
func DetectFormat(data []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "address,") || strings.Count(line, ",") >= 8 {
			return FormatKea
		}
		return FormatDnsmasq
	}
	return FormatDnsmasq
}

// Parse decodes data in the given format ("auto" sniffs it).
func Parse(format string, data []byte, now time.Time) ([]Lease, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", FormatAuto:
		return Parse(DetectFormat(data), data, now)
	case FormatDnsmasq:
		return ParseDnsmasq(bytes.NewReader(data), now)
	case FormatKea:
		return ParseKea(bytes.NewReader(data), now)
	}
	return nil, fmt.Errorf("unsupported lease format %q", format)
}

// ParseDnsmasq parses a dnsmasq lease file:
//
//	<expiry_epoch> <mac> <ipv4> <hostname|*> <client-id|*>
//	duid <server-duid>
//	<expiry_epoch> <iaid> <ipv6> <hostname|*> <client-duid>
//
// IPv6 MACs are recovered from DUID-LLT (00:01) / DUID-LL (00:03) Ethernet
// DUIDs; leases without a recoverable MAC are skipped. Expiry 0 = infinite.
func ParseDnsmasq(r io.Reader, now time.Time) ([]Lease, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var out []Lease
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[0] == "duid" {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || exp < 0 {
			continue
		}
		var expires time.Time
		if exp > 0 {
			expires = time.Unix(exp, 0).UTC()
			if !expires.After(now) {
				continue
			}
		}
		addr, ok := domain.CanonicalIP(f[2])
		if !ok {
			continue
		}
		var mac string
		if addr.Is4() {
			mac, ok = normalizeMAC(f[1])
		} else if len(f) >= 5 {
			mac, ok = MACFromDUID(f[4])
		} else {
			ok = false
		}
		if !ok {
			continue
		}
		name, _ := protocol.SanitizeHostname(f[3])
		out = append(out, Lease{IP: addr.String(), MAC: mac, Hostname: name, Expires: expires})
	}
	return out, sc.Err()
}

// ParseKea parses a Kea DHCPv4 memfile CSV lease file. The memfile is an
// append-only journal, so later rows for an address supersede earlier ones;
// rows with state != 0 (declined / expired-reclaimed) or valid_lifetime 0
// release the address.
func ParseKea(r io.Reader, now time.Time) ([]Lease, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	col := map[string]int{"address": 0, "hwaddr": 1, "valid_lifetime": 3, "expire": 4, "hostname": 8, "state": 9}
	byAddr := map[string]Lease{}
	var order []string
	first := true
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				continue
			}
			return nil, err
		}
		if first {
			first = false
			if len(rec) > 0 && strings.TrimSpace(rec[0]) == "address" {
				for i, h := range rec {
					col[strings.TrimSpace(h)] = i
				}
				continue
			}
		}
		get := func(name string) string {
			i, ok := col[name]
			if !ok || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		addr, ok := domain.CanonicalIP(get("address"))
		if !ok {
			continue
		}
		key := addr.String()
		if _, seen := byAddr[key]; !seen {
			order = append(order, key)
		}
		state := get("state")
		lifetime := get("valid_lifetime")
		exp, expErr := strconv.ParseInt(get("expire"), 10, 64)
		mac, macOK := normalizeMAC(get("hwaddr"))
		if (state != "" && state != "0") || lifetime == "0" || expErr != nil || !macOK {
			delete(byAddr, key)
			continue
		}
		var expires time.Time
		if exp > 0 {
			expires = time.Unix(exp, 0).UTC()
		}
		name, _ := protocol.SanitizeHostname(get("hostname"))
		byAddr[key] = Lease{IP: key, MAC: mac, Hostname: name, Expires: expires}
	}
	out := make([]Lease, 0, len(byAddr))
	for _, k := range order {
		l, ok := byAddr[k]
		if !ok || (!l.Expires.IsZero() && !l.Expires.After(now)) {
			continue
		}
		delete(byAddr, k) // emit once even if the address re-appeared later in order
		out = append(out, l)
	}
	return out, nil
}

// MACFromDUID extracts an Ethernet MAC from a DUID-LLT (type 1) or DUID-LL
// (type 3) with hardware type 1, given as colon/dash-separated hex bytes.
func MACFromDUID(raw string) (string, bool) {
	b, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "").Replace(strings.TrimSpace(raw)))
	if err != nil || len(b) < 4 {
		return "", false
	}
	duidType := uint16(b[0])<<8 | uint16(b[1])
	hwType := uint16(b[2])<<8 | uint16(b[3])
	if hwType != 1 {
		return "", false
	}
	var ll []byte
	switch duidType {
	case 1: // LLT: type(2) hwtype(2) time(4) linkaddr
		if len(b) != 14 {
			return "", false
		}
		ll = b[8:]
	case 3: // LL: type(2) hwtype(2) linkaddr
		if len(b) != 10 {
			return "", false
		}
		ll = b[4:]
	default:
		return "", false
	}
	return normalizeMAC(net.HardwareAddr(ll).String())
}

// normalizeMAC accepts only 48-bit unicast, non-zero MACs.
func normalizeMAC(raw string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 {
		return "", false
	}
	for _, x := range hw {
		if x != 0 {
			return strings.ToLower(hw.String()), true
		}
	}
	return "", false
}

// ---------------------------------------------------------------- watcher

type fileStamp struct {
	mtime time.Time
	size  int64
	inode uint64
}

// Watcher polls one lease file and buffers host_binding events for new or
// changed (ip, mac, hostname) tuples within local_cidrs.
type Watcher struct {
	path             string
	format           string
	localPrefixes    []netip.Prefix
	interval         time.Duration
	sensorInstanceID string
	capturePoint     string

	mu         sync.Mutex
	stamp      fileStamp
	polled     bool
	lastSent   map[string]string // ip -> mac|hostname
	pending    []protocol.TelemetryEvent
	eventsRead int64
	lastErr    string
}

func NewWatcher(path, format string, localCIDRs []string, interval time.Duration, sensorInstanceID, capturePoint string) (*Watcher, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "", FormatAuto:
		format = FormatAuto
	case FormatDnsmasq, FormatKea:
	default:
		return nil, fmt.Errorf("unsupported lease format %q", format)
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("lease file path is required")
	}
	prefixes := make([]netip.Prefix, 0, len(localCIDRs))
	for _, c := range localCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("parse local cidr %q: %w", c, err)
		}
		prefixes = append(prefixes, p)
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Watcher{
		path: path, format: format, localPrefixes: prefixes, interval: interval,
		sensorInstanceID: sensorInstanceID, capturePoint: capturePoint,
		lastSent: map[string]string{},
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

// Drain atomically removes and returns up to maxEvents buffered events.
func (w *Watcher) Drain(maxEvents int) []protocol.TelemetryEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(w.pending)
	if n == 0 {
		return nil
	}
	if maxEvents > 0 && n > maxEvents {
		n = maxEvents
	}
	out := make([]protocol.TelemetryEvent, n)
	copy(out, w.pending[:n])
	w.pending = w.pending[n:]
	return out
}

// Start polls immediately, then every interval until ctx is cancelled.
func (w *Watcher) Start(ctx context.Context, wg *sync.WaitGroup) {
	_, _ = w.Poll(time.Now())
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(w.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				_, _ = w.Poll(now)
			}
		}
	}()
}

// Poll re-reads the lease file if its stat stamp changed and buffers events
// for new/changed tuples. Returns the number of events added.
func (w *Watcher) Poll(now time.Time) (int, error) {
	fi, err := os.Stat(w.path)
	if err != nil {
		w.setErr(err)
		return 0, err
	}
	st := fileStamp{mtime: fi.ModTime(), size: fi.Size(), inode: inodeOf(fi)}
	w.mu.Lock()
	unchanged := w.polled && st == w.stamp
	w.mu.Unlock()
	if unchanged {
		return 0, nil
	}
	f, err := os.Open(w.path)
	if err != nil {
		w.setErr(err)
		return 0, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes))
	_ = f.Close()
	if err != nil {
		w.setErr(err)
		return 0, err
	}
	leases, err := Parse(w.format, data, now)
	if err != nil {
		w.setErr(err)
		return 0, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	initial := !w.polled
	w.stamp, w.polled, w.lastErr = st, true, ""
	return w.ingestLocked(leases, now, initial), nil
}

// IngestLeases filters/deduplicates leases into the pending queue (tests).
func (w *Watcher) IngestLeases(leases []Lease, now time.Time, initial bool) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ingestLocked(leases, now, initial)
}

func (w *Watcher) ingestLocked(leases []Lease, now time.Time, initial bool) int {
	obsAt := now.UTC()
	if initial {
		obsAt = obsAt.Add(-StartupBackdate)
	}
	next := make(map[string]string, len(leases))
	added := 0
	for _, l := range leases {
		addr, ok := domain.CanonicalIP(l.IP)
		if !ok || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		if len(w.localPrefixes) > 0 && !domain.InAnyPrefix(addr, w.localPrefixes) {
			continue
		}
		key := l.MAC + "|" + l.Hostname
		ip := addr.String()
		next[ip] = key
		if w.lastSent[ip] == key {
			continue
		}
		added++
		w.eventsRead++
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", ip, key, obsAt.UnixNano())))
		w.pending = append(w.pending, protocol.TelemetryEvent{
			Kind:             protocol.EventKindHostBinding,
			EventID:          "lease-" + hex.EncodeToString(sum[:8]),
			SensorInstanceID: w.sensorInstanceID,
			CapturePoint:     w.capturePoint,
			ObservedAt:       obsAt,
			HostBinding: &protocol.HostBindingObservation{
				IP:          ip,
				MAC:         l.MAC,
				State:       "dhcp_lease",
				InitialDump: initial,
				Hostname:    l.Hostname,
			},
		})
	}
	w.lastSent = next
	return added
}

func (w *Watcher) setErr(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err == nil {
		w.lastErr = ""
	} else {
		w.lastErr = err.Error()
	}
}
