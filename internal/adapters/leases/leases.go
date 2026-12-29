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

// MaxFileBytes bounds the lease file size; larger files are rejected (never
// silently truncated, which would read as mass lease withdrawal).
const MaxFileBytes = 32 << 20

// MaxPending bounds the per-IP coalesced event queue. On overflow the
// remaining changes are deferred and the file is re-parsed on the next poll.
const MaxPending = 4096

// ErrFileTooLarge reports a lease file above MaxFileBytes.
var ErrFileTooLarge = fmt.Errorf("lease file exceeds %d bytes", MaxFileBytes)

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
	byIP := map[string]int{} // ip -> index in out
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
			mac, ok = domain.NormalizeUnicastMAC(f[1])
		} else if len(f) >= 5 {
			mac, ok = MACFromDUID(f[4])
		} else {
			ok = false
		}
		if !ok {
			continue
		}
		name, _ := protocol.SanitizeHostname(f[3])
		l := Lease{IP: addr.String(), MAC: mac, Hostname: name, Expires: expires}
		// Conflicting rows for one IP: keep the latest expiry (0 = infinite).
		if i, dup := byIP[l.IP]; dup {
			if laterExpiry(l.Expires, out[i].Expires) {
				out[i] = l
			}
			continue
		}
		byIP[l.IP] = len(out)
		out = append(out, l)
	}
	return out, sc.Err()
}

// laterExpiry reports whether a expires after b (zero = never expires).
func laterExpiry(a, b time.Time) bool {
	switch {
	case b.IsZero():
		return false
	case a.IsZero():
		return true
	}
	return a.After(b)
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
		// Strict numeric fields: malformed rows are skipped outright and
		// never release (or create) a lease.
		state := int64(0)
		if raw := get("state"); raw != "" {
			v, err := strconv.ParseInt(raw, 10, 32)
			if err != nil || v < 0 {
				continue
			}
			state = v
		}
		lifetime, err := strconv.ParseUint(get("valid_lifetime"), 10, 32)
		if err != nil {
			continue
		}
		exp, err := strconv.ParseInt(get("expire"), 10, 64)
		if err != nil || exp < 0 {
			continue
		}
		mac, macOK := domain.NormalizeUnicastMAC(get("hwaddr"))
		if state != 0 || lifetime == 0 || !macOK {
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
	return domain.NormalizeUnicastMAC(net.HardwareAddr(ll).String())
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
	reparse    bool      // force a re-parse (pending overflow)
	nextExpiry time.Time // earliest finite lease expiry seen in the last parse
	lastSent   map[string]sentLease
	pending    map[string]protocol.TelemetryEvent // coalesced by IP
	order      []string                           // FIFO of pending IPs
	eventsRead int64
	lastErr    string
}

type sentLease struct{ mac, hostname string }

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
		lastSent: map[string]sentLease{},
		pending:  map[string]protocol.TelemetryEvent{},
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

// Pending returns the number of buffered (per-IP coalesced) events.
func (w *Watcher) Pending() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.order)
}

// Drain atomically removes and returns up to maxEvents buffered events in
// first-queued order (each IP carries only its latest state).
func (w *Watcher) Drain(maxEvents int) []protocol.TelemetryEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(w.order)
	if n == 0 {
		return nil
	}
	if maxEvents > 0 && n > maxEvents {
		n = maxEvents
	}
	out := make([]protocol.TelemetryEvent, 0, n)
	for _, ip := range w.order[:n] {
		out = append(out, w.pending[ip])
		delete(w.pending, ip)
	}
	w.order = append([]string(nil), w.order[n:]...)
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
	// Re-parse when the file changed, a previous poll overflowed the queue,
	// or a lease has expired in place (servers need not rewrite the file).
	unchanged := w.polled && st == w.stamp && !w.reparse &&
		(w.nextExpiry.IsZero() || now.Before(w.nextExpiry))
	w.mu.Unlock()
	if unchanged {
		return 0, nil
	}
	f, err := os.Open(w.path)
	if err != nil {
		w.setErr(err)
		return 0, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	_ = f.Close()
	if err == nil && len(data) > MaxFileBytes {
		err = ErrFileTooLarge
	}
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
	w.reparse = false
	w.nextExpiry = time.Time{}
	next := make(map[string]sentLease, len(leases))
	added := 0
	for _, l := range leases {
		addr, ok := domain.CanonicalIP(l.IP)
		if !ok || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		if len(w.localPrefixes) > 0 && !domain.InAnyPrefix(addr, w.localPrefixes) {
			continue
		}
		if !l.Expires.IsZero() && (w.nextExpiry.IsZero() || l.Expires.Before(w.nextExpiry)) {
			w.nextExpiry = l.Expires
		}
		ip := addr.String()
		cur := sentLease{mac: l.MAC, hostname: l.Hostname}
		if prev, ok := w.lastSent[ip]; ok && prev == cur {
			next[ip] = cur
			continue
		}
		if !w.enqueueLocked(ip, protocol.HostBindingObservation{
			IP: ip, MAC: l.MAC, State: "dhcp_lease", InitialDump: initial, Hostname: l.Hostname,
		}, obsAt) {
			// Deferred: keep the previously sent state so it is retried.
			if prev, ok := w.lastSent[ip]; ok {
				next[ip] = prev
			}
			continue
		}
		next[ip] = cur
		added++
	}
	// Leases that disappeared (expired / released) withdraw their binding,
	// scoped server-side to the lease owner's MAC. Never on the first parse:
	// there is no previous state to withdraw.
	if !initial {
		for ip, prev := range w.lastSent {
			if _, still := next[ip]; still {
				continue
			}
			if !w.enqueueLocked(ip, protocol.HostBindingObservation{
				IP: ip, MAC: prev.mac, State: "dhcp_lease_end", Withdrawn: true,
			}, obsAt) {
				next[ip] = prev
				continue
			}
			added++
		}
	}
	w.lastSent = next
	return added
}

// enqueueLocked coalesces ev into the per-IP pending queue. It returns false
// (and schedules a re-parse) when a new IP would exceed MaxPending.
func (w *Watcher) enqueueLocked(ip string, hb protocol.HostBindingObservation, obsAt time.Time) bool {
	if _, queued := w.pending[ip]; !queued {
		if len(w.order) >= MaxPending {
			w.reparse = true
			return false
		}
		w.order = append(w.order, ip)
	}
	w.eventsRead++
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%t|%d", ip, hb.MAC, hb.Hostname, hb.Withdrawn, obsAt.UnixNano())))
	w.pending[ip] = protocol.TelemetryEvent{
		Kind:             protocol.EventKindHostBinding,
		EventID:          "lease-" + hex.EncodeToString(sum[:8]),
		SensorInstanceID: w.sensorInstanceID,
		CapturePoint:     w.capturePoint,
		ObservedAt:       obsAt,
		HostBinding:      &hb,
	}
	return true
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
