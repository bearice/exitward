package suricata

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bearice/exitward/internal/adapters/adapterhealth"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

type Cursor struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// BatchResult holds one incremental read from the EVE log along with explicit
// backpressure/rotation signals for the caller.
type BatchResult struct {
	Events      []protocol.TelemetryEvent
	Cursor      Cursor
	ApproxBytes int64
	HasMore     bool
	Rotated     bool
	// Refused reports that the next complete event was left unread because
	// its encoded size did not fit the remaining byte budget (ReadLimits
	// with EventSize); the cursor stops before it.
	Refused bool
}

const headSigBytes = 64

type Follower struct {
	path             string
	sensorInstanceID string
	sensorRunID      string
	capturePoint     string
	localPrefixes    []netip.Prefix
	maxLineBytes     int
	startAtEnd       bool

	file    *os.File
	fileIno uint64
	headSig []byte

	cursor       Cursor
	ether        *etherBinder
	parseErrors  int64
	captureDrops int64
	eventsRead   int64

	// Health tracking (see health.go).
	startedAt  time.Time
	lastLineAt time.Time
	capture    *adapterhealth.CaptureWindow
	linesRead  int64
	parseWin   *adapterhealth.ErrorRate
}

func NewFollower(path, sensorInstanceID, sensorRunID, capturePoint string, localCIDRs []string, maxLineBytes int, start Cursor) (*Follower, error) {
	prefixes := make([]netip.Prefix, 0, len(localCIDRs))
	for _, c := range localCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("parse local cidr %q: %w", c, err)
		}
		prefixes = append(prefixes, p)
	}
	if maxLineBytes <= 0 {
		maxLineBytes = 1 << 20
	}
	return &Follower{
		path:             path,
		sensorInstanceID: sensorInstanceID,
		sensorRunID:      sensorRunID,
		capturePoint:     capturePoint,
		localPrefixes:    prefixes,
		maxLineBytes:     maxLineBytes,
		cursor:           start,
		startedAt:        time.Now().UTC(),
		capture:          adapterhealth.NewCaptureWindow(0),
	}, nil
}

func (f *Follower) SetStartAtEnd(v bool) { f.startAtEnd = v }
func (f *Follower) Cursor() Cursor       { return f.cursor }
func (f *Follower) CommitCursor(c Cursor) {
	f.cursor = c
	if f.ether != nil {
		f.ether.commit(c)
	}
}
func (f *Follower) ParseErrors() int64  { return f.parseErrors }
func (f *Follower) CaptureDrops() int64 { return f.captureDrops }
func (f *Follower) EventsRead() int64   { return f.eventsRead }

// Close releases any retained EVE file descriptor.
func (f *Follower) Close() error {
	if f.file != nil {
		err := f.file.Close()
		f.file = nil
		f.fileIno = 0
		f.headSig = nil
		return err
	}
	return nil
}

func readHeadSig(file *os.File) []byte {
	var buf [headSigBytes]byte
	n, _ := file.ReadAt(buf[:], 0)
	if n <= 0 {
		return nil
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out
}

// ReadBatch reads from the committed cursor up to maxEvents / maxBatchBytes.
// It returns nextCursor without mutating f.cursor until the caller calls CommitCursor.
func (f *Follower) ReadBatch(maxEvents int, maxBatchBytes int64) ([]protocol.TelemetryEvent, Cursor, bool, error) {
	res, err := f.ReadBatchFrom(f.cursor, maxEvents, maxBatchBytes)
	return res.Events, res.Cursor, res.HasMore, err
}

// ReadBatchFrom reads complete JSON lines starting from start, keeping an open
// file descriptor across polls so lines appended before a rename rotation are
// drained to EOF before switching to the new file. It never closes or switches
// away from the old descriptor while start != f.cursor (uncommitted staged data).
func (f *Follower) ReadBatchFrom(start Cursor, maxEvents int, maxBatchBytes int64) (BatchResult, error) {
	return f.ReadBatchLimited(start, ReadLimits{MaxEvents: maxEvents, MaxBytes: maxBatchBytes})
}

// ReadLimits bounds one ReadBatchLimited call.
type ReadLimits struct {
	MaxEvents int
	MaxBytes  int64
	// EventSize, when set, is the exact encoded size used for byte
	// accounting (instead of the raw-line approximation). An event that
	// would push the total past MaxBytes is not consumed: the cursor stops
	// before its line so it carries over to the next batch intact.
	// Unencodable events (ok=false) are returned uncharged for the caller
	// to isolate.
	EventSize func(*protocol.TelemetryEvent) (size int64, ok bool)
	// AllowOversizeFirst lets the first event of an otherwise empty batch
	// exceed MaxBytes so one large event can never wedge the follower.
	AllowOversizeFirst bool
}

// ReadBatchLimited is ReadBatchFrom with exact, non-overshooting byte
// accounting when lim.EventSize is set.
func (f *Follower) ReadBatchLimited(start Cursor, lim ReadLimits) (BatchResult, error) {
	maxEvents, maxBatchBytes := lim.MaxEvents, lim.MaxBytes
	if maxEvents <= 0 {
		maxEvents = 500
	}
	if maxBatchBytes <= 0 {
		maxBatchBytes = 2 << 20
	}

	// Ethernet MAC bindings staged by earlier (still uncommitted) reads stay
	// valid only for lines before start; a read from the committed cursor
	// (a retry) or from an earlier offset re-emits them.
	var overlay map[etherKey]time.Time
	if f.ether != nil {
		overlay = f.ether.beginRead(start, start == f.cursor)
	}

	// Allow at most one switch to a rotated file per call.
	for attempt := 0; attempt < 2; attempt++ {
		if f.file == nil {
			file, err := os.Open(f.path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return BatchResult{Cursor: start}, nil
				}
				return BatchResult{Cursor: start}, err
			}
			st, err := file.Stat()
			if err != nil {
				_ = file.Close()
				return BatchResult{Cursor: start}, err
			}
			ino := fileInode(st)
			f.file = file
			f.fileIno = ino
			f.headSig = readHeadSig(file)
			if start.Inode == 0 {
				start.Inode = ino
				if f.startAtEnd && start.Offset == 0 {
					start.Offset = st.Size()
					return BatchResult{Cursor: start}, nil
				}
			} else if start.Inode != ino {
				start.Inode = ino
				start.Offset = 0
			}
		} else if start.Inode == 0 {
			start.Inode = f.fileIno
		} else if start.Inode != f.fileIno {
			start.Inode = f.fileIno
			start.Offset = 0
		}

		st, err := f.file.Stat()
		if err != nil {
			_ = f.Close()
			return BatchResult{Cursor: start}, err
		}

		cur := start
		// Detect copytruncate: either file shrank below offset OR prefix bytes changed
		// (handles rapid truncate + regrowth beyond the previous offset).
		if st.Size() < cur.Offset {
			cur.Offset = 0
			f.headSig = readHeadSig(f.file)
		} else if cur.Offset > 0 && len(f.headSig) > 0 {
			curHead := readHeadSig(f.file)
			if len(curHead) < len(f.headSig) || !bytes.Equal(curHead[:len(f.headSig)], f.headSig) {
				cur.Offset = 0
				f.headSig = curHead
			}
		} else if len(f.headSig) == 0 && st.Size() > 0 {
			f.headSig = readHeadSig(f.file)
		}

		if _, err := f.file.Seek(cur.Offset, io.SeekStart); err != nil {
			return BatchResult{Cursor: start}, err
		}

		reader := bufio.NewReaderSize(f.file, 64*1024)
		events := make([]protocol.TelemetryEvent, 0, min(maxEvents, 64))
		var approxBytes, encBytes int64
		hitLimit, refused := false, false
		budgetUsed := func() int64 {
			if lim.EventSize != nil {
				return encBytes
			}
			return approxBytes
		}

		for len(events) < maxEvents && budgetUsed() < maxBatchBytes {
			line, complete, oversized, rerr := readBoundedLine(reader, f.maxLineBytes)
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return BatchResult{Events: events, Cursor: cur, ApproxBytes: approxBytes}, rerr
			}
			if !complete {
				// Incomplete trailing line (no newline yet): do not advance offset.
				break
			}
			cur.Offset += int64(len(line))
			f.lastLineAt = time.Now().UTC()
			f.linesRead++
			if len(f.headSig) < headSigBytes {
				f.headSig = readHeadSig(f.file)
			}
			if oversized {
				f.parseErrors++
				continue
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}
			ev, ok, raw, perr := parseEveRecord(trimmed, f.sensorInstanceID, f.sensorRunID, f.capturePoint, f.localPrefixes)
			if perr != nil {
				f.parseErrors++
				continue
			}
			if !ok {
				continue
			}
			// Optional synthetic L2 binding, emitted immediately before its
			// triggering event. The [binding, event] pair is budgeted
			// atomically: neither is split across batches.
			var bind *protocol.TelemetryEvent
			var bindKey etherKey
			if f.ether != nil {
				if b, k, found := f.ether.bindingFor(raw, &ev, overlay); found {
					bind, bindKey = &b, k
				}
			}
			pairEvents := 1
			if bind != nil {
				pairEvents = 2
				if len(events)+pairEvents > maxEvents && (len(events) > 0 || (!lim.AllowOversizeFirst && lim.EventSize != nil)) {
					// The pair does not fit the event budget: leave the
					// line unconsumed (an empty batch with
					// AllowOversizeFirst always takes it, so a tiny
					// MaxEvents can never wedge the follower).
					cur.Offset -= int64(len(line))
					hitLimit = true
					refused = true
					break
				}
			}
			if lim.EventSize != nil {
				var pairSize int64
				charged := false
				if size, encOK := lim.EventSize(&ev); encOK {
					pairSize += size
					charged = true
				}
				if bind != nil {
					if size, encOK := lim.EventSize(bind); encOK {
						pairSize += size
						charged = true
					}
				}
				if charged {
					if encBytes+pairSize > maxBatchBytes && (len(events) > 0 || !lim.AllowOversizeFirst) {
						// Does not fit: leave the line unconsumed for the
						// next batch instead of overshooting the budget.
						cur.Offset -= int64(len(line))
						hitLimit = true
						refused = true
						break
					}
					encBytes += pairSize
				}
			}
			f.eventsRead++
			if ev.Kind == protocol.EventKindSensorStats && ev.Stats != nil {
				f.captureDrops = ev.Stats.CaptureDrops
				f.capture.Observe(adapterhealth.CaptureSample{At: ev.ObservedAt,
					Packets: ev.Stats.CapturePackets, Drops: ev.Stats.CaptureDrops})
			}
			if bind != nil {
				events = append(events, *bind)
				approxBytes += etherBindingApproxBytes
				f.ether.stage(bindKey, bind.ObservedAt, cur, overlay)
			}
			events = append(events, ev)
			approxBytes += int64(len(trimmed)) + 128
			if errors.Is(rerr, io.EOF) {
				break
			}
		}

		if len(events) >= maxEvents || budgetUsed() >= maxBatchBytes {
			hitLimit = true
		}

		pathRotated := false
		if pathSt, statErr := os.Stat(f.path); statErr == nil && fileInode(pathSt) != f.fileIno {
			pathRotated = true
		}

		if len(events) > 0 || cur.Offset != start.Offset || hitLimit {
			return BatchResult{
				Events:      events,
				Cursor:      cur,
				ApproxBytes: approxBytes,
				HasMore:     hitLimit || pathRotated,
				Rotated:     pathRotated,
				Refused:     refused,
			}, nil
		}

		if !pathRotated {
			return BatchResult{Cursor: cur}, nil
		}

		// Old FD is completely drained to EOF and a new file exists at f.path.
		// Never close the old FD until all staged events from it are committed.
		if start != f.cursor {
			return BatchResult{Cursor: cur, HasMore: true, Rotated: true}, nil
		}

		newFile, err := os.Open(f.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return BatchResult{Cursor: cur}, nil
			}
			return BatchResult{Cursor: cur}, err
		}
		newSt, err := newFile.Stat()
		if err != nil {
			_ = newFile.Close()
			return BatchResult{Cursor: cur}, err
		}
		newIno := fileInode(newSt)
		_ = f.file.Close()
		f.file = newFile
		f.fileIno = newIno
		f.headSig = readHeadSig(newFile)
		start = Cursor{Inode: newIno, Offset: 0}
	}

	return BatchResult{Cursor: start}, nil
}

// readBoundedLine reads one '\n'-terminated line while capping allocation at maxBytes.
// Oversized lines are still drained to '\n' so the cursor advances past them cleanly.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, bool, error) {
	var buf bytes.Buffer
	var total int
	oversized := false
	for {
		frag, err := r.ReadSlice('\n')
		total += len(frag)
		if !oversized {
			if buf.Len()+len(frag) > maxBytes {
				oversized = true
				buf.Reset()
			} else {
				buf.Write(frag)
			}
		}
		if err == nil {
			if oversized {
				// Return synthetic slice of length total so caller advances offset accurately.
				return make([]byte, total), true, true, nil
			}
			return buf.Bytes(), true, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if total == 0 {
				return nil, false, false, io.EOF
			}
			// No trailing newline yet.
			return nil, false, false, io.EOF
		}
		return nil, false, false, err
	}
}

func fileInode(info os.FileInfo) uint64 {
	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		return sys.Ino
	}
	return 0
}

type rawEveRecord struct {
	Timestamp string       `json:"timestamp"`
	FlowID    json.Number  `json:"flow_id"`
	EventType string       `json:"event_type"`
	SrcIP     string       `json:"src_ip"`
	SrcPort   int          `json:"src_port"`
	DestIP    string       `json:"dest_ip"`
	DestPort  int          `json:"dest_port"`
	Proto     string       `json:"proto"`
	AppProto  string       `json:"app_proto"`
	TxID      int64        `json:"tx_id"`
	DNS       *rawEveDNS   `json:"dns"`
	TLS       *rawEveTLS   `json:"tls"`
	QUIC      *rawEveQUIC  `json:"quic"`
	HTTP      *rawEveHTTP  `json:"http"`
	Flow      *rawEveFlow  `json:"flow"`
	Alert     *rawEveAlert `json:"alert"`
	Stats     *rawEveStats `json:"stats"`
	Ether     *rawEveEther `json:"ether"`
}

// rawEveEther is Suricata's `eve-log.ethernet: true` L2 header object:
// packet-derived records carry src_mac/dest_mac, flow records carry the
// src_macs/dest_macs seen over the flow's lifetime.
type rawEveEther struct {
	SrcMAC   string   `json:"src_mac"`
	DestMAC  string   `json:"dest_mac"`
	SrcMACs  []string `json:"src_macs"`
	DestMACs []string `json:"dest_macs"`
}

type rawEveDNS struct {
	Type    string              `json:"type"`    // "query" | "answer" (v2) | "response" (v3)
	Version int                 `json:"version"` // 2 or 3 (Suricata 8)
	RRName  string              `json:"rrname"`
	RRType  string              `json:"rrtype"`
	RCode   string              `json:"rcode"`
	RData   string              `json:"rdata"`
	TTL     int                 `json:"ttl"`
	Queries []rawEveDNSQuery    `json:"queries"` // Suricata 8 DNS v3 detailed format
	Query   []rawEveDNSQuery    `json:"query"`   // Suricata AlertJsonDns singular "query" array
	Answers []rawEveDNSAnswer   `json:"answers"`
	Grouped map[string][]string `json:"grouped"`
}

type rawEveDNSQuery struct {
	RRName string `json:"rrname"`
	RRType string `json:"rrtype"`
}

type rawEveDNSAnswer struct {
	RRName string `json:"rrname"`
	RRType string `json:"rrtype"`
	RData  string `json:"rdata"`
	TTL    int    `json:"ttl"`
}

type rawEveTLS struct {
	SNI     string `json:"sni"`
	Version string `json:"version"`
	JA4     string `json:"ja4"`
}

type rawEveQUIC struct {
	SNI     string `json:"sni"`
	Version string `json:"version"`
	JA4     string `json:"ja4"`
}

type rawEveHTTP struct {
	Hostname   string `json:"hostname"`
	HTTPMethod string `json:"http_method"`
	Status     int    `json:"status"`
}

type rawEveFlow struct {
	BytesToServer int64  `json:"bytes_toserver"`
	BytesToClient int64  `json:"bytes_toclient"`
	Start         string `json:"start"`
	End           string `json:"end"`
	State         string `json:"state"`
}

type rawEveAlert struct {
	Action      string `json:"action"`
	SignatureID int64  `json:"signature_id"`
	Signature   string `json:"signature"`
	Category    string `json:"category"`
	Severity    int    `json:"severity"`
}

type rawEveStats struct {
	Capture struct {
		KernelPackets int64 `json:"kernel_packets"`
		KernelDrops   int64 `json:"kernel_drops"`
	} `json:"capture"`
}

// ParseEveLine parses one Suricata EVE JSON line (including Suricata 8 DNS v2 & v3)
// into a normalized TelemetryEvent.
func ParseEveLine(line []byte, sensorInstanceID, sensorRunID, capturePoint string, localPrefixes []netip.Prefix) (protocol.TelemetryEvent, bool, error) {
	ev, ok, _, err := parseEveRecord(line, sensorInstanceID, sensorRunID, capturePoint, localPrefixes)
	return ev, ok, err
}

// parseEveRecord is ParseEveLine that also returns the decoded raw record
// (for the optional ethernet MAC binding).
func parseEveRecord(line []byte, sensorInstanceID, sensorRunID, capturePoint string, localPrefixes []netip.Prefix) (protocol.TelemetryEvent, bool, *rawEveRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var raw rawEveRecord
	if err := dec.Decode(&raw); err != nil {
		return protocol.TelemetryEvent{}, false, nil, err
	}
	ev, ok := buildEveEvent(line, &raw, sensorInstanceID, sensorRunID, capturePoint, localPrefixes)
	if !ok {
		return protocol.TelemetryEvent{}, false, nil, nil
	}
	return ev, true, &raw, nil
}

func buildEveEvent(line []byte, rawp *rawEveRecord, sensorInstanceID, sensorRunID, capturePoint string, localPrefixes []netip.Prefix) (protocol.TelemetryEvent, bool) {
	raw := *rawp

	ts := parseSuricataTime(raw.Timestamp)
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	sum := sha256.Sum256(line)
	eventID := hex.EncodeToString(sum[:16])

	base := protocol.TelemetryEvent{
		EventID:          eventID,
		SensorInstanceID: sensorInstanceID,
		SensorRunID:      sensorRunID,
		SensorFlowID:     raw.FlowID.String(),
		CapturePoint:     capturePoint,
		ObservedAt:       ts,
	}

	proto := strings.ToLower(strings.TrimSpace(raw.Proto))
	if proto == "" {
		proto = "tcp"
	}

	switch raw.EventType {
	case "dns":
		// Suricata DNS v2 uses type="answer"; Suricata 8 DNS v3 uses type="response".
		if raw.DNS == nil || (raw.DNS.Type != "answer" && raw.DNS.Type != "response") {
			return protocol.TelemetryEvent{}, false
		}
		clientIP, resolverIP := pickClientAndResolver(raw.SrcIP, raw.SrcPort, raw.DestIP, raw.DestPort, localPrefixes)
		if clientIP == "" {
			return protocol.TelemetryEvent{}, false
		}
		// Extract question name from v2 top-level rrname, v3 queries[0].rrname, or first answer owner.
		rawQName := strings.TrimSpace(raw.DNS.RRName)
		rawRRType := strings.TrimSpace(raw.DNS.RRType)
		if rawQName == "" && len(raw.DNS.Queries) > 0 {
			rawQName = strings.TrimSpace(raw.DNS.Queries[0].RRName)
			if rawRRType == "" {
				rawRRType = strings.TrimSpace(raw.DNS.Queries[0].RRType)
			}
		}
		if rawQName == "" && len(raw.DNS.Answers) > 0 {
			rawQName = strings.TrimSpace(raw.DNS.Answers[0].RRName)
		}
		qname, err := domain.Normalize(rawQName)
		if err != nil {
			return protocol.TelemetryEvent{}, false
		}

		var answers []protocol.DNSRR
		var cnames []string
		for _, a := range raw.DNS.Answers {
			rt := strings.ToUpper(a.RRType)
			owner := qname
			if normOwner, err := domain.Normalize(a.RRName); err == nil {
				owner = normOwner
			}
			if rt == "CNAME" && a.RData != "" {
				if cn, err := domain.Normalize(a.RData); err == nil {
					cnames = append(cnames, cn)
				}
				continue
			}
			if (rt == "A" || rt == "AAAA") && a.RData != "" {
				if addr, ok := domain.CanonicalIP(a.RData); ok {
					answers = append(answers, protocol.DNSRR{
						Owner:  owner,
						RRType: rt,
						RData:  addr.String(),
						TTLSec: max(a.TTL, 0),
					})
				}
			}
		}
		if len(answers) == 0 && raw.DNS.RData != "" {
			rt := strings.ToUpper(rawRRType)
			if addr, ok := domain.CanonicalIP(raw.DNS.RData); ok && (rt == "A" || rt == "AAAA") {
				answers = append(answers, protocol.DNSRR{
					Owner:  qname,
					RRType: rt,
					RData:  addr.String(),
					TTLSec: max(raw.DNS.TTL, 0),
				})
			}
		}
		if len(answers) == 0 && len(raw.DNS.Grouped) > 0 {
			for _, rt := range []string{"A", "AAAA"} {
				for _, ipStr := range raw.DNS.Grouped[rt] {
					if addr, ok := domain.CanonicalIP(ipStr); ok {
						answers = append(answers, protocol.DNSRR{
							Owner:  qname,
							RRType: rt,
							RData:  addr.String(),
							TTLSec: max(raw.DNS.TTL, 0),
						})
					}
				}
			}
		}
		base.Kind = protocol.EventKindDNSObservation
		base.DNS = &protocol.DNSObservation{
			ClientIP:   clientIP,
			ResolverIP: resolverIP,
			QName:      qname,
			RRType:     strings.ToUpper(rawRRType),
			RCode:      strings.ToUpper(raw.DNS.RCode),
			Answers:    answers,
			CNAMEChain: cnames,
		}
		return base, true

	case "tls":
		if raw.TLS == nil {
			return protocol.TelemetryEvent{}, false
		}
		src, dst, ok := outboundEndpoints(raw.SrcIP, raw.DestIP, localPrefixes)
		if !ok {
			return protocol.TelemetryEvent{}, false
		}
		hasSNI := strings.TrimSpace(raw.TLS.SNI) != ""
		base.Kind = protocol.EventKindL7Observation
		base.L7 = &protocol.L7Observation{
			SrcIP:      src,
			SrcPort:    raw.SrcPort,
			DstIP:      dst,
			DstPort:    raw.DestPort,
			L4Proto:    proto,
			AppProto:   "tls",
			SNI:        strings.TrimSpace(raw.TLS.SNI),
			TLSVersion: raw.TLS.Version,
			JA4:        raw.TLS.JA4,
			HasSNI:     &hasSNI,
		}
		return base, true

	case "quic":
		if raw.QUIC == nil {
			return protocol.TelemetryEvent{}, false
		}
		src, dst, ok := outboundEndpoints(raw.SrcIP, raw.DestIP, localPrefixes)
		if !ok {
			return protocol.TelemetryEvent{}, false
		}
		hasSNI := strings.TrimSpace(raw.QUIC.SNI) != ""
		base.Kind = protocol.EventKindL7Observation
		base.L7 = &protocol.L7Observation{
			SrcIP:      src,
			SrcPort:    raw.SrcPort,
			DstIP:      dst,
			DstPort:    raw.DestPort,
			L4Proto:    "udp",
			AppProto:   "quic",
			SNI:        strings.TrimSpace(raw.QUIC.SNI),
			TLSVersion: raw.QUIC.Version,
			JA4:        raw.QUIC.JA4,
			HasSNI:     &hasSNI,
		}
		return base, true

	case "http":
		if raw.HTTP == nil {
			return protocol.TelemetryEvent{}, false
		}
		src, dst, ok := outboundEndpoints(raw.SrcIP, raw.DestIP, localPrefixes)
		if !ok {
			return protocol.TelemetryEvent{}, false
		}
		base.Kind = protocol.EventKindL7Observation
		base.L7 = &protocol.L7Observation{
			SrcIP:      src,
			SrcPort:    raw.SrcPort,
			DstIP:      dst,
			DstPort:    raw.DestPort,
			L4Proto:    proto,
			AppProto:   "http",
			HTTPHost:   strings.TrimSpace(raw.HTTP.Hostname),
			HTTPMethod: raw.HTTP.HTTPMethod,
			HTTPStatus: raw.HTTP.Status,
			TxID:       raw.TxID,
		}
		return base, true

	case "flow":
		if raw.Flow == nil {
			return protocol.TelemetryEvent{}, false
		}
		src, dst, ok := outboundEndpoints(raw.SrcIP, raw.DestIP, localPrefixes)
		if !ok {
			return protocol.TelemetryEvent{}, false
		}
		startAt := parseSuricataTime(raw.Flow.Start)
		if startAt.IsZero() {
			startAt = ts
		}
		endAt := parseSuricataTime(raw.Flow.End)
		if endAt.IsZero() {
			endAt = ts
		}
		dur := int(endAt.Sub(startAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		state := "closed"
		if strings.EqualFold(raw.Flow.State, "new") || strings.EqualFold(raw.Flow.State, "established") {
			state = "active"
		}
		base.Kind = protocol.EventKindFlowSummary
		base.Flow = &protocol.FlowSummary{
			SrcIP:       src,
			SrcPort:     raw.SrcPort,
			DstIP:       dst,
			DstPort:     raw.DestPort,
			L4Proto:     proto,
			AppProto:    strings.ToLower(raw.AppProto),
			BytesOut:    raw.Flow.BytesToServer,
			BytesIn:     raw.Flow.BytesToClient,
			DurationSec: dur,
			StartedAt:   startAt,
			EndedAt:     endAt,
			State:       state,
		}
		return base, true

	case "alert":
		if raw.Alert == nil {
			return protocol.TelemetryEvent{}, false
		}
		srcAddr, srcOK := domain.CanonicalIP(raw.SrcIP)
		dstAddr, dstOK := domain.CanonicalIP(raw.DestIP)
		if !srcOK || !dstOK {
			return protocol.TelemetryEvent{}, false
		}
		// Only emit egress/external alerts: skip purely internal east-west traffic
		// and non-public/multicast/link-local targets.
		srcLocal := len(localPrefixes) > 0 && domain.InAnyPrefix(srcAddr, localPrefixes)
		dstLocal := len(localPrefixes) > 0 && domain.InAnyPrefix(dstAddr, localPrefixes)
		if len(localPrefixes) > 0 && srcLocal && dstLocal {
			return protocol.TelemetryEvent{}, false
		}
		indicatorAddr := dstAddr
		if len(localPrefixes) > 0 {
			if dstLocal && !srcLocal {
				indicatorAddr = srcAddr
			}
		} else if !domain.IsPublicIP(dstAddr) && domain.IsPublicIP(srcAddr) {
			indicatorAddr = srcAddr
		}
		if !domain.IsPublicIP(indicatorAddr) {
			return protocol.TelemetryEvent{}, false
		}
		sev := "medium"
		switch raw.Alert.Severity {
		case 1:
			sev = "critical"
		case 2:
			sev = "high"
		case 3:
			sev = "medium"
		default:
			sev = "info"
		}
		meta := map[string]string{
			"sid": strconv.FormatInt(raw.Alert.SignatureID, 10),
		}
		sigDomain, sigDomainSource := extractAlertDomain(&raw)
		if sigDomain != "" {
			meta["domain"] = sigDomain
			meta["domain_source"] = sigDomainSource
		}
		base.Kind = protocol.EventKindExternalSignal
		base.Signal = &protocol.ExternalSignal{
			Source:              "suricata",
			SignalType:          "ids_alert",
			SrcIP:               srcAddr.String(),
			SrcPort:             raw.SrcPort,
			DstIP:               dstAddr.String(),
			DstPort:             raw.DestPort,
			L4Proto:             proto,
			Indicator:           indicatorAddr.String(),
			Domain:              sigDomain,
			DomainSource:        sigDomainSource,
			Severity:            sev,
			SignatureOrScenario: fmt.Sprintf("SID:%d %s", raw.Alert.SignatureID, raw.Alert.Signature),
			Category:            raw.Alert.Category,
			Action:              raw.Alert.Action,
			Metadata:            meta,
		}
		return base, true

	case "stats":
		if raw.Stats == nil {
			return protocol.TelemetryEvent{}, false
		}
		base.Kind = protocol.EventKindSensorStats
		base.Stats = &protocol.SensorStats{
			CaptureDrops:   raw.Stats.Capture.KernelDrops,
			CapturePackets: raw.Stats.Capture.KernelPackets,
		}
		return base, true

	default:
		return protocol.TelemetryEvent{}, false
	}
}

// extractAlertDomain inspects embedded L7 metadata on Suricata alert records in
// strict priority order (TLS SNI > QUIC SNI > HTTP Host > DNS qname) and returns
// the normalized domain and its source tag.
func extractAlertDomain(raw *rawEveRecord) (string, string) {
	if raw == nil {
		return "", ""
	}
	if raw.TLS != nil && strings.TrimSpace(raw.TLS.SNI) != "" {
		if norm, err := domain.Normalize(raw.TLS.SNI); err == nil {
			return norm, "tls_sni"
		}
	}
	if raw.QUIC != nil && strings.TrimSpace(raw.QUIC.SNI) != "" {
		if norm, err := domain.Normalize(raw.QUIC.SNI); err == nil {
			return norm, "quic_sni"
		}
	}
	if raw.HTTP != nil && strings.TrimSpace(raw.HTTP.Hostname) != "" {
		host := domain.StripOptionalPort(raw.HTTP.Hostname)
		if norm, err := domain.Normalize(host); err == nil {
			return norm, "http_host"
		}
	}
	if raw.DNS != nil {
		if norm, err := domain.Normalize(raw.DNS.RRName); err == nil {
			return norm, "dns_qname"
		}
		for _, q := range raw.DNS.Queries {
			if norm, err := domain.Normalize(q.RRName); err == nil {
				return norm, "dns_qname"
			}
		}
		for _, q := range raw.DNS.Query {
			if norm, err := domain.Normalize(q.RRName); err == nil {
				return norm, "dns_qname"
			}
		}
		for _, a := range raw.DNS.Answers {
			if norm, err := domain.Normalize(a.RRName); err == nil {
				return norm, "dns_qname"
			}
		}
	}
	return "", ""
}

func outboundEndpoints(srcRaw, dstRaw string, localPrefixes []netip.Prefix) (string, string, bool) {
	src, ok1 := domain.CanonicalIP(srcRaw)
	dst, ok2 := domain.CanonicalIP(dstRaw)
	if !ok1 || !ok2 {
		return "", "", false
	}
	if len(localPrefixes) > 0 {
		if !domain.InAnyPrefix(src, localPrefixes) {
			return "", "", false
		}
		if domain.InAnyPrefix(dst, localPrefixes) {
			return "", "", false
		}
	}
	if !domain.IsPublicIP(dst) {
		return "", "", false
	}
	return src.String(), dst.String(), true
}

func pickClientAndResolver(srcRaw string, srcPort int, dstRaw string, dstPort int, localPrefixes []netip.Prefix) (string, string) {
	src, ok1 := domain.CanonicalIP(srcRaw)
	dst, ok2 := domain.CanonicalIP(dstRaw)
	if !ok1 || !ok2 {
		return "", ""
	}
	// Port 53 strongly identifies the resolver side on DNS answers.
	if srcPort == 53 && dstPort != 53 {
		return dst.String(), src.String()
	}
	if dstPort == 53 && srcPort != 53 {
		return src.String(), dst.String()
	}
	if len(localPrefixes) > 0 {
		srcLocal := domain.InAnyPrefix(src, localPrefixes)
		dstLocal := domain.InAnyPrefix(dst, localPrefixes)
		if srcLocal && !dstLocal {
			return src.String(), dst.String()
		}
		if dstLocal && !srcLocal {
			return dst.String(), src.String()
		}
		if dstLocal {
			return dst.String(), src.String()
		}
	}
	return src.String(), dst.String()
}

func parseSuricataTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999-0700",
		"2006-01-02T15:04:05-0700",
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
