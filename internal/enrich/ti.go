package enrich

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/domain"
)

// TIMatch is one threat-intel indicator that matched an enrichment target.
type TIMatch struct {
	Indicator string `json:"indicator"`
	Kind      string `json:"kind"` // "domain" | "domain_suffix" | "ip" | "cidr"
	Feed      string `json:"feed"` // feed file base name (never the full path)
}

// maxTIMatches bounds ti_matches_json per target.
const maxTIMatches = 16

type tiEntry struct {
	indicator string
	feed      string
	subOnly   bool // "*.x" / ".x": subdomains only
}

type tiSet struct {
	domains  map[string]tiEntry               // normalized domain -> entry
	prefixes map[int]map[netip.Prefix]tiEntry // prefix bits (on the 128-bit/32-bit space) -> masked prefix -> entry
	bits4    []int                            // distinct IPv4 prefix lengths, longest first
	bits6    []int                            // distinct IPv6 prefix lengths, longest first
	size     int
}

type tiFileState struct {
	size    int64
	modTime time.Time
	set     *tiSet
	err     string
}

// TIMatcher matches targets against optional read-only local indicator
// files. Files are bounded in size (a file over the cap is rejected and its
// previous contents stay active), stat-polled, and reloaded only when their
// size or modification time changes. The zero value / nil matcher matches
// nothing.
type TIMatcher struct {
	paths    []string
	maxBytes int64
	interval time.Duration
	now      func() time.Time

	mu        sync.RWMutex
	files     map[string]*tiFileState
	merged    *tiSet
	lastCheck time.Time
}

// NewTIMatcher returns nil when no feeds are configured.
func NewTIMatcher(paths []string, maxBytes int64, reload time.Duration) *TIMatcher {
	var clean []string
	for _, p := range paths {
		if p = strings.TrimSpace(p); p != "" {
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	if reload <= 0 {
		reload = time.Minute
	}
	m := &TIMatcher{paths: clean, maxBytes: maxBytes, interval: reload, now: time.Now, files: map[string]*tiFileState{}}
	m.refresh(true)
	return m
}

// Size reports the number of loaded indicators.
func (m *TIMatcher) Size() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.merged == nil {
		return 0
	}
	return m.merged.size
}

// Errors reports the last load error per feed (empty when healthy).
func (m *TIMatcher) Errors() map[string]string {
	out := map[string]string{}
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for p, st := range m.files {
		if st.err != "" {
			out[filepath.Base(p)] = st.err
		}
	}
	return out
}

// maybeRefresh stat-polls feeds at most once per interval.
func (m *TIMatcher) maybeRefresh() {
	m.mu.RLock()
	due := m.now().Sub(m.lastCheck) >= m.interval
	m.mu.RUnlock()
	if due {
		m.refresh(false)
	}
}

func (m *TIMatcher) refresh(force bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !force && m.now().Sub(m.lastCheck) < m.interval {
		return
	}
	m.lastCheck = m.now()
	changed := force
	for _, p := range m.paths {
		st := m.files[p]
		fi, err := os.Stat(p)
		if err != nil {
			if st == nil {
				st = &tiFileState{}
				m.files[p] = st
			}
			st.err = "stat: " + err.Error()
			continue
		}
		if st != nil && st.set != nil && st.size == fi.Size() && st.modTime.Equal(fi.ModTime()) {
			continue
		}
		set, skipped, err := loadTIFile(p, m.maxBytes)
		if st == nil {
			st = &tiFileState{}
			m.files[p] = st
		}
		if err != nil {
			st.err = err.Error() // keep the previous good contents (if any)
			continue
		}
		st.size, st.modTime, st.set, st.err = fi.Size(), fi.ModTime(), set, ""
		if skipped > 0 {
			// Loaded, but degraded: surface the skipped records explicitly.
			st.err = fmt.Sprintf("skipped %d line(s) longer than %d bytes", skipped, tiMaxLineBytes)
		}
		changed = true
	}
	if changed {
		merged := newTISet()
		for _, p := range m.paths {
			if st := m.files[p]; st != nil && st.set != nil {
				merged.merge(st.set)
			}
		}
		merged.finalize()
		m.merged = merged
	}
}

func newTISet() *tiSet {
	return &tiSet{domains: map[string]tiEntry{}, prefixes: map[int]map[netip.Prefix]tiEntry{}}
}

func (s *tiSet) addPrefix(p netip.Prefix, e tiEntry) {
	bits := p.Bits()
	if p.Addr().Is6() {
		bits += 1000 // keep IPv4 and IPv6 lengths in separate buckets
	}
	b := s.prefixes[bits]
	if b == nil {
		b = map[netip.Prefix]tiEntry{}
		s.prefixes[bits] = b
	}
	if _, dup := b[p]; !dup {
		b[p] = e
		s.size++
	}
}

func (s *tiSet) merge(o *tiSet) {
	for k, v := range o.domains {
		if old, dup := s.domains[k]; !dup {
			s.domains[k] = v
			s.size++
		} else if old.subOnly && !v.subOnly {
			s.domains[k] = v // exact+subdomain entry is strictly broader
		}
	}
	for _, b := range o.prefixes {
		for p, e := range b {
			s.addPrefix(p, e)
		}
	}
}

func (s *tiSet) finalize() {
	s.bits4, s.bits6 = nil, nil
	for bits := range s.prefixes {
		if bits >= 1000 {
			s.bits6 = append(s.bits6, bits)
		} else {
			s.bits4 = append(s.bits4, bits)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(s.bits4)))
	sort.Sort(sort.Reverse(sort.IntSlice(s.bits6)))
}

// tiMaxLineBytes bounds one feed record. Longer lines are skipped (and
// reported) without stopping the rest of the file.
const tiMaxLineBytes = 64 << 10

func loadTIFile(path string, maxBytes int64) (*tiSet, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(body)) > maxBytes {
		return nil, 0, fmt.Errorf("feed exceeds %d bytes", maxBytes)
	}
	set, skipped := parseTIFeed(body, filepath.Base(path))
	return set, skipped, nil
}

// parseTIFeed parses one indicator per line. Blank lines and '#' comments are
// skipped; hosts-file style "0.0.0.0 bad.example" lines use the second field.
// Unparseable lines are ignored. Lines longer than tiMaxLineBytes are skipped
// and counted (the parser resumes at the next newline), so one oversized
// record can never silently truncate the rest of the feed.
func parseTIFeed(body []byte, feed string) (*tiSet, int) {
	set := newTISet()
	skipped := 0
	for len(body) > 0 {
		var raw []byte
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			raw, body = body[:i], body[i+1:]
		} else {
			raw, body = body, nil
		}
		if len(raw) > tiMaxLineBytes {
			skipped++
			continue
		}
		line := strings.TrimSuffix(string(raw), "\r")
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		tok := fields[0]
		if len(fields) >= 2 && (tok == "0.0.0.0" || tok == "127.0.0.1" || tok == "::" || tok == "::1") {
			tok = fields[1]
		}
		if p, err := netip.ParsePrefix(tok); err == nil {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p.Addr())).Masked()
			if p.IsValid() {
				set.addPrefix(p, tiEntry{indicator: p.String(), feed: feed})
			}
			continue
		}
		if a, err := netip.ParseAddr(strings.Trim(tok, "[]")); err == nil {
			a = a.Unmap().WithZone("")
			set.addPrefix(netip.PrefixFrom(a, a.BitLen()), tiEntry{indicator: a.String(), feed: feed})
			continue
		}
		subOnly := false
		switch {
		case strings.HasPrefix(tok, "*."):
			tok, subOnly = tok[2:], true
		case strings.HasPrefix(tok, "."):
			tok, subOnly = tok[1:], true
		}
		norm, err := domain.Normalize(tok)
		if err != nil || !strings.Contains(norm, ".") {
			continue // refuse bare TLD / single-label indicators (would match everything below)
		}
		e := tiEntry{indicator: norm, feed: feed, subOnly: subOnly}
		if old, dup := set.domains[norm]; !dup {
			set.domains[norm] = e
			set.size++
		} else if old.subOnly && !subOnly {
			set.domains[norm] = e
		}
	}
	set.finalize()
	return set, skipped
}

// unmapBits returns 96 for IPv4-mapped IPv6 addresses so ::ffff:a.b.c.d/120
// becomes a.b.c.d/24.
func unmapBits(a netip.Addr) int {
	if a.Is4In6() {
		return 96
	}
	return 0
}

// Match returns the indicators matching target (a domain or IP literal).
// Domains match exact entries and strict label-boundary suffixes
// ("example.org" matches "a.example.org" but never "badexample.org").
func (m *TIMatcher) Match(targetType, target string) []TIMatch {
	if m == nil {
		return nil
	}
	m.maybeRefresh()
	m.mu.RLock()
	set := m.merged
	m.mu.RUnlock()
	if set == nil || set.size == 0 {
		return nil
	}
	var out []TIMatch
	if a, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		a = a.Unmap().WithZone("")
		bitsList := set.bits4
		off := 0
		if a.Is6() {
			bitsList, off = set.bits6, 1000
		}
		for _, bits := range bitsList {
			p, err := a.Prefix(bits - off)
			if err != nil {
				continue
			}
			if e, ok := set.prefixes[bits][p]; ok {
				kind := "cidr"
				if p.Bits() == a.BitLen() {
					kind = "ip"
				}
				out = append(out, TIMatch{Indicator: e.indicator, Kind: kind, Feed: e.feed})
				if len(out) >= maxTIMatches {
					break
				}
			}
		}
		return out
	}
	if targetType != "" && targetType != "domain" {
		return nil
	}
	norm, err := domain.Normalize(target)
	if err != nil {
		return nil
	}
	for cand, first := norm, true; cand != ""; first = false {
		if e, ok := set.domains[cand]; ok && (!first || !e.subOnly) {
			kind := "domain"
			if !first {
				kind = "domain_suffix"
			}
			out = append(out, TIMatch{Indicator: e.indicator, Kind: kind, Feed: e.feed})
			if len(out) >= maxTIMatches {
				break
			}
		}
		i := strings.IndexByte(cand, '.')
		if i < 0 {
			break
		}
		cand = cand[i+1:]
	}
	return out
}

// MatchJSON returns the canonical ti_matches_json encoding ("[]" when none).
func (m *TIMatcher) MatchJSON(targetType, target string) string {
	return EncodeTIMatches(m.Match(targetType, target))
}

// EncodeTIMatches renders matches as a JSON array ("[]" when empty).
func EncodeTIMatches(ms []TIMatch) string {
	if len(ms) == 0 {
		return "[]"
	}
	b, err := json.Marshal(ms)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// DecodeTIMatches parses ti_matches_json, tolerating empty/invalid input.
func DecodeTIMatches(s string) []TIMatch {
	var out []TIMatch
	if strings.TrimSpace(s) == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil
	}
	return out
}
