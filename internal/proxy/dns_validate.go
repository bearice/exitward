package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// DNS validation modes.
const (
	DNSModeValidateOriginalDst = "validate_original_dst"
	DNSModeRedialValidated     = "redial_validated"
)

const (
	dnsTypeA     = 1
	dnsTypeCNAME = 5
	dnsTypeAAAA  = 28
	dnsClassIN   = 1

	// MaxCNAMEDepth bounds the CNAME chain walk (cycle-checked as well).
	MaxCNAMEDepth = 8
	// maxCacheTTL caps how long any answer may be cached regardless of the
	// advertised TTL.
	maxCacheTTL    = 5 * time.Minute
	maxUDPResponse = 4096
	maxTCPResponse = 65535
)

var (
	ErrDNSNoAnswer     = errors.New("dns: no address records for name")
	ErrDNSCNAMELoop    = errors.New("dns: cname loop")
	ErrDNSCNAMEDepth   = errors.New("dns: cname chain too deep")
	ErrDNSDstMismatch  = errors.New("dns: original destination not in live answer set")
	ErrDNSBadResponse  = errors.New("dns: malformed or mismatched response")
	ErrDNSServFail     = errors.New("dns: resolver returned an error rcode")
	ErrDNSNoResolver   = errors.New("dns: no resolver configured")
	ErrDNSFamilyAbsent = errors.New("dns: no address of a usable family")
)

// Answer is one validated address with the remaining lifetime of the whole
// chain that produced it (min TTL across every CNAME link and the address RR).
type Answer struct {
	Addr netip.Addr
	TTL  time.Duration
}

// Resolution is the no-stale result of resolving one name for one family.
type Resolution struct {
	Name    string   // canonical query name
	Chain   []string // CNAME targets walked, in order (excludes Name)
	Answers []Answer
	Fresh   bool // true when obtained from the wire for this request
}

// Has reports whether addr is a live answer.
func (r *Resolution) Has(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, a := range r.Answers {
		if a.Addr == addr {
			return true
		}
	}
	return false
}

// Resolver is what the proxy needs from DNS; tests may substitute it.
type Resolver interface {
	Resolve(ctx context.Context, name string, v6 bool) (*Resolution, error)
}

// DNSValidator is a dedicated pure-Go UDP (+TCP on truncation) DNS client
// for the trusted local resolver(s). It intentionally does not use
// net.LookupNetIP: Go's resolver drops TTL/CNAME metadata and may consult
// /etc/hosts or stale OS caches. Cache entries are bounded by the minimum
// remaining TTL across the chain and by MaxEntries; expired entries are
// never served, and zero-TTL answers are never cached.
type DNSValidator struct {
	Servers    []netip.AddrPort
	Timeout    time.Duration // per-exchange timeout
	MaxEntries int
	Now        func() time.Time

	mu    sync.Mutex
	cache map[cacheKey]cacheEntry
}

type cacheKey struct {
	name string
	v6   bool
}
type cacheEntry struct {
	res     Resolution
	expires time.Time
	stored  time.Time
}

// NewDNSValidator returns a validator for the given resolver addresses.
func NewDNSValidator(servers []netip.AddrPort, timeout time.Duration, maxEntries int) *DNSValidator {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &DNSValidator{Servers: servers, Timeout: timeout, MaxEntries: maxEntries, cache: map[cacheKey]cacheEntry{}}
}

func (v *DNSValidator) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// ValidateOriginalDst checks that dst is in the live A (IPv4) or AAAA (IPv6)
// answer set for name. A cached resolution that does not contain dst is
// re-queried once from the wire; there is never a fallback to dst.
func ValidateOriginalDst(ctx context.Context, r Resolver, name string, dst netip.Addr) (*Resolution, error) {
	dst = dst.Unmap()
	res, err := r.Resolve(ctx, name, dst.Is6())
	if err != nil {
		return nil, err
	}
	if res.Has(dst) {
		return res, nil
	}
	if fr, ok := r.(interface {
		ResolveFresh(context.Context, string, bool) (*Resolution, error)
	}); ok && !res.Fresh {
		res, err = fr.ResolveFresh(ctx, name, dst.Is6())
		if err != nil {
			return nil, err
		}
		if res.Has(dst) {
			return res, nil
		}
	}
	return res, ErrDNSDstMismatch
}

// SelectRedialTarget resolves name and returns a validated literal address.
// The original destination's family is tried first (keeping dst itself if
// it is a live answer); the other family is used only if the first has no
// answers.
func SelectRedialTarget(ctx context.Context, r Resolver, name string, dst netip.Addr) (netip.Addr, *Resolution, error) {
	dst = dst.Unmap()
	order := []bool{dst.Is6(), !dst.Is6()}
	var lastErr error = ErrDNSFamilyAbsent
	for _, v6 := range order {
		res, err := r.Resolve(ctx, name, v6)
		if err != nil {
			lastErr = err
			continue
		}
		if len(res.Answers) == 0 {
			continue
		}
		if res.Has(dst) {
			return dst, res, nil
		}
		return res.Answers[0].Addr, res, nil
	}
	return netip.Addr{}, nil, lastErr
}

// Resolve returns a live (cached or fresh) resolution.
func (v *DNSValidator) Resolve(ctx context.Context, name string, v6 bool) (*Resolution, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if res, ok := v.lookupCache(name, v6); ok {
		return res, nil
	}
	return v.ResolveFresh(ctx, name, v6)
}

// ResolveFresh always queries the wire and refreshes the cache.
func (v *DNSValidator) ResolveFresh(ctx context.Context, name string, v6 bool) (*Resolution, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	start := v.now()
	res, err := v.walk(ctx, name, v6)
	if err != nil {
		v.dropCache(name, v6)
		return nil, err
	}
	res.Fresh = true
	v.store(name, v6, *res, start)
	return res, nil
}

func (v *DNSValidator) lookupCache(name string, v6 bool) (*Resolution, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cache == nil {
		v.cache = map[cacheKey]cacheEntry{}
	}
	k := cacheKey{name, v6}
	e, ok := v.cache[k]
	if !ok {
		return nil, false
	}
	now := v.now()
	if !now.Before(e.expires) {
		delete(v.cache, k) // never serve stale; evict immediately
		return nil, false
	}
	elapsed := now.Sub(e.stored)
	out := Resolution{Name: e.res.Name, Chain: append([]string(nil), e.res.Chain...)}
	for _, a := range e.res.Answers {
		if rem := a.TTL - elapsed; rem > 0 {
			out.Answers = append(out.Answers, Answer{Addr: a.Addr, TTL: rem})
		}
	}
	if len(out.Answers) == 0 {
		delete(v.cache, k)
		return nil, false
	}
	return &out, true
}

func (v *DNSValidator) dropCache(name string, v6 bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.cache, cacheKey{name, v6})
}

func (v *DNSValidator) store(name string, v6 bool, res Resolution, at time.Time) {
	// Only answers with TTL > 0 are cacheable; the entry lives no longer
	// than its longest-lived answer, each answer no longer than its own TTL.
	var keep []Answer
	var maxTTL time.Duration
	for _, a := range res.Answers {
		ttl := a.TTL
		if ttl > maxCacheTTL {
			ttl = maxCacheTTL
		}
		if ttl <= 0 {
			continue
		}
		keep = append(keep, Answer{Addr: a.Addr, TTL: ttl})
		if ttl > maxTTL {
			maxTTL = ttl
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cache == nil {
		v.cache = map[cacheKey]cacheEntry{}
	}
	k := cacheKey{name, v6}
	if len(keep) == 0 {
		delete(v.cache, k)
		return
	}
	now := v.now()
	for ck, e := range v.cache {
		if !now.Before(e.expires) {
			delete(v.cache, ck)
		}
	}
	if _, exists := v.cache[k]; !exists && len(v.cache) >= v.MaxEntries {
		// Evict the soonest-expiring entry.
		var victim cacheKey
		var vt time.Time
		first := true
		for ck, e := range v.cache {
			if first || e.expires.Before(vt) {
				victim, vt, first = ck, e.expires, false
			}
		}
		delete(v.cache, victim)
	}
	res.Answers = keep
	v.cache[k] = cacheEntry{res: res, stored: at, expires: at.Add(maxTTL)}
}

// CacheLen reports the number of cache entries (for tests and health).
func (v *DNSValidator) CacheLen() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.cache)
}

// walk resolves name, following a bounded, cycle-checked CNAME chain across
// as many wire queries as needed (at most MaxCNAMEDepth links in total).
// Every answer's TTL is clamped to the minimum TTL of the CNAME links that
// led to it.
func (v *DNSValidator) walk(ctx context.Context, name string, v6 bool) (*Resolution, error) {
	qtype := uint16(dnsTypeA)
	if v6 {
		qtype = dnsTypeAAAA
	}
	res := &Resolution{Name: name}
	visited := map[string]bool{name: true}
	cur := name
	chainTTL := time.Duration(-1)
	for q := 0; q <= MaxCNAMEDepth; q++ {
		rrs, err := v.query(ctx, cur, qtype)
		if err != nil {
			return nil, err
		}
		progressed := false
		for {
			var addrs []Answer
			var cname string
			var cnameTTL time.Duration
			cnames := 0
			for _, rr := range rrs {
				if rr.owner != cur {
					continue
				}
				switch rr.typ {
				case qtype:
					addrs = append(addrs, Answer{Addr: rr.addr, TTL: rr.ttl})
				case dnsTypeCNAME:
					cnames++
					cname, cnameTTL = rr.target, rr.ttl
				}
			}
			if cnames > 1 || (cnames == 1 && len(addrs) > 0) {
				return nil, ErrDNSBadResponse // a CNAME must be alone at its owner
			}
			if len(addrs) > 0 {
				for _, a := range addrs {
					ttl := a.TTL
					if chainTTL >= 0 && chainTTL < ttl {
						ttl = chainTTL
					}
					res.Answers = append(res.Answers, Answer{Addr: a.Addr, TTL: ttl})
				}
				sort.Slice(res.Answers, func(i, j int) bool { return res.Answers[i].Addr.Less(res.Answers[j].Addr) })
				res.Answers = dedupAnswers(res.Answers)
				return res, nil
			}
			if cnames == 0 {
				break
			}
			if visited[cname] {
				return nil, ErrDNSCNAMELoop
			}
			if len(res.Chain) >= MaxCNAMEDepth {
				return nil, ErrDNSCNAMEDepth
			}
			visited[cname] = true
			res.Chain = append(res.Chain, cname)
			if chainTTL < 0 || cnameTTL < chainTTL {
				chainTTL = cnameTTL
			}
			cur = cname
			progressed = true
		}
		if !progressed {
			// The response held nothing usable for the name we asked about.
			return nil, ErrDNSNoAnswer
		}
		// Otherwise the chain target had no records in this response:
		// re-query it (bounded by the chain depth check above).
	}
	return nil, ErrDNSCNAMEDepth
}

func dedupAnswers(in []Answer) []Answer {
	out := in[:0]
	for i, a := range in {
		if i > 0 && out[len(out)-1].Addr == a.Addr {
			if a.TTL < out[len(out)-1].TTL {
				out[len(out)-1].TTL = a.TTL
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

type dnsRR struct {
	owner  string
	typ    uint16
	ttl    time.Duration
	addr   netip.Addr
	target string
}

// query sends one question to each configured resolver in turn until one
// answers authoritatively (NOERROR) or definitively (NXDOMAIN).
func (v *DNSValidator) query(ctx context.Context, name string, qtype uint16) ([]dnsRR, error) {
	if len(v.Servers) == 0 {
		return nil, ErrDNSNoResolver
	}
	var lastErr error
	for _, srv := range v.Servers {
		rrs, err := v.exchange(ctx, srv, name, qtype)
		if err == nil {
			return rrs, nil
		}
		if errors.Is(err, ErrDNSNoAnswer) {
			return nil, err // NXDOMAIN / NODATA is definitive
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (v *DNSValidator) exchange(ctx context.Context, srv netip.AddrPort, name string, qtype uint16) ([]dnsRR, error) {
	id, msg, err := buildQuery(name, qtype)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, v.Timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", srv.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, maxUDPResponse)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		rrs, tc, err := parseResponse(buf[:n], id, name, qtype)
		if errors.Is(err, errIDMismatch) {
			continue // ignore stray datagrams; deadline still bounds us
		}
		if err != nil {
			return nil, err
		}
		if tc {
			return v.exchangeTCP(ctx, srv, name, qtype)
		}
		return rrs, nil
	}
}

func (v *DNSValidator) exchangeTCP(ctx context.Context, srv netip.AddrPort, name string, qtype uint16) ([]dnsRR, error) {
	id, msg, err := buildQuery(name, qtype)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", srv.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	framed := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(framed, uint16(len(msg)))
	copy(framed[2:], msg)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 || n > maxTCPResponse {
		return nil, ErrDNSBadResponse
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	rrs, tc, err := parseResponse(buf, id, name, qtype)
	if err != nil {
		return nil, err
	}
	if tc {
		return nil, ErrDNSBadResponse // TC over TCP is a protocol violation
	}
	return rrs, nil
}

var errIDMismatch = errors.New("dns: id mismatch")

func buildQuery(name string, qtype uint16) (uint16, []byte, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return 0, nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	msg := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)      // QDCOUNT
	q, err := encodeName(name)
	if err != nil {
		return 0, nil, err
	}
	msg = append(msg, q...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassIN)
	return id, msg, nil
}

func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf("dns: invalid name %q", name)
	}
	var out []byte
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, fmt.Errorf("dns: invalid name %q", name)
		}
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0), nil
}

// readName decodes a possibly compressed name starting at off and returns
// it lowercased plus the offset just past it in the original stream.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	jumps := 0
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, ErrDNSBadResponse
		}
		c := int(msg[off])
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				if next < 0 {
					next = off + 1
				}
				return strings.ToLower(strings.Join(labels, ".")), next, nil
			}
			if off+1+c > len(msg) {
				return "", 0, ErrDNSBadResponse
			}
			total += c + 1
			if total > 255 {
				return "", 0, ErrDNSBadResponse
			}
			labels = append(labels, string(msg[off+1:off+1+c]))
			off += 1 + c
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, ErrDNSBadResponse
			}
			if next < 0 {
				next = off + 2
			}
			jumps++
			if jumps > 32 {
				return "", 0, ErrDNSBadResponse
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		default:
			return "", 0, ErrDNSBadResponse
		}
	}
}

func parseResponse(msg []byte, id uint16, qname string, qtype uint16) ([]dnsRR, bool, error) {
	if len(msg) < 12 {
		return nil, false, ErrDNSBadResponse
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return nil, false, errIDMismatch
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 || (flags>>11)&0xF != 0 {
		return nil, false, ErrDNSBadResponse // not a response / not QUERY
	}
	tc := flags&0x0200 != 0
	rcode := flags & 0xF
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	if qd != 1 {
		return nil, false, ErrDNSBadResponse
	}
	off := 12
	name, off, err := readName(msg, off)
	if err != nil {
		return nil, false, err
	}
	if off+4 > len(msg) {
		return nil, false, ErrDNSBadResponse
	}
	if name != qname || binary.BigEndian.Uint16(msg[off:]) != qtype || binary.BigEndian.Uint16(msg[off+2:]) != dnsClassIN {
		return nil, false, ErrDNSBadResponse
	}
	off += 4
	if tc {
		return nil, true, nil
	}
	switch rcode {
	case 0:
	case 3:
		return nil, false, ErrDNSNoAnswer // NXDOMAIN
	default:
		return nil, false, ErrDNSServFail
	}
	var rrs []dnsRR
	for i := 0; i < an; i++ {
		owner, o, err := readName(msg, off)
		if err != nil {
			return nil, false, err
		}
		off = o
		if off+10 > len(msg) {
			return nil, false, ErrDNSBadResponse
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		class := binary.BigEndian.Uint16(msg[off+2:])
		ttl := binary.BigEndian.Uint32(msg[off+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, false, ErrDNSBadResponse
		}
		rdata := msg[off : off+rdlen]
		rdOff := off
		off += rdlen
		if class != dnsClassIN {
			continue
		}
		if ttl > 0x7FFFFFFF {
			ttl = 0 // RFC 2181 §8: treat as zero
		}
		rr := dnsRR{owner: owner, typ: typ, ttl: time.Duration(ttl) * time.Second}
		switch typ {
		case dnsTypeA:
			if rdlen != 4 {
				return nil, false, ErrDNSBadResponse
			}
			rr.addr = netip.AddrFrom4([4]byte(rdata))
		case dnsTypeAAAA:
			if rdlen != 16 {
				return nil, false, ErrDNSBadResponse
			}
			a := netip.AddrFrom16([16]byte(rdata))
			if a.Is4In6() {
				return nil, false, ErrDNSBadResponse // never accept mapped answers
			}
			rr.addr = a
		case dnsTypeCNAME:
			t, end, err := readName(msg, rdOff)
			if err != nil || end != rdOff+rdlen || t == "" {
				return nil, false, ErrDNSBadResponse
			}
			rr.target = t
		default:
			continue
		}
		rrs = append(rrs, rr)
	}
	if len(rrs) == 0 {
		return nil, false, ErrDNSNoAnswer // NODATA
	}
	return rrs, false, nil
}
