package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// ipBootstrap is a parsed IANA RDAP IPv4/IPv6 bootstrap registry
// (RFC 9224): prefixes mapped to their RDAP base URLs.
type ipBootstrap struct {
	entries []ipBootEntry // longest prefix first
	fetched time.Time
}

type ipBootEntry struct {
	prefix netip.Prefix
	base   string
}

// LookupIP performs a synchronous RDAP IP-network lookup for a public
// address and returns a cache record carrying org, origin ASN (when the
// registry publishes one) and the RDAP server. Non-public addresses are
// refused before any network I/O. Failures yield status "unavailable" with
// last_error and the negative TTL.
func (e *Enricher) LookupIP(ctx context.Context, ip string) *store.EnrichmentRecord {
	now := e.now()
	rec := &store.EnrichmentRecord{TargetType: "raw_ip", Target: ip, FetchedAt: now, TIMatchesJSON: "[]"}
	fail := func(err error) *store.EnrichmentRecord {
		rec.Status = "unavailable"
		rec.LastError = truncate(err.Error(), 300)
		rec.ExpiresAt = now.Add(time.Duration(e.cfg.NegativeTTLSec) * time.Second)
		return rec
	}
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return fail(fmt.Errorf("invalid ip %q", ip))
	}
	addr = addr.Unmap().WithZone("")
	rec.Target = addr.String()
	if IsBlockedAddr(addr) && !e.cfg.UnsafeAllowPrivateTargets {
		return fail(fmt.Errorf("%w: refusing to enrich %s", ErrBlockedAddress, addr))
	}
	base, err := e.rdapIPBase(ctx, addr)
	if err != nil {
		return fail(err)
	}
	rec.RDAPServer = base
	body, err := e.get(ctx, strings.TrimRight(base, "/")+"/ip/"+addr.String(), "application/rdap+json, application/json")
	if err != nil {
		return fail(err)
	}
	var info rdapIPNetwork
	if err := json.Unmarshal(body, &info); err != nil {
		return fail(fmt.Errorf("decode rdap: %w", err))
	}
	rec.Status = "fresh"
	rec.ExpiresAt = now.Add(time.Duration(e.cfg.FreshTTLSec) * time.Second)
	rec.Org = info.org()
	rec.ASN = info.asn()
	return rec
}

func (e *Enricher) rdapIPBase(ctx context.Context, addr netip.Addr) (string, error) {
	if e.cfg.RDAPIPBaseURL != "" {
		return e.cfg.RDAPIPBaseURL, nil
	}
	fam, src := "ipv4", e.cfg.RDAPIPv4BootstrapURL
	if addr.Is6() {
		fam, src = "ipv6", e.cfg.RDAPIPv6BootstrapURL
	}
	e.ipBootMu.Lock()
	defer e.ipBootMu.Unlock()
	boot := e.ipBoot[fam]
	if boot == nil || e.now().Sub(boot.fetched) > 24*time.Hour {
		nb, err := e.fetchIPBootstrap(ctx, src)
		if err != nil {
			if boot == nil {
				return "", fmt.Errorf("rdap %s bootstrap: %w", fam, err)
			}
		} else {
			nb.fetched = e.now()
			e.ipBoot[fam] = nb
			boot = nb
		}
	}
	for _, ent := range boot.entries {
		if ent.prefix.Contains(addr) {
			return ent.base, nil
		}
	}
	return "", ErrUnsupported
}

func (e *Enricher) fetchIPBootstrap(ctx context.Context, src string) (*ipBootstrap, error) {
	body, err := e.get(ctx, src, "application/json")
	if err != nil {
		return nil, err
	}
	return parseIPBootstrap(body)
}

func parseIPBootstrap(body []byte) (*ipBootstrap, error) {
	var reg struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &reg); err != nil {
		return nil, fmt.Errorf("decode bootstrap: %w", err)
	}
	out := &ipBootstrap{}
	for _, svc := range reg.Services {
		if len(svc) < 2 {
			continue
		}
		base := ""
		for _, u := range svc[1] {
			if strings.HasPrefix(u, "https://") {
				base = u
				break
			}
		}
		if base == "" {
			continue
		}
		for _, c := range svc[0] {
			p, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil {
				continue
			}
			out.entries = append(out.entries, ipBootEntry{prefix: p.Masked(), base: base})
		}
	}
	// Longest prefix wins.
	for i := 1; i < len(out.entries); i++ {
		for j := i; j > 0 && out.entries[j].prefix.Bits() > out.entries[j-1].prefix.Bits(); j-- {
			out.entries[j], out.entries[j-1] = out.entries[j-1], out.entries[j]
		}
	}
	return out, nil
}

type rdapEntity struct {
	Handle     string            `json:"handle"`
	Roles      []string          `json:"roles"`
	VCardArray []json.RawMessage `json:"vcardArray"`
	Entities   []rdapEntity      `json:"entities"`
}

// rdapIPNetwork is the subset of an RDAP ip network object (RFC 9083 §5.4)
// Exitward consumes, plus the ARIN origin-AS extension.
type rdapIPNetwork struct {
	Handle       string       `json:"handle"`
	Name         string       `json:"name"`
	StartAddress string       `json:"startAddress"`
	EndAddress   string       `json:"endAddress"`
	Entities     []rdapEntity `json:"entities"`
	OriginAS     []int64      `json:"arin_originas0_originautnums"`
	Autnums      []struct {
		Handle      string `json:"handle"`
		StartAutnum int64  `json:"startAutnum"`
	} `json:"autnums"`
}

// vcardText returns the first text value of property name ("fn", "org").
func vcardText(raw []json.RawMessage, name string) string {
	if len(raw) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(raw[1], &props); err != nil {
		return ""
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var key string
		if json.Unmarshal(p[0], &key) != nil || !strings.EqualFold(key, name) {
			continue
		}
		var s string
		if json.Unmarshal(p[3], &s) == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		var parts []string // org may be a structured list
		if json.Unmarshal(p[3], &parts) == nil && len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			return strings.TrimSpace(parts[0])
		}
	}
	return ""
}

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if strings.EqualFold(r, want) {
			return true
		}
	}
	return false
}

// org prefers the registrant entity's vCard fn/org, then any entity's fn,
// then the network name.
func (n *rdapIPNetwork) org() string {
	var walk func(ents []rdapEntity, depth int, pred func(rdapEntity) bool) string
	walk = func(ents []rdapEntity, depth int, pred func(rdapEntity) bool) string {
		if depth > 3 {
			return ""
		}
		for _, ent := range ents {
			if pred(ent) {
				if s := vcardText(ent.VCardArray, "fn"); s != "" {
					return s
				}
				if s := vcardText(ent.VCardArray, "org"); s != "" {
					return s
				}
			}
		}
		for _, ent := range ents {
			if s := walk(ent.Entities, depth+1, pred); s != "" {
				return s
			}
		}
		return ""
	}
	for _, pred := range []func(rdapEntity) bool{
		func(x rdapEntity) bool { return hasRole(x.Roles, "registrant") },
		func(x rdapEntity) bool { return !hasRole(x.Roles, "abuse") },
	} {
		if s := walk(n.Entities, 0, pred); s != "" {
			return truncate(sanitizeText(s), 200)
		}
	}
	return truncate(sanitizeText(n.Name), 200)
}

// asn returns the origin AS numbers ("AS64500" or "AS64500,AS64501") when the
// registry publishes them.
func (n *rdapIPNetwork) asn() string {
	var out []string
	seen := map[int64]bool{}
	add := func(v int64) {
		if v > 0 && v <= 4294967295 && !seen[v] && len(out) < 8 {
			seen[v] = true
			out = append(out, "AS"+strconv.FormatInt(v, 10))
		}
	}
	for _, v := range n.OriginAS {
		add(v)
	}
	for _, a := range n.Autnums {
		if a.StartAutnum > 0 {
			add(a.StartAutnum)
		} else if h := strings.TrimPrefix(strings.ToUpper(a.Handle), "AS"); h != "" {
			if v, err := strconv.ParseInt(h, 10, 64); err == nil {
				add(v)
			}
		}
	}
	return strings.Join(out, ",")
}

// sanitizeText strips control characters from registry-provided strings.
func sanitizeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
}
