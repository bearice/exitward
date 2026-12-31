package nfthelper

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

const (
	// TableFamily and TableName identify the only nftables table the helper
	// ever touches. Rendered scripts never contain `flush ruleset`.
	TableFamily = "inet"
	TableName   = "exitward"

	ModeBootstrap = "bootstrap"
	ModeActive    = "active"
	ModeDryRun    = "dry_run"

	// MaxSetElements bounds the rendered ruleset so a hostile or buggy bundle
	// cannot exhaust helper memory or kernel set capacity.
	MaxSetElements = 1 << 18
)

var (
	hostIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	roleRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	setRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// Ruleset is a fully rendered, self-contained nftables transaction.
type Ruleset struct {
	Script   []byte
	SHA256   string
	Mode     string
	Elements int
}

func newRuleset(script, mode string, elements int) *Ruleset {
	sum := sha256.Sum256([]byte(script))
	return &Ruleset{Script: []byte(script), SHA256: hex.EncodeToString(sum[:]), Mode: mode, Elements: elements}
}

type family struct {
	sfx      string // v4 | v6
	kw       string // ip | ip6
	addrType string
	is4      bool
	loopback string // tproxy target
}

var (
	famV4 = family{sfx: "v4", kw: "ip", addrType: "ipv4_addr", is4: true, loopback: "127.0.0.1"}
	famV6 = family{sfx: "v6", kw: "ip6", addrType: "ipv6_addr", is4: false, loopback: "[::1]"}
	fams  = []family{famV4, famV6}
)

func famOf(p netip.Prefix) family {
	if p.Addr().Is4() {
		return famV4
	}
	return famV6
}

type hostInfo struct {
	id, role, mode, l7 string
	prefixes           []netip.Prefix
}

// L7 inspection selectors carried by protocol.PolicyHost.L7Inspect.
const (
	L7InspectInherit = ""
	L7InspectNone    = "none"
	L7InspectTLSSNI  = "tls_sni"
)

// validL7Inspect reports whether v is a known l7_inspect selector.
func validL7Inspect(v string) bool {
	return v == L7InspectInherit || v == L7InspectNone || v == L7InspectTLSSNI
}

// tproxyInspected reports whether an enforce_whitelist host is additionally
// TPROXY-redirected (Layer 2) given the gateway proxy.default_inspect.
func tproxyInspected(l7 string, defaultInspect bool) bool {
	return l7 == L7InspectTLSSNI || (l7 == L7InspectInherit && defaultInspect)
}

// elemSet collects set elements keyed by their rendered text; the value is
// the kernel timeout in seconds (0 = permanent). Duplicates keep the longest
// lifetime, with permanent winning.
type elemSet map[string]int64

func (s elemSet) add(elem string, timeout int64) {
	old, ok := s[elem]
	if !ok {
		s[elem] = timeout
		return
	}
	if old == 0 || timeout == 0 {
		s[elem] = 0
	} else if timeout > old {
		s[elem] = timeout
	}
}

// tupleSets holds the three precision levels of a (src, dst, l4) set kind.
type tupleSets struct {
	base  [2]elemSet // src . dst
	proto [2]elemSet // src . dst . l4proto
	l4    [2]elemSet // src . dst . l4proto . dport
}

func newTupleSets() *tupleSets {
	t := &tupleSets{}
	for i := 0; i < 2; i++ {
		t.base[i], t.proto[i], t.l4[i] = elemSet{}, elemSet{}, elemSet{}
	}
	return t
}

func famIdx(f family) int {
	if f.is4 {
		return 0
	}
	return 1
}

func fmtPrefix(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

type l4Spec struct {
	protos []uint8 // nil = any protocol
	port   int     // 0 = any port
}

// parseL4 validates a rule's protocol/port pair against the destination family.
// ok=false means the rule can never match this family (e.g. icmp -> IPv6).
func parseL4(proto string, port int, f family) (l4Spec, bool, error) {
	if port < 0 || port > 65535 {
		return l4Spec{}, false, fmt.Errorf("dst_port %d out of range", port)
	}
	switch strings.ToLower(proto) {
	case "", "any":
		if port == 0 {
			return l4Spec{}, true, nil
		}
		return l4Spec{protos: []uint8{6, 17}, port: port}, true, nil
	case "tcp":
		return l4Spec{protos: []uint8{6}, port: port}, true, nil
	case "udp":
		return l4Spec{protos: []uint8{17}, port: port}, true, nil
	case "icmp":
		return l4Spec{protos: []uint8{1}}, f.is4, nil
	case "icmpv6":
		return l4Spec{protos: []uint8{58}}, !f.is4, nil
	default:
		return l4Spec{}, false, fmt.Errorf("unsupported l4_proto %q", proto)
	}
}

func (t *tupleSets) add(src, dst netip.Prefix, spec l4Spec, timeout int64) {
	f := famOf(dst)
	i := famIdx(f)
	head := fmtPrefix(src) + " . " + fmtPrefix(dst)
	switch {
	case spec.protos == nil:
		t.base[i].add(head, timeout)
	case spec.port == 0:
		for _, p := range spec.protos {
			t.proto[i].add(head+" . "+strconv.Itoa(int(p)), timeout)
		}
	default:
		for _, p := range spec.protos {
			t.l4[i].add(head+" . "+strconv.Itoa(int(p))+" . "+strconv.Itoa(spec.port), timeout)
		}
	}
}

func (t *tupleSets) count() int {
	n := 0
	for i := 0; i < 2; i++ {
		n += len(t.base[i]) + len(t.proto[i]) + len(t.l4[i])
	}
	return n
}

type ruleIn struct {
	scopeType, scopeID, matchType, pattern, proto, expiresAt string
	port                                                     int
}

// model is the validated, normalized view of a bundle used for rendering.
type model struct {
	hosts    map[string]*hostInfo
	enforced [2][]netip.Prefix
	tproxy   [2][]netip.Prefix // enforced hosts that also pass through TPROXY
	known    [2][]netip.Prefix
	deny     *tupleSets
	allow    *tupleSets
	override *tupleSets
	denyDst  [2][]netip.Prefix
}

func validRuleShape(r ruleIn) error {
	switch r.scopeType {
	case "global":
	case "role":
		if !roleRe.MatchString(r.scopeID) {
			return fmt.Errorf("invalid role scope %q", r.scopeID)
		}
	case "host":
		if !hostIDRe.MatchString(r.scopeID) {
			return fmt.Errorf("invalid host scope %q", r.scopeID)
		}
	default:
		return fmt.Errorf("invalid scope_type %q", r.scopeType)
	}
	switch r.matchType {
	case "exact_domain", "suffix_domain", "ip_cidr":
	default:
		return fmt.Errorf("invalid match_type %q", r.matchType)
	}
	switch strings.ToLower(r.proto) {
	case "", "any", "tcp", "udp", "icmp", "icmpv6":
	default:
		return fmt.Errorf("unsupported l4_proto %q", r.proto)
	}
	if r.port < 0 || r.port > 65535 {
		return fmt.Errorf("dst_port %d out of range", r.port)
	}
	return nil
}

// ruleTimeout returns (active, timeoutSeconds). Rules without expiry are permanent.
func ruleTimeout(expiresAt string, now time.Time) (bool, int64, error) {
	if expiresAt == "" {
		return true, 0, nil
	}
	exp, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return false, 0, fmt.Errorf("invalid expires_at %q", expiresAt)
	}
	d := exp.Sub(now)
	if d <= 0 {
		return false, 0, nil
	}
	secs := int64(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	return true, secs, nil
}

func (m *model) scopeHosts(r ruleIn, inScope func(*hostInfo) bool) []*hostInfo {
	var out []*hostInfo
	switch r.scopeType {
	case "host":
		if h := m.hosts[r.scopeID]; h != nil && inScope(h) {
			out = append(out, h)
		}
	default:
		ids := make([]string, 0, len(m.hosts))
		for id := range m.hosts {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			h := m.hosts[id]
			if !inScope(h) || (r.scopeType == "role" && h.role != r.scopeID) {
				continue
			}
			out = append(out, h)
		}
	}
	return out
}

func (m *model) expand(dst *tupleSets, r ruleIn, inScope func(*hostInfo) bool, timeout int64, collectDst bool) error {
	pfx, err := parsePrefixStrict(r.pattern)
	if err != nil {
		return err
	}
	f := famOf(pfx)
	spec, ok, err := parseL4(r.proto, r.port, f)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if collectDst {
		m.denyDst[famIdx(f)] = append(m.denyDst[famIdx(f)], pfx)
	}
	for _, h := range m.scopeHosts(r, inScope) {
		for _, src := range h.prefixes {
			if src.Addr().Is4() != pfx.Addr().Is4() {
				continue
			}
			dst.add(src, pfx, spec, timeout)
		}
		if dst.count() > MaxSetElements {
			return errors.New("rendered ruleset exceeds element limit")
		}
	}
	return nil
}

func buildModel(rc RenderConfig, b *protocol.AgentPolicyBundle, now time.Time) (*model, error) {
	m := &model{hosts: map[string]*hostInfo{}, deny: newTupleSets(), allow: newTupleSets(), override: newTupleSets()}
	for _, h := range b.Content.Hosts {
		if !hostIDRe.MatchString(h.ID) {
			return nil, fmt.Errorf("invalid host id %q", h.ID)
		}
		if !roleRe.MatchString(h.Role) {
			return nil, fmt.Errorf("host %s: invalid role %q", h.ID, h.Role)
		}
		switch h.Mode {
		case "observe", "warn", "enforce_whitelist":
		default:
			return nil, fmt.Errorf("host %s: invalid mode %q", h.ID, h.Mode)
		}
		if !validL7Inspect(h.L7Inspect) {
			return nil, fmt.Errorf("host %s: invalid l7_inspect %q", h.ID, h.L7Inspect)
		}
		if m.hosts[h.ID] != nil {
			return nil, fmt.Errorf("duplicate host id %q", h.ID)
		}
		m.hosts[h.ID] = &hostInfo{id: h.ID, role: h.Role, mode: h.Mode, l7: h.L7Inspect}
	}
	for _, ab := range b.Content.AddressBindings {
		if !hostIDRe.MatchString(ab.HostID) {
			return nil, fmt.Errorf("invalid binding host id %q", ab.HostID)
		}
		a, err := parseAddrStrict(ab.IP)
		if err != nil {
			return nil, fmt.Errorf("address binding: %w", err)
		}
		if h := m.hosts[ab.HostID]; h != nil {
			h.prefixes = append(h.prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, cb := range b.Content.CIDRBindings {
		if !hostIDRe.MatchString(cb.HostID) {
			return nil, fmt.Errorf("invalid binding host id %q", cb.HostID)
		}
		p, err := parsePrefixStrict(cb.CIDR)
		if err != nil {
			return nil, fmt.Errorf("cidr binding: %w", err)
		}
		if h := m.hosts[cb.HostID]; h != nil {
			h.prefixes = append(h.prefixes, p)
		}
	}
	for _, h := range m.hosts {
		sort.Slice(h.prefixes, func(i, j int) bool { return prefixLess(h.prefixes[i], h.prefixes[j]) })
		for _, p := range h.prefixes {
			i := famIdx(famOf(p))
			m.known[i] = append(m.known[i], p)
			if h.mode == "enforce_whitelist" {
				m.enforced[i] = append(m.enforced[i], p)
				if tproxyInspected(h.l7, rc.Proxy.DefaultInspect) {
					m.tproxy[i] = append(m.tproxy[i], p)
				}
			}
		}
	}
	enforced := func(h *hostInfo) bool { return h.mode == "enforce_whitelist" }
	denyScope := enforced
	if rc.EnforceMandatoryDeniesAllModes {
		denyScope = func(*hostInfo) bool { return true }
	}
	for _, d := range b.Content.MandatoryDenies {
		r := ruleIn{scopeType: d.ScopeType, scopeID: d.ScopeID, matchType: d.MatchType, pattern: d.Pattern, proto: d.L4Proto, port: d.DstPort, expiresAt: d.ExpiresAt}
		if err := validRuleShape(r); err != nil {
			return nil, fmt.Errorf("mandatory deny %s: %w", d.RuleID, err)
		}
		active, _, err := ruleTimeout(r.expiresAt, now)
		if err != nil {
			return nil, err
		}
		if !active || r.matchType != "ip_cidr" {
			continue
		}
		// Denies are kept until the next signed bundle (no kernel timeout):
		// an expired deny lingering briefly is the restrictive failure mode.
		if err := m.expand(m.deny, r, denyScope, 0, true); err != nil {
			return nil, fmt.Errorf("mandatory deny %s: %w", d.RuleID, err)
		}
	}
	for _, pr := range b.Content.Rules {
		r := ruleIn{scopeType: pr.ScopeType, scopeID: pr.ScopeID, matchType: pr.MatchType, pattern: pr.Pattern, proto: pr.L4Proto, port: pr.DstPort, expiresAt: pr.ExpiresAt}
		if err := validRuleShape(r); err != nil {
			return nil, fmt.Errorf("rule %s: %w", pr.ID, err)
		}
		var target *tupleSets
		switch pr.Action {
		case "allow":
			target = m.allow
		case "override_allow":
			target = m.override
		case "deny", "log_only":
			continue // denies come from the verified MandatoryDenies projection
		default:
			return nil, fmt.Errorf("rule %s: invalid action %q", pr.ID, pr.Action)
		}
		active, timeout, err := ruleTimeout(r.expiresAt, now)
		if err != nil {
			return nil, err
		}
		if !active || r.matchType != "ip_cidr" {
			continue // domain rules are enforced by the transparent proxy, not L3
		}
		if err := m.expand(target, r, enforced, timeout, false); err != nil {
			return nil, fmt.Errorf("rule %s: %w", pr.ID, err)
		}
	}
	return m, nil
}

// writer is a small indentation-aware builder.
type writer struct {
	sb    strings.Builder
	elems int
}

func (w *writer) line(depth int, s string) {
	w.sb.WriteString(strings.Repeat("\t", depth))
	w.sb.WriteString(s)
	w.sb.WriteByte('\n')
}

func (w *writer) set(name, typ, flags string, elems []string) {
	if !setRe.MatchString(name) {
		panic("nfthelper: invalid set name " + name) // programmer error, names are constants
	}
	w.line(1, "set "+name+" {")
	w.line(2, "type "+typ)
	if flags != "" {
		w.line(2, flags)
	}
	if len(elems) > 0 {
		w.line(2, "elements = {")
		for i, e := range elems {
			sep := ","
			if i == len(elems)-1 {
				sep = ""
			}
			w.line(3, e+sep)
		}
		w.line(2, "}")
	}
	w.line(1, "}")
	w.elems += len(elems)
}

// dynSet declares an empty, kernel-timeout, size-bounded set that is only
// populated at runtime (POST /v1/dns-allow element additions).
func (w *writer) dynSet(name, typ string, size int) {
	if !setRe.MatchString(name) {
		panic("nfthelper: invalid set name " + name)
	}
	w.line(1, "set "+name+" {")
	w.line(2, "type "+typ)
	w.line(2, "flags timeout")
	w.line(2, "size "+strconv.Itoa(size))
	w.line(1, "}")
}

// DNSAllowKind is the tuple-set kind of the Phase 4 dynamic FQDN allow sets.
const DNSAllowKind = "dns_allow"

// dnsAllowSetDefs declares dns_allow_{,proto_,l4_}{v4,v6}.
func (w *writer) dnsAllowSetDefs(size int) {
	for _, f := range fams {
		w.dynSet(DNSAllowKind+"_"+f.sfx, f.addrType+" . "+f.addrType, size)
		w.dynSet(DNSAllowKind+"_proto_"+f.sfx, f.addrType+" . "+f.addrType+" . inet_proto", size)
		w.dynSet(DNSAllowKind+"_l4_"+f.sfx, f.addrType+" . "+f.addrType+" . inet_proto . inet_service", size)
	}
}

func prefixElems(ps []netip.Prefix) []string {
	cp := append([]netip.Prefix(nil), ps...)
	sort.Slice(cp, func(i, j int) bool { return prefixLess(cp[i], cp[j]) })
	out := make([]string, 0, len(cp))
	seen := map[string]bool{}
	for _, p := range cp {
		s := fmtPrefix(p)
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func splitPrefixes(ps []netip.Prefix) [2][]netip.Prefix {
	var out [2][]netip.Prefix
	for _, p := range ps {
		i := famIdx(famOf(p))
		out[i] = append(out[i], p)
	}
	return out
}

func addrElems(as []netip.Addr, f family) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range as {
		if a.Is4() != f.is4 {
			continue
		}
		s := a.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func ifaceElems(ifs []string) []string {
	out := make([]string, 0, len(ifs))
	for _, i := range ifs {
		out = append(out, strconv.Quote(i)) // names are regex-validated; quoting is defence in depth
	}
	sort.Strings(out)
	return out
}

func tupleElems(s elemSet) []string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if t := s[k]; t > 0 {
			out = append(out, k+" timeout "+strconv.FormatInt(t, 10)+"s")
		} else {
			out = append(out, k)
		}
	}
	return out
}

const intervalFlags = "flags interval; auto-merge"

func (w *writer) commonSets(rc RenderConfig) {
	local := splitPrefixes(rc.LocalCIDRs)
	strict := splitPrefixes(rc.StrictBootstrapCIDRs)
	for _, f := range fams {
		i := famIdx(f)
		w.set("local_"+f.sfx, f.addrType, intervalFlags, prefixElems(local[i]))
		w.set("gateway_"+f.sfx, f.addrType, "", addrElems(rc.GatewayIPs, f))
		w.set("strict_"+f.sfx, f.addrType, intervalFlags, prefixElems(strict[i]))
	}
	w.set("lan_ifaces", "ifname", "", ifaceElems(rc.LANInterfaces))
	w.set("wan_ifaces", "ifname", "", ifaceElems(rc.WANInterfaces))
}

func (w *writer) tupleSetDefs(kind string, t *tupleSets, withTimeout bool) {
	flags := "flags interval"
	if withTimeout {
		flags = "flags interval,timeout"
	}
	for _, f := range fams {
		i := famIdx(f)
		w.set(kind+"_"+f.sfx, f.addrType+" . "+f.addrType, flags, tupleElems(t.base[i]))
		w.set(kind+"_proto_"+f.sfx, f.addrType+" . "+f.addrType+" . inet_proto", flags, tupleElems(t.proto[i]))
		w.set(kind+"_l4_"+f.sfx, f.addrType+" . "+f.addrType+" . inet_proto . inet_service", flags, tupleElems(t.l4[i]))
	}
}

// tupleMatches returns the three set lookups for a tuple kind and family.
func tupleMatches(kind string, f family) []string {
	sd := f.kw + " saddr . " + f.kw + " daddr"
	return []string{
		sd + " @" + kind + "_" + f.sfx,
		sd + " . meta l4proto @" + kind + "_proto_" + f.sfx,
		sd + " . meta l4proto . th dport @" + kind + "_l4_" + f.sfx,
	}
}

func header(w *writer) {
	w.sb.WriteString("table inet exitward\n")
	w.sb.WriteString("delete table inet exitward\n")
	w.sb.WriteString("table inet exitward {\n")
}

// RenderBootstrap renders the strict cold-start guard used before any valid
// signed bundle is available: sources in strict_bootstrap_cidrs may reach only
// local destinations and gateway DNS; all other forwarded egress is dropped.
func RenderBootstrap(rc RenderConfig) *Ruleset {
	w := &writer{}
	header(w)
	w.commonSets(rc)
	w.line(1, "chain forward {")
	w.line(2, "type filter hook forward priority filter - 5; policy accept;")
	w.line(2, "ct direction reply accept")
	for _, f := range fams {
		w.line(2, f.kw+" saddr @strict_"+f.sfx+" meta l4proto { tcp, udp } th dport 53 "+f.kw+" daddr @gateway_"+f.sfx+" accept")
		w.line(2, f.kw+" saddr @strict_"+f.sfx+" "+f.kw+" daddr @local_"+f.sfx+" oifname != @wan_ifaces accept")
		w.line(2, f.kw+" saddr @strict_"+f.sfx+" drop")
	}
	w.line(1, "}")
	w.sb.WriteString("}\n")
	return newRuleset(w.sb.String(), ModeBootstrap, w.elems)
}

// Render renders the active ruleset for a verified bundle. It is a pure
// function of (rc, bundle, now): equal inputs give byte-identical scripts.
func Render(rc RenderConfig, b *protocol.AgentPolicyBundle, now time.Time) (*Ruleset, error) {
	if b == nil {
		return RenderBootstrap(rc), nil
	}
	m, err := buildModel(rc, b, now)
	if err != nil {
		return nil, err
	}
	w := &writer{}
	header(w)
	w.commonSets(rc)
	for _, f := range fams {
		i := famIdx(f)
		w.set("enforced_"+f.sfx, f.addrType, intervalFlags, prefixElems(m.enforced[i]))
		w.set("known_"+f.sfx, f.addrType, intervalFlags, prefixElems(m.known[i]))
	}
	w.tupleSetDefs("deny", m.deny, false)
	w.tupleSetDefs("override", m.override, true)
	w.tupleSetDefs("allow", m.allow, true)
	if rc.DNSAllow.Enabled {
		w.dnsAllowSetDefs(rc.DNSAllow.MaxElements)
	}
	if rc.Proxy.Enabled {
		local := splitPrefixes(rc.LocalCIDRs)
		for _, f := range fams {
			i := famIdx(f)
			// tproxy_*: the enforce_whitelist subset that additionally passes
			// through TPROXY L7 inspection (l7_inspect tls_sni, or "" with
			// proxy.default_inspect). l7_inspect "none" hosts never do.
			w.set("tproxy_"+f.sfx, f.addrType, intervalFlags, prefixElems(m.tproxy[i]))
			w.set("proxy_deny_"+f.sfx, f.addrType, intervalFlags, prefixElems(append(append([]netip.Prefix(nil), m.denyDst[i]...), local[i]...)))
		}
	}
	if w.elems > MaxSetElements {
		return nil, errors.New("rendered ruleset exceeds element limit")
	}

	// Forward: routed (non-proxied) flows. Rules are evaluated per packet in the
	// original direction, so established flows cannot outlive a revoked allow
	// or a new mandatory deny; only reply-direction and related packets bypass.
	w.line(1, "chain forward {")
	w.line(2, "type filter hook forward priority filter - 5; policy accept;")
	w.line(2, "ct direction reply accept")
	w.line(2, "ct state related accept")
	for _, f := range fams {
		// Unknown addresses inside strict segments stay fail-closed.
		w.line(2, f.kw+" saddr @strict_"+f.sfx+" "+f.kw+" saddr != @known_"+f.sfx+" meta l4proto { tcp, udp } th dport 53 "+f.kw+" daddr @gateway_"+f.sfx+" accept")
		w.line(2, f.kw+" saddr @strict_"+f.sfx+" "+f.kw+" saddr != @known_"+f.sfx+" "+f.kw+" daddr != @local_"+f.sfx+" drop")
		w.line(2, f.kw+" saddr @strict_"+f.sfx+" "+f.kw+" saddr != @known_"+f.sfx+" oifname @wan_ifaces drop")
	}
	for _, f := range fams {
		e := f.kw + " saddr @enforced_" + f.sfx
		w.line(2, e+" ct state invalid drop")
		w.line(2, e+" udp dport 443 reject with icmpx type admin-prohibited")
		w.line(2, e+" tcp dport 853 reject with tcp reset")
		w.line(2, e+" udp dport 853 reject with icmpx type port-unreachable")
		w.line(2, e+" tcp dport 53 "+f.kw+" daddr != @gateway_"+f.sfx+" reject with tcp reset")
		w.line(2, e+" udp dport 53 "+f.kw+" daddr != @gateway_"+f.sfx+" reject with icmpx type port-unreachable")
	}
	for _, f := range fams {
		for _, mt := range tupleMatches("override", f) {
			w.line(2, mt+" accept")
		}
	}
	for _, f := range fams {
		for _, mt := range tupleMatches("deny", f) {
			w.line(2, mt+" drop")
		}
	}
	for _, f := range fams {
		e := f.kw + " saddr @enforced_" + f.sfx
		w.line(2, e+" meta l4proto { tcp, udp } th dport 53 "+f.kw+" daddr @gateway_"+f.sfx+" accept")
		w.line(2, e+" "+f.kw+" daddr @local_"+f.sfx+" oifname != @wan_ifaces accept")
		for _, mt := range tupleMatches("allow", f) {
			w.line(2, mt+" accept")
		}
		if rc.DNSAllow.Enabled {
			// Layer 1: helper-verified DNS answers, per (src, dst[, l4])
			// tuple with kernel timeouts. Placed after every deny, so
			// mandatory denies always win.
			for _, mt := range tupleMatches(DNSAllowKind, f) {
				w.line(2, mt+" accept")
			}
		}
		w.line(2, e+" meta l4proto tcp reject with tcp reset")
		w.line(2, e+" reject with icmpx type admin-prohibited")
	}
	w.line(1, "}")

	if rc.Proxy.Enabled {
		mark := MarkStatement(rc.FwmarkValue, rc.FwmarkMask)
		port := strconv.Itoa(rc.Proxy.TProxyPort)
		w.line(1, "chain prerouting {")
		w.line(2, "type filter hook prerouting priority mangle; policy accept;")
		if len(rc.LANInterfaces) > 0 {
			w.line(2, "iifname != @lan_ifaces return")
		}
		for _, f := range fams {
			w.line(2, f.kw+" saddr @tproxy_"+f.sfx+" meta l4proto tcp socket transparent 1 "+mark+" accept")
		}
		for _, f := range fams {
			w.line(2, f.kw+" daddr @local_"+f.sfx+" return")
			w.line(2, f.kw+" daddr @gateway_"+f.sfx+" return")
			for _, kind := range []string{"override", "deny", "allow"} {
				for _, mt := range tupleMatches(kind, f) {
					w.line(2, mt+" return")
				}
			}
		}
		type redirect struct{ dport, to string }
		dports := []redirect{{"443", port}}
		httpPort := port
		if rc.Proxy.HTTPTProxyPort != 0 {
			httpPort = strconv.Itoa(rc.Proxy.HTTPTProxyPort)
		}
		if rc.Proxy.EnableHTTP80 {
			dports = []redirect{{"80", httpPort}, {"443", port}}
		}
		for _, f := range fams {
			for _, p := range dports {
				w.line(2, f.kw+" saddr @tproxy_"+f.sfx+" tcp dport "+p.dport+" "+mark+" tproxy "+f.kw+" to "+f.loopback+":"+p.to+" accept")
			}
		}
		w.line(1, "}")

		w.line(1, "chain input {")
		w.line(2, "type filter hook input priority filter - 5; policy accept;")
		w.line(2, "iifname \"lo\" accept")
		w.line(2, fmt.Sprintf("tcp dport %s meta mark & 0x%08x != 0x%08x drop", port, rc.FwmarkMask, rc.FwmarkValue))
		if httpPort != port {
			w.line(2, fmt.Sprintf("tcp dport %s meta mark & 0x%08x != 0x%08x drop", httpPort, rc.FwmarkMask, rc.FwmarkValue))
		}
		w.line(1, "}")

		uid := strconv.Itoa(rc.Proxy.ProxyUID)
		w.line(1, "chain output {")
		w.line(2, "type filter hook output priority filter - 5; policy accept;")
		// Replies on connections someone else opened to the agent (its
		// own listeners, e.g. dnstap, and TPROXY-intercepted LAN client
		// flows whose reply source is the spoofed original destination)
		// carry the proxy uid and a LAN destination. They must pass before
		// the SSRF deny below, which only aims at flows the agent itself
		// originates. Conntrack (priority -200) has already classified the
		// packet at this hook, so ct direction is reliable here.
		w.line(2, "meta skuid "+uid+" ct direction reply accept")
		for _, f := range fams {
			w.line(2, "meta skuid "+uid+" meta l4proto { tcp, udp } th dport 53 "+f.kw+" daddr @gateway_"+f.sfx+" accept")
			for _, ep := range rc.Proxy.AllowedControlEndpoints {
				if ep.Addr().Is4() == f.is4 {
					w.line(2, fmt.Sprintf("meta skuid %s %s daddr %s tcp dport %d accept", uid, f.kw, ep.Addr().String(), ep.Port()))
				}
			}
			w.line(2, "meta skuid "+uid+" "+f.kw+" daddr @proxy_deny_"+f.sfx+" reject with icmpx type admin-prohibited")
		}
		w.line(1, "}")
	}
	w.sb.WriteString("}\n")
	return newRuleset(w.sb.String(), ModeActive, w.elems), nil
}
