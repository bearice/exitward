package proxy

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/protocol"
)

// Verdicts and deny reasons emitted in telemetry.
const (
	VerdictAllow = "allow"
	VerdictDeny  = "deny"

	ReasonPolicyUnavailable   = "policy_unavailable"
	ReasonPolicyExpired       = "policy_expired"
	ReasonUnknownSource       = "unknown_source"
	ReasonMandatoryDeny       = "mandatory_deny"
	ReasonProhibitedDst       = "prohibited_destination"
	ReasonDefaultDeny         = "enforce_whitelist_default_deny"
	ReasonECHRejected         = "ech_rejected"
	ReasonDNSValidationFailed = "dns_validation_failed"
	ReasonDstNotInDNS         = "orig_dst_not_in_dns"
	ReasonInvalidOrigDst      = "invalid_orig_dst"
	ReasonOverloaded          = "proxy_overloaded"
)

// ECH policies.
const (
	ECHAllowApprovedOuterSNI = "allow_approved_outer_sni"
	ECHReject                = "reject_ech"
)

// prohibitedRanges are never dialled, whatever the policy says. They cover
// loopback, link-local, RFC 1918 / ULA, unspecified, multicast, broadcast,
// CGNAT, benchmarking, IPv4-mapped / translated / tunnelled IPv6 forms that
// can embed an internal IPv4 address, and other IANA special-purpose blocks.
// Documentation prefixes (RFC 5737, RFC 3849) are not routable on the
// Internet and are left out so tests can model public destinations.
var prohibitedRanges = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "::ffff:0:0/96", "::/96", "64:ff9b::/96", "64:ff9b:1::/48",
	"100::/64", "2001::/32", "2001:10::/28", "2001:20::/28", "2002::/16",
	"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsProhibitedDestination reports whether addr falls in a built-in
// prohibited range or one of extra. IPv4-mapped IPv6 addresses are
// prohibited as such (never silently unmapped and re-allowed).
func IsProhibitedDestination(addr netip.Addr, extra []netip.Prefix) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	for _, p := range prohibitedRanges {
		if p.Contains(addr) {
			return true
		}
	}
	u := addr.Unmap()
	for _, p := range extra {
		if p.Contains(addr) || p.Contains(u) {
			return true
		}
	}
	return false
}

// Policy is the proxy's compiled view of one verified AgentPolicyBundle.
type Policy struct {
	Revision     int64
	BundleSHA256 string
	AgentID      string
	NetworkID    string
	ValidUntil   time.Time

	hosts      map[string]eval.HostContext
	addrHosts  map[netip.Addr][]string
	cidrHosts  []cidrHost
	denies     []eval.PolicyRule
	overrides  []eval.PolicyRule
	allows     []eval.PolicyRule
	ruleErrors int
}

type cidrHost struct {
	prefix netip.Prefix
	hostID string
}

// CompilePolicy builds a Policy from a verified bundle and its envelope
// digest. Malformed bindings are rejected outright; rules whose expiry
// cannot be parsed fail closed (denies stay active, allows are dropped).
func CompilePolicy(b *protocol.AgentPolicyBundle, bundleSHA256 string) (*Policy, error) {
	if b == nil {
		return nil, errors.New("nil policy bundle")
	}
	until, err := time.Parse(time.RFC3339Nano, b.ValidUntil)
	if err != nil {
		return nil, fmt.Errorf("invalid valid_until: %w", err)
	}
	p := &Policy{Revision: b.PolicyRevision, BundleSHA256: bundleSHA256, AgentID: b.AgentID, NetworkID: b.NetworkID, ValidUntil: until,
		hosts: map[string]eval.HostContext{}, addrHosts: map[netip.Addr][]string{}}
	for _, h := range b.Content.Hosts {
		if _, dup := p.hosts[h.ID]; dup {
			return nil, fmt.Errorf("duplicate host id %q", h.ID)
		}
		p.hosts[h.ID] = eval.HostContext{ID: h.ID, NetworkID: b.NetworkID, Role: h.Role, Mode: h.Mode, Protected: h.Protected}
	}
	for _, ab := range b.Content.AddressBindings {
		a, err := netip.ParseAddr(ab.IP)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("invalid address binding %q", ab.IP)
		}
		a = a.Unmap()
		if _, ok := p.hosts[ab.HostID]; !ok {
			continue
		}
		if !containsStr(p.addrHosts[a], ab.HostID) {
			p.addrHosts[a] = append(p.addrHosts[a], ab.HostID)
		}
	}
	for _, cb := range b.Content.CIDRBindings {
		pfx, err := domain.CanonicalPrefix(cb.CIDR)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr binding %q", cb.CIDR)
		}
		if _, ok := p.hosts[cb.HostID]; !ok {
			continue
		}
		p.cidrHosts = append(p.cidrHosts, cidrHost{prefix: pfx, hostID: cb.HostID})
	}
	// Mandatory denies come from the verified projection (identical to the
	// set exitward-nft-helper renders); discretionary rules from Rules.
	for _, d := range b.Content.MandatoryDenies {
		r := eval.PolicyRule{ID: d.RuleID, ScopeType: d.ScopeType, ScopeID: d.ScopeID, Action: "deny", MatchType: d.MatchType,
			Pattern: d.Pattern, L4Proto: d.L4Proto, DstPort: d.DstPort, Enabled: true}
		if d.ExpiresAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, d.ExpiresAt); err == nil {
				r.ExpiresAt = &t
			} else {
				p.ruleErrors++ // unparseable expiry: deny stays active
			}
		}
		p.denies = append(p.denies, r)
	}
	for _, pr := range b.Content.Rules {
		if pr.Action != "allow" && pr.Action != "override_allow" {
			continue
		}
		r := eval.PolicyRule{ID: pr.ID, ScopeType: pr.ScopeType, ScopeID: pr.ScopeID, Action: pr.Action, MatchType: pr.MatchType,
			Pattern: pr.Pattern, L4Proto: pr.L4Proto, DstPort: pr.DstPort, Enabled: true}
		if pr.ExpiresAt != "" {
			t, err := time.Parse(time.RFC3339Nano, pr.ExpiresAt)
			if err != nil {
				p.ruleErrors++ // unparseable expiry: grant dropped
				continue
			}
			r.ExpiresAt = &t
		}
		if pr.Action == "override_allow" {
			p.overrides = append(p.overrides, r)
		} else {
			p.allows = append(p.allows, r)
		}
	}
	return p, nil
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// ResolveHost maps a client source address to exactly one bound host:
// exact address bindings first, then the longest matching CIDR binding.
// Ambiguity (several hosts at the winning precision) fails closed.
func (p *Policy) ResolveHost(src netip.Addr) (eval.HostContext, bool) {
	src = src.Unmap()
	if ids := p.addrHosts[src]; len(ids) > 0 {
		if len(ids) != 1 {
			return eval.HostContext{}, false
		}
		h, ok := p.hosts[ids[0]]
		return h, ok
	}
	best := -1
	var ids []string
	for _, c := range p.cidrHosts {
		if !c.prefix.Contains(src) {
			continue
		}
		switch {
		case c.prefix.Bits() > best:
			best, ids = c.prefix.Bits(), []string{c.hostID}
		case c.prefix.Bits() == best && !containsStr(ids, c.hostID):
			ids = append(ids, c.hostID)
		}
	}
	if len(ids) != 1 {
		return eval.HostContext{}, false
	}
	h, ok := p.hosts[ids[0]]
	return h, ok
}

// Decision is the outcome of one pre-dial evaluation.
type Decision struct {
	Verdict       string
	Reason        string // deny reason, or allow rationale
	MatchedRuleID string
}

func deny(reason, rule string) Decision {
	return Decision{Verdict: VerdictDeny, Reason: reason, MatchedRuleID: rule}
}

// matchFirst returns the best rule (per eval precedence) of rules matching
// the target, or "" when none applies.
func matchFirst(h eval.HostContext, targetType, target string, port int, now time.Time, rules []eval.PolicyRule) string {
	return matchFirstProto(h, targetType, target, "tcp", port, now, rules)
}

func matchFirstProto(h eval.HostContext, targetType, target, proto string, port int, now time.Time, rules []eval.PolicyRule) string {
	if len(rules) == 0 || target == "" {
		return ""
	}
	q := eval.Query{Host: h, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port, Now: now}
	// Mode "observe" keeps eval's default verdict from inventing a match;
	// only MatchedRuleID is consulted.
	q.Host.Mode = "observe"
	return eval.Evaluate(q, rules).MatchedRuleID
}

// CheckDomainDenies evaluates mandatory denies against the SNI and every
// CNAME name walked during validation (precedence step 1, domain half).
func (p *Policy) CheckDomainDenies(h eval.HostContext, names []string, port int, now time.Time) (Decision, bool) {
	for _, n := range names {
		if id := matchFirst(h, "domain", n, port, now, p.denies); id != "" {
			return deny(ReasonMandatoryDeny, id), true
		}
	}
	return Decision{}, false
}

// MayAllow reports whether any outcome other than the enforce_whitelist
// default deny is still possible for this SNI before DNS validation: the
// host is not whitelist-enforced, a domain override/allow matches, or some
// ip_cidr override/allow is in scope for the host. When false the proxy
// denies without sending the name to DNS at all.
func (p *Policy) MayAllow(h eval.HostContext, sni string, port int, now time.Time) bool {
	if h.Mode != "enforce_whitelist" {
		return true
	}
	for _, rules := range [][]eval.PolicyRule{p.overrides, p.allows} {
		if matchFirst(h, "domain", sni, port, now, rules) != "" {
			return true
		}
		for _, r := range rules {
			if r.MatchType == "ip_cidr" && eval.RuleScopeApplies(r, h) && (r.ExpiresAt == nil || now.Before(*r.ExpiresAt)) {
				return true
			}
		}
	}
	return false
}

// Evaluate applies the full Phase 3C precedence (ARCHITECTURE.md §4.3) for
// the validated SNI and the final pinned destination, immediately before
// dialing:
//  1. mandatory denies (SNI / CNAME names and the pinned IP)
//  2. prohibited destination ranges plus configured local/prohibited CIDRs
//  3. explicit override_allow
//  4. explicit allow (host > role > global; exact > longest suffix > CIDR)
//  5. host-mode default (enforce_whitelist denies)
func (p *Policy) Evaluate(h eval.HostContext, names []string, pinned netip.AddrPort, extraProhibited []netip.Prefix, now time.Time) Decision {
	port := int(pinned.Port())
	if d, hit := p.CheckDomainDenies(h, names, port, now); hit {
		return d
	}
	ip := pinned.Addr()
	if id := matchFirst(h, "raw_ip", ip.Unmap().String(), port, now, p.denies); id != "" {
		return deny(ReasonMandatoryDeny, id)
	}
	if IsProhibitedDestination(ip, extraProhibited) {
		return deny(ReasonProhibitedDst, "")
	}
	sni := ""
	if len(names) > 0 {
		sni = names[0]
	}
	for _, set := range []struct {
		rules  []eval.PolicyRule
		reason string
	}{{p.overrides, "override_allow"}, {p.allows, "allow"}} {
		if id := matchFirst(h, "domain", sni, port, now, set.rules); id != "" {
			return Decision{Verdict: VerdictAllow, Reason: set.reason, MatchedRuleID: id}
		}
		if id := matchFirst(h, "raw_ip", ip.Unmap().String(), port, now, set.rules); id != "" {
			return Decision{Verdict: VerdictAllow, Reason: set.reason, MatchedRuleID: id}
		}
	}
	if h.Mode == "enforce_whitelist" {
		return deny(ReasonDefaultDeny, "")
	}
	if h.Mode == "observe" || h.Mode == "warn" {
		return Decision{Verdict: VerdictAllow, Reason: "host_mode_" + h.Mode}
	}
	return deny(ReasonUnknownSource, "") // unknown mode: fail closed
}

// EvaluateL3 decides a raw L3/L4 flow that carries no validated hostname
// (a conntrack egress tuple), mirroring what exitward-nft-helper's forward
// chain can express: a mandatory raw_ip deny on (dst, proto, port), then
// override_allow / allow ip_cidr rules, then the host mode default. Domain
// rules never match here: a hostname cannot be proven for a bare tuple.
func (p *Policy) EvaluateL3(h eval.HostContext, dst netip.Addr, proto string, port int, now time.Time) Decision {
	ip := dst.Unmap().String()
	if id := matchFirstProto(h, "raw_ip", ip, proto, port, now, p.denies); id != "" {
		return deny(ReasonMandatoryDeny, id)
	}
	for _, set := range []struct {
		rules  []eval.PolicyRule
		reason string
	}{{p.overrides, "override_allow"}, {p.allows, "allow"}} {
		if id := matchFirstProto(h, "raw_ip", ip, proto, port, now, set.rules); id != "" {
			return Decision{Verdict: VerdictAllow, Reason: set.reason, MatchedRuleID: id}
		}
	}
	switch h.Mode {
	case "enforce_whitelist":
		return deny(ReasonDefaultDeny, "")
	case "observe", "warn":
		return Decision{Verdict: VerdictAllow, Reason: "host_mode_" + h.Mode}
	}
	return deny(ReasonUnknownSource, "")
}
