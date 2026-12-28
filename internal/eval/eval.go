package eval

import (
	"net/netip"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/domain"
)

type HostContext struct {
	ID        string
	NetworkID string
	Role      string
	Mode      string // "observe" | "warn" | "enforce_whitelist"
	Protected bool
}

type PolicyRule struct {
	ID        string
	NetworkID string
	ScopeType string // "global" | "role" | "host"
	ScopeID   string
	Action    string // "allow" | "deny" | "override_allow" | "log_only"
	MatchType string // "exact_domain" | "suffix_domain" | "ip_cidr"
	Pattern   string
	L4Proto   string // "any" | "tcp" | "udp"
	DstPort   int    // 0 = any
	ExpiresAt *time.Time
	Enabled   bool
}

type Query struct {
	Host       HostContext
	TargetType string // "domain" | "raw_ip"
	Target     string
	L4Proto    string
	DstPort    int
	Now        time.Time
}

type Decision struct {
	Verdict       string `json:"verdict"` // "allow" | "deny"
	MatchedRuleID string `json:"matched_rule_id,omitempty"`
	MatchedScope  string `json:"matched_scope,omitempty"`
	Reason        string `json:"reason"`
	Simulated     bool   `json:"simulated"`
}

// Evaluate applies Exitward's deterministic rule precedence:
// 1. Explicit override_allow (requires override_deny capability to create)
// 2. Mandatory Denies across host/role/global (always outrank discretionary allows!)
// 3. Discretionary Allows (host > role > global; exact_domain > longest suffix > most specific CIDR prefix bits)
// 4. Host mode default ("allow" in observe/warn; "deny" in enforce_whitelist)
func Evaluate(q Query, rules []PolicyRule) Decision {
	now := q.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	target := canonicalTarget(q.TargetType, q.Target)

	var (
		overrideMatch *PolicyRule
		denyMatch     *PolicyRule
		allowMatch    *PolicyRule
	)

	for i := range rules {
		r := &rules[i]
		if !ruleApplies(r, q, target, now) {
			continue
		}

		switch r.Action {
		case "override_allow":
			if betterMatch(r, overrideMatch) {
				overrideMatch = r
			}
		case "deny":
			if betterMatch(r, denyMatch) {
				denyMatch = r
			}
		case "allow":
			if betterMatch(r, allowMatch) {
				allowMatch = r
			}
		}
	}

	if overrideMatch != nil {
		return Decision{
			Verdict:       "allow",
			MatchedRuleID: overrideMatch.ID,
			MatchedScope:  overrideMatch.ScopeType,
			Reason:        "matched explicit override_allow rule",
			Simulated:     true,
		}
	}
	if denyMatch != nil {
		return Decision{
			Verdict:       "deny",
			MatchedRuleID: denyMatch.ID,
			MatchedScope:  denyMatch.ScopeType,
			Reason:        "matched mandatory deny rule",
			Simulated:     true,
		}
	}
	if allowMatch != nil {
		return Decision{
			Verdict:       "allow",
			MatchedRuleID: allowMatch.ID,
			MatchedScope:  allowMatch.ScopeType,
			Reason:        "matched allow rule",
			Simulated:     true,
		}
	}

	if q.Host.Mode == "enforce_whitelist" {
		return Decision{
			Verdict:   "deny",
			Reason:    "host mode enforce_whitelist default deny",
			Simulated: true,
		}
	}
	return Decision{
		Verdict:   "allow",
		Reason:    "host mode " + q.Host.Mode + " default allow (observability only)",
		Simulated: true,
	}
}

func canonicalTarget(targetType, raw string) string {
	target := strings.TrimSpace(raw)
	if targetType == "domain" {
		if norm, err := domain.Normalize(target); err == nil {
			target = norm
		}
	} else if targetType == "raw_ip" {
		if addr, ok := domain.CanonicalIP(target); ok {
			target = addr.String()
		}
	}
	return target
}

func ruleApplies(r *PolicyRule, q Query, target string, now time.Time) bool {
	if !r.Enabled {
		return false
	}
	if r.NetworkID != "" && r.NetworkID != q.Host.NetworkID {
		return false
	}
	if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
		return false
	}
	if !scopeMatches(r, q.Host) {
		return false
	}
	if !protoPortMatches(r, q.L4Proto, q.DstPort) {
		return false
	}
	return targetMatches(r, q.TargetType, target)
}

// MatchingRules returns every enabled, unexpired rule with the given action
// ("" = any action) that applies to the query, in input order. Used to prove
// that a temporary grant can never shadow an active mandatory deny.
func MatchingRules(q Query, rules []PolicyRule, action string) []PolicyRule {
	now := q.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	target := canonicalTarget(q.TargetType, q.Target)
	var out []PolicyRule
	for i := range rules {
		r := &rules[i]
		if action != "" && r.Action != action {
			continue
		}
		if ruleApplies(r, q, target, now) {
			out = append(out, *r)
		}
	}
	return out
}

// RuleScopeApplies reports whether a rule's scope (global / role / host) covers the host.
func RuleScopeApplies(r PolicyRule, h HostContext) bool {
	if r.NetworkID != "" && r.NetworkID != h.NetworkID {
		return false
	}
	return scopeMatches(&r, h)
}

func scopeMatches(r *PolicyRule, h HostContext) bool {
	switch r.ScopeType {
	case "global":
		return true
	case "role":
		return r.ScopeID == h.Role
	case "host":
		return r.ScopeID == h.ID
	default:
		return false
	}
}

func protoPortMatches(r *PolicyRule, proto string, port int) bool {
	if r.L4Proto != "" && r.L4Proto != "any" && !strings.EqualFold(r.L4Proto, proto) {
		return false
	}
	if r.DstPort > 0 && r.DstPort != port {
		return false
	}
	return true
}

func targetMatches(r *PolicyRule, targetType, target string) bool {
	switch r.MatchType {
	case "exact_domain":
		if targetType != "domain" {
			return false
		}
		pat, err := domain.Normalize(r.Pattern)
		if err != nil {
			pat = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Pattern), "."))
		}
		return target == pat
	case "suffix_domain":
		if targetType != "domain" {
			return false
		}
		return domain.MatchesSuffix(target, r.Pattern)
	case "ip_cidr":
		addr, ok := domain.CanonicalIP(target)
		if !ok {
			return false
		}
		if pfx, err := netip.ParsePrefix(r.Pattern); err == nil {
			return pfx.Contains(addr)
		}
		if pAddr, ok := domain.CanonicalIP(r.Pattern); ok {
			return pAddr == addr
		}
		return false
	default:
		return false
	}
}

func scopeRank(scope string) int {
	switch scope {
	case "host":
		return 3
	case "role":
		return 2
	case "global":
		return 1
	default:
		return 0
	}
}

func matchRank(m string) int {
	switch m {
	case "exact_domain":
		return 3
	case "suffix_domain":
		return 2
	case "ip_cidr":
		return 1
	default:
		return 0
	}
}

func cidrSpecificity(pattern string) int {
	if pfx, err := netip.ParsePrefix(pattern); err == nil {
		return pfx.Bits()
	}
	if addr, ok := domain.CanonicalIP(pattern); ok {
		return addr.BitLen()
	}
	return 0
}

func betterMatch(candidate, current *PolicyRule) bool {
	if current == nil {
		return true
	}
	if scopeRank(candidate.ScopeType) != scopeRank(current.ScopeType) {
		return scopeRank(candidate.ScopeType) > scopeRank(current.ScopeType)
	}
	if matchRank(candidate.MatchType) != matchRank(current.MatchType) {
		return matchRank(candidate.MatchType) > matchRank(current.MatchType)
	}
	if candidate.MatchType == "ip_cidr" && current.MatchType == "ip_cidr" {
		cb, curB := cidrSpecificity(candidate.Pattern), cidrSpecificity(current.Pattern)
		if cb != curB {
			return cb > curB
		}
	} else if len(candidate.Pattern) != len(current.Pattern) {
		return len(candidate.Pattern) > len(current.Pattern)
	}
	return candidate.ID < current.ID
}
