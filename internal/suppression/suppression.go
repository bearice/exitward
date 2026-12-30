// Package suppression implements deterministic validation and matching for
// control-plane signal suppressions. A suppression only silences review and
// notification creation for matching external signals; it never creates,
// alters, or bypasses egress policy rules or signed policy revisions.
//
// Matching is intentionally regex-free: exact numeric SID, exact scenario
// string, or a case-insensitive literal signature prefix (rotating-SID
// families), plus strict DNS-label-boundary suffix matching for domains.
package suppression

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/store"
)

// Match kinds.
const (
	MatchSID           = "sid"
	MatchScenarioExact = "scenario_exact"
	// MatchSignaturePrefix is a case-insensitive literal prefix of
	// signature_or_scenario (a leading "SID:<n> " is ignored), so a family
	// such as "ET TOR Known Tor Relay" is silenced across rotating SIDs.
	MatchSignaturePrefix = "signature_prefix"
)

// MinSignaturePrefixLen bounds how broad a signature_prefix may be.
const MinSignaturePrefixLen = 4

// Scope types.
const (
	ScopeHost    = "host"
	ScopeRole    = "role"
	ScopeNetwork = "network"
)

// Target types.
const (
	TargetDomainExact  = "domain_exact"
	TargetDomainSuffix = "domain_suffix"
	TargetIP           = "ip"
	TargetAny          = "any"
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("invalid signal suppression")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

var (
	validSources = map[string]bool{"suricata": true, "crowdsec": true, "generic": true}
	validRoles   = map[string]bool{"server": true, "workstation": true, "mobile": true, "infra": true, "iot": true, "container": true, "vpn_client": true, "unknown": true}
	validProtos  = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmpv6": true}
	// ProtectedRoles are role scopes whose suppressions require two-step confirmation.
	protectedRoles = map[string]bool{"infra": true, "iot": true, "server": true}
)

// ValidRole reports whether r is a known host role scope id.
func ValidRole(r string) bool { return validRoles[r] }

// Spec is the caller-supplied shape of a suppression.
type Spec struct {
	Source      string `json:"source"`
	MatchKind   string `json:"match_kind"`
	MatchValue  string `json:"match_value"`
	ScopeType   string `json:"scope_type"`
	ScopeID     string `json:"scope_id"`
	TargetType  string `json:"target_type"`
	TargetValue string `json:"target_value,omitempty"`
	L4Proto     string `json:"l4_proto,omitempty"`
	DstPort     int    `json:"dst_port,omitempty"`
	TTLSec      int    `json:"ttl_sec,omitempty"`
}

// MaxTTLSec bounds suppression lifetime (0 = permanent).
const MaxTTLSec = 365 * 24 * 3600

// Normalize validates and canonicalizes spec in place. networkID fills an
// empty network scope_id and must equal any explicit one.
func Normalize(sp *Spec, networkID string) error {
	sp.Source = strings.ToLower(strings.TrimSpace(sp.Source))
	sp.MatchKind = strings.ToLower(strings.TrimSpace(sp.MatchKind))
	sp.MatchValue = strings.TrimSpace(sp.MatchValue)
	sp.ScopeType = strings.ToLower(strings.TrimSpace(sp.ScopeType))
	sp.ScopeID = strings.TrimSpace(sp.ScopeID)
	sp.TargetType = strings.ToLower(strings.TrimSpace(sp.TargetType))
	sp.TargetValue = strings.TrimSpace(sp.TargetValue)

	if !validSources[sp.Source] {
		return invalidf("source must be suricata, crowdsec, or generic")
	}
	switch sp.MatchKind {
	case MatchSID:
		n, err := strconv.ParseInt(strings.TrimPrefix(strings.ToUpper(sp.MatchValue), "SID:"), 10, 64)
		if err != nil || n <= 0 || n > 1<<31-1 {
			return invalidf("sid match_value must be a positive integer")
		}
		sp.MatchValue = strconv.FormatInt(n, 10)
	case MatchScenarioExact:
		if sp.MatchValue == "" || len(sp.MatchValue) > 512 {
			return invalidf("scenario_exact match_value must be 1..512 characters")
		}
	case MatchSignaturePrefix:
		if n := len([]rune(sp.MatchValue)); n < MinSignaturePrefixLen || len(sp.MatchValue) > 512 {
			return invalidf("signature_prefix match_value must be %d..512 characters", MinSignaturePrefixLen)
		}
	default:
		return invalidf("match_kind must be sid, scenario_exact, or signature_prefix")
	}

	switch sp.ScopeType {
	case ScopeHost:
		if sp.ScopeID == "" {
			return invalidf("host scope requires scope_id")
		}
	case ScopeRole:
		sp.ScopeID = strings.ToLower(sp.ScopeID)
		if !validRoles[sp.ScopeID] {
			return invalidf("unknown role scope_id %q", sp.ScopeID)
		}
	case ScopeNetwork:
		if sp.ScopeID == "" {
			sp.ScopeID = networkID
		}
		if sp.ScopeID != networkID {
			return invalidf("network scope_id must equal network_id")
		}
	default:
		return invalidf("scope_type must be host, role, or network")
	}

	switch sp.TargetType {
	case TargetDomainExact, TargetDomainSuffix:
		v := sp.TargetValue
		if sp.TargetType == TargetDomainSuffix {
			v = strings.TrimPrefix(strings.TrimPrefix(v, "*"), ".")
		}
		if v == "" || strings.ContainsAny(v, "*?/ ") {
			return invalidf("domain target %q must be a plain domain without wildcards", sp.TargetValue)
		}
		if _, isIP := domain.CanonicalIP(v); isIP {
			return invalidf("domain target %q is an IP address; use target_type ip", sp.TargetValue)
		}
		norm, err := domain.Normalize(v)
		if err != nil {
			return invalidf("invalid domain target %q: %v", sp.TargetValue, err)
		}
		if sp.TargetType == TargetDomainSuffix && !strings.Contains(norm, ".") {
			// A single-label suffix ("com") would silence an entire TLD.
			return invalidf("domain_suffix target %q must have at least two DNS labels", sp.TargetValue)
		}
		sp.TargetValue = norm
	case TargetIP:
		addr, ok := domain.CanonicalIP(sp.TargetValue)
		if !ok {
			return invalidf("invalid ip target %q", sp.TargetValue)
		}
		sp.TargetValue = addr.String()
	case TargetAny:
		if sp.TargetValue != "" {
			return invalidf("target_type any must not carry target_value")
		}
	default:
		return invalidf("target_type must be domain_exact, domain_suffix, ip, or any")
	}

	sp.L4Proto = config.NormalizeL4Proto(sp.L4Proto)
	if sp.L4Proto == "any" {
		sp.L4Proto = ""
	}
	if sp.L4Proto != "" && !validProtos[sp.L4Proto] {
		return invalidf("l4_proto must be empty/any, tcp, udp, icmp, or icmpv6")
	}
	if sp.DstPort < 0 || sp.DstPort > 65535 {
		return invalidf("dst_port out of range")
	}
	if sp.TTLSec < 0 || sp.TTLSec > MaxTTLSec {
		return invalidf("ttl_sec must be 0 (permanent) .. %d", MaxTTLSec)
	}
	return nil
}

// IsNarrow reports whether a suppression shape is within the triage
// capability: host scope and a concrete domain or IP target.
func IsNarrow(scopeType, targetType string) bool {
	if scopeType != ScopeHost {
		return false
	}
	switch targetType {
	case TargetDomainExact, TargetDomainSuffix, TargetIP:
		return true
	}
	return false
}

// ProtectedScope reports whether creating/revoking a suppression with this
// scope requires two-step confirmation, returning the confirmation subject.
// roleHosts are the network's hosts; for role scopes, any protected host
// holding that role (indirect effect) also requires confirmation, matching
// the Phase 2 policy impact model.
func ProtectedScope(scopeType, scopeID string, host *store.HostRecord, roleHosts []store.HostRecord) (bool, string) {
	switch scopeType {
	case ScopeNetwork:
		return true, "network:" + scopeID
	case ScopeRole:
		if protectedRoles[scopeID] {
			return true, "role:" + scopeID
		}
		for _, h := range roleHosts {
			if h.Role == scopeID && h.Protected {
				return true, "role:" + scopeID
			}
		}
	case ScopeHost:
		if host != nil && host.Protected {
			return true, host.ID
		}
	}
	return false, ""
}

// DomainSuffixMatch reports whether name equals suffix or is a subdomain of it
// on a strict DNS label boundary ("example.com" matches "a.example.com" but
// never "badexample.com"). Both inputs must already be normalized.
func DomainSuffixMatch(name, suffix string) bool {
	if name == "" || suffix == "" {
		return false
	}
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// SignaturePrefixMatch reports whether signature (or signature without a
// leading "SID:<n> " tag, as the Suricata adapter formats it) starts with
// prefix, case-insensitively. Prefixes shorter than MinSignaturePrefixLen
// never match.
func SignaturePrefixMatch(signature, prefix string) bool {
	prefix = strings.TrimSpace(prefix)
	if len([]rune(prefix)) < MinSignaturePrefixLen {
		return false
	}
	sig := strings.TrimSpace(signature)
	if hasFoldPrefix(sig, prefix) {
		return true
	}
	if rest, ok := stripSIDTag(sig); ok {
		return hasFoldPrefix(rest, prefix)
	}
	return false
}

func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// stripSIDTag removes a leading "SID:<digits>" tag and following spaces.
func stripSIDTag(s string) (string, bool) {
	if len(s) < 4 || !strings.EqualFold(s[:4], "SID:") {
		return "", false
	}
	i := 4
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 4 {
		return "", false
	}
	return strings.TrimLeft(s[i:], " \t"), true
}

// Candidate is the correlated view of one external signal.
type Candidate struct {
	Source    string
	SID       int
	HasSID    bool
	Scenario  string
	NetworkID string
	Host      *store.HostRecord
	Domain    string   // normalized resolved domain (may be empty)
	IPs       []string // canonical indicator / destination IPs
	L4Proto   string
	DstPort   int
}

// Matches reports whether sup silences c. Callers pass only active suppressions.
func Matches(sup store.SignalSuppressionRecord, c Candidate) bool {
	if sup.NetworkID != c.NetworkID || !strings.EqualFold(sup.Source, strings.TrimSpace(c.Source)) {
		return false
	}
	switch sup.MatchKind {
	case MatchSID:
		if !c.HasSID || strconv.Itoa(c.SID) != sup.MatchValue {
			return false
		}
	case MatchScenarioExact:
		if strings.TrimSpace(c.Scenario) != sup.MatchValue {
			return false
		}
	case MatchSignaturePrefix:
		if !SignaturePrefixMatch(c.Scenario, sup.MatchValue) {
			return false
		}
	default:
		return false
	}
	switch sup.ScopeType {
	case ScopeHost:
		if c.Host == nil || c.Host.ID != sup.ScopeID {
			return false
		}
	case ScopeRole:
		if c.Host == nil || c.Host.Role != sup.ScopeID {
			return false
		}
	case ScopeNetwork:
		if c.NetworkID != sup.ScopeID {
			return false
		}
	default:
		return false
	}
	switch sup.TargetType {
	case TargetDomainExact:
		if c.Domain == "" || c.Domain != sup.TargetValue {
			return false
		}
	case TargetDomainSuffix:
		if !DomainSuffixMatch(c.Domain, sup.TargetValue) {
			return false
		}
	case TargetIP:
		hit := false
		for _, ip := range c.IPs {
			if ip == sup.TargetValue {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	case TargetAny:
	default:
		return false
	}
	if sup.L4Proto != "" && config.NormalizeL4Proto(c.L4Proto) != sup.L4Proto {
		return false
	}
	if sup.DstPort > 0 && c.DstPort != sup.DstPort {
		return false
	}
	return true
}

// FirstMatch returns the first active suppression (oldest first) matching c.
func FirstMatch(sups []store.SignalSuppressionRecord, c Candidate) *store.SignalSuppressionRecord {
	for i := range sups {
		if Matches(sups[i], c) {
			return &sups[i]
		}
	}
	return nil
}
