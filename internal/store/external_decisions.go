package store

import (
	"net/netip"
	"strings"

	"github.com/bearice/exitward/internal/domain"
)

// CanonicalDecisionTarget validates and canonicalizes an external decision's
// (scope, value). IP values become canonical addresses, ranges become masked
// prefixes (single-address ranges stay ranges), domains are normalized.
// ok is false for unsupported scopes or malformed values.
func CanonicalDecisionTarget(scope, value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case ExternalScopeIP:
		addr, ok := domain.CanonicalIP(value)
		if !ok {
			return "", "", false
		}
		return ExternalScopeIP, addr.WithZone("").String(), true
	case ExternalScopeRange:
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return "", "", false
		}
		addr := p.Addr()
		bits := p.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return "", "", false
			}
			addr, bits = addr.Unmap(), bits-96
		}
		p, err = addr.Prefix(bits)
		if err != nil {
			return "", "", false
		}
		return ExternalScopeRange, p.String(), true
	case ExternalScopeDomain:
		d, err := domain.Normalize(value)
		if err != nil {
			return "", "", false
		}
		return ExternalScopeDomain, d, true
	}
	return "", "", false
}

// ContainingPrefixes lists every masked prefix (/0 .. /bits) containing ip,
// in canonical string form, so range decisions match via indexed equality.
func ContainingPrefixes(ip string) []string {
	addr, ok := domain.CanonicalIP(ip)
	if !ok {
		return nil
	}
	addr = addr.WithZone("")
	out := make([]string, 0, addr.BitLen()+1)
	for bits := addr.BitLen(); bits >= 0; bits-- {
		if p, err := addr.Prefix(bits); err == nil {
			out = append(out, p.String())
		}
	}
	return out
}

// DedupeExternalDecisions keeps the last record per DecisionID (multi-row
// upserts cannot touch one row twice) and drops records without an ID.
func DedupeExternalDecisions(in []ExternalDecisionRecord) []ExternalDecisionRecord {
	if len(in) == 0 {
		return nil
	}
	idx := make(map[string]int, len(in))
	out := make([]ExternalDecisionRecord, 0, len(in))
	for _, r := range in {
		if r.DecisionID == "" {
			continue
		}
		if i, ok := idx[r.DecisionID]; ok {
			out[i] = r
			continue
		}
		idx[r.DecisionID] = len(out)
		out = append(out, r)
	}
	return out
}
