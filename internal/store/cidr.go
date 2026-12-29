package store

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// NormalizeCIDR parses raw as an IP prefix and returns its canonical masked
// form (e.g. "198.18.7.9/16" -> "198.18.0.0/16"). IPv4-mapped IPv6 prefixes and
// zero-length (match-everything) prefixes are rejected.
func NormalizeCIDR(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q: %v", raw, err)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q: use a plain IPv4 prefix instead of IPv4-mapped", raw)
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q: zones are not allowed", raw)
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("invalid cidr %q: a /0 prefix would capture every address", raw)
	}
	return p.Masked(), nil
}

// SortCIDRs sorts canonical prefixes deterministically: IPv4 before IPv6,
// then by network address, then shorter prefix first. Unparseable strings
// sort last lexically.
func SortCIDRs(cidrs []string) {
	sort.SliceStable(cidrs, func(i, j int) bool {
		a, ea := netip.ParsePrefix(cidrs[i])
		b, eb := netip.ParsePrefix(cidrs[j])
		if ea != nil || eb != nil {
			if (ea == nil) != (eb == nil) {
				return ea == nil
			}
			return cidrs[i] < cidrs[j]
		}
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
}
