package domain

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var (
	ErrInvalidDomain = errors.New("invalid domain name")
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
)

// Normalize converts a domain name into canonical lowercase ASCII (IDNA/Punycode),
// stripping a single trailing root dot and rejecting IP literals or malformed labels.
func Normalize(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", ErrInvalidDomain
	}
	if strings.ContainsAny(s, " \t\r\n/:@\\") {
		return "", ErrInvalidDomain
	}
	// Reject literal IP addresses masquerading as domains.
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", ErrInvalidDomain
	}
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(s))
	if err != nil || ascii == "" || len(ascii) > 253 {
		return "", ErrInvalidDomain
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	labels := strings.Split(ascii, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", ErrInvalidDomain
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidDomain
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", ErrInvalidDomain
			}
		}
	}
	return ascii, nil
}

// StripOptionalPort strips a trailing ":port" from a host[:port] value only
// when there is a single ':' and the suffix is strictly ASCII digits parsing to
// a valid port in 1..65535. Malformed inputs (URLs like "http://example.com",
// paths like "example.com:80/foo", non-numeric suffixes, out-of-range ports, or
// bracketed/unbracketed IPv6 literals) are returned unchanged so Normalize
// rejects them.
func StripOptionalPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "]") {
		return s
	}
	if strings.Count(s, ":") != 1 {
		return s
	}
	idx := strings.IndexByte(s, ':')
	if idx <= 0 || idx == len(s)-1 {
		return s
	}
	portStr := s[idx+1:]
	if len(portStr) > 5 {
		return s
	}
	port := 0
	for i := 0; i < len(portStr); i++ {
		c := portStr[i]
		if c < '0' || c > '9' {
			return s
		}
		port = port*10 + int(c-'0')
	}
	if port < 1 || port > 65535 {
		return s
	}
	return s[:idx]
}

// ETLDPlusOne returns the effective TLD+1 for analytics grouping only.
// Callers must never use this to auto-expand allowlist grants across shared suffixes.
func ETLDPlusOne(canonical string) string {
	etld, err := publicsuffix.EffectiveTLDPlusOne(canonical)
	if err != nil || etld == "" {
		return canonical
	}
	return etld
}

// MatchesSuffix performs strict DNS label-boundary suffix matching.
// Pattern "*.example.com" matches "a.example.com" and "b.a.example.com",
// never "notexample.com" and never apex "example.com".
// Pattern "example.com" matches only exact "example.com".
func MatchesSuffix(fqdn, pattern string) bool {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	if fqdn == "" || pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		if base == "" || len(fqdn) <= len(base)+1 {
			return false
		}
		return strings.HasSuffix(fqdn, "."+base)
	}
	return fqdn == pattern
}

// CanonicalIP parses an IPv4/IPv6 string and returns its canonical unmapped form.
func CanonicalIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// IsPublicIP reports whether addr is globally routable (excluding private, loopback,
// link-local, multicast, unspecified, and RFC 6598 CGNAT ranges).
func IsPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() && cgnatPrefix.Contains(addr) {
		return false
	}
	return true
}

// InAnyPrefix reports whether addr falls inside any prefix in the slice.
func InAnyPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ErrAmbiguousMappedPrefix reports an IPv4-mapped IPv6 prefix shorter than
// /96: it covers addresses outside ::ffff:0:0/96 and has no IPv4 equivalent.
var ErrAmbiguousMappedPrefix = errors.New("ipv4-mapped ipv6 prefix shorter than /96 has no ipv4 equivalent")

// CanonicalPrefix is the single canonical source-prefix routine shared by
// validation, digesting, create/revoke width checks and agent compilation.
// It parses raw, masks it, and rewrites an IPv4-mapped IPv6 prefix
// (::ffff:a.b.c.d/96+n) to the native IPv4 prefix (a.b.c.d/n) because signal
// addresses are unmapped before matching. Mapped prefixes shorter than /96
// are rejected as ambiguous.
func CanonicalPrefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, ErrAmbiguousMappedPrefix
		}
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
	}
	return p.Masked(), nil
}
