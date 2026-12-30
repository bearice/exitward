package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Proxy DNS validation modes and ECH policies (mirrors internal/proxy).
const (
	ProxyDNSValidateOriginalDst = "validate_original_dst"
	ProxyDNSRedialValidated     = "redial_validated"
	ProxyECHAllowApprovedOuter  = "allow_approved_outer_sni"
	ProxyECHReject              = "reject_ech"

	DefaultProxyListenV4 = "127.0.0.1:15001"
	DefaultProxyListenV6 = "[::1]:15001"
)

// ProxyConfig enables the Phase 3C unprivileged dual-stack TPROXY TLS-SNI
// proxy inside exitward-agent. Disabled by default. The listen ports must
// match exitward-nft-helper's proxy.tproxy_port, and the agent's UID must be
// the helper's proxy.proxy_uid.
type ProxyConfig struct {
	Enabled bool `yaml:"enabled"`
	// ListenV4 / ListenV6 are literal IP:port TPROXY listen addresses. When
	// both are empty they default to 127.0.0.1:15443 and [::1]:15443; set
	// one to "off" to disable that family.
	ListenV4 string `yaml:"listen_v4"`
	ListenV6 string `yaml:"listen_v6"`
	// DNSResolvers are trusted local resolvers as literal IP or IP:port
	// (port 53 by default). Required when enabled.
	DNSResolvers      []string `yaml:"dns_resolvers"`
	DNSValidationMode string   `yaml:"dns_validation_mode"`
	ECHPolicy         string   `yaml:"ech_policy"`
	// ProhibitedCIDRs are never dialled, in addition to the built-in
	// prohibited ranges and the agent's top-level local_cidrs.
	ProhibitedCIDRs     []string `yaml:"prohibited_cidrs"`
	HandshakeTimeoutSec int      `yaml:"handshake_timeout_sec"`
	DialTimeoutSec      int      `yaml:"dial_timeout_sec"`
	IdleTimeoutSec      int      `yaml:"idle_timeout_sec"`
	DNSTimeoutMs        int      `yaml:"dns_timeout_ms"`
	DNSCacheMaxEntries  int      `yaml:"dns_cache_max_entries"`
	MaxConns            int      `yaml:"max_conns"`
	MaxQueuedEvents     int      `yaml:"max_queued_events"`
}

func (c *ProxyConfig) ApplyDefaults() {
	if strings.TrimSpace(c.ListenV4) == "" && strings.TrimSpace(c.ListenV6) == "" {
		c.ListenV4, c.ListenV6 = DefaultProxyListenV4, DefaultProxyListenV6
	}
	if c.DNSValidationMode == "" {
		c.DNSValidationMode = ProxyDNSValidateOriginalDst
	}
	if c.ECHPolicy == "" {
		c.ECHPolicy = ProxyECHAllowApprovedOuter
	}
	if c.HandshakeTimeoutSec == 0 {
		c.HandshakeTimeoutSec = 5
	}
	if c.DialTimeoutSec == 0 {
		c.DialTimeoutSec = 10
	}
	if c.IdleTimeoutSec == 0 {
		c.IdleTimeoutSec = 300
	}
	if c.DNSTimeoutMs == 0 {
		c.DNSTimeoutMs = 2000
	}
	if c.DNSCacheMaxEntries == 0 {
		c.DNSCacheMaxEntries = 4096
	}
	if c.MaxConns == 0 {
		c.MaxConns = 1024
	}
	if c.MaxQueuedEvents == 0 {
		c.MaxQueuedEvents = 8192
	}
}

// ListenAddrs returns the enabled TPROXY listen addresses.
func (c ProxyConfig) ListenAddrs() []string {
	var out []string
	for _, a := range []string{c.ListenV4, c.ListenV6} {
		a = strings.TrimSpace(a)
		if a != "" && !strings.EqualFold(a, "off") {
			out = append(out, a)
		}
	}
	return out
}

// Resolvers parses dns_resolvers into literal address:port pairs.
func (c ProxyConfig) Resolvers() ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, r := range c.DNSResolvers {
		r = strings.TrimSpace(r)
		if ap, err := netip.ParseAddrPort(r); err == nil {
			out = append(out, ap)
			continue
		}
		a, err := netip.ParseAddr(strings.Trim(r, "[]"))
		if err != nil {
			return nil, fmt.Errorf("proxy.dns_resolvers: %q must be a literal IP or IP:port", r)
		}
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	return out, nil
}

// Prohibited parses prohibited_cidrs plus the given extra CIDRs.
func (c ProxyConfig) Prohibited(extra []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range append(append([]string(nil), c.ProhibitedCIDRs...), extra...) {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid cidr %q: %w", s, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (c ProxyConfig) Validate(policySyncEnabled bool) error {
	if !c.Enabled {
		return nil
	}
	if !policySyncEnabled {
		return errors.New("proxy.enabled requires policy_sync.enabled")
	}
	addrs := c.ListenAddrs()
	if len(addrs) == 0 {
		return errors.New("proxy: at least one of listen_v4 / listen_v6 is required")
	}
	for i, raw := range []string{c.ListenV4, c.ListenV6} {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.EqualFold(raw, "off") {
			continue
		}
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
			return fmt.Errorf("proxy: listen address %q must be a literal IP:port", raw)
		}
		if i == 0 && !ap.Addr().Is4() {
			return errors.New("proxy.listen_v4 must be an IPv4 address")
		}
		if i == 1 && (!ap.Addr().Is6() || ap.Addr().Is4In6()) {
			return errors.New("proxy.listen_v6 must be a native IPv6 address")
		}
	}
	rs, err := c.Resolvers()
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		return errors.New("proxy.dns_resolvers is required when proxy.enabled")
	}
	switch c.DNSValidationMode {
	case ProxyDNSValidateOriginalDst, ProxyDNSRedialValidated:
	default:
		return fmt.Errorf("proxy.dns_validation_mode must be %s or %s", ProxyDNSValidateOriginalDst, ProxyDNSRedialValidated)
	}
	switch c.ECHPolicy {
	case ProxyECHAllowApprovedOuter, ProxyECHReject:
	default:
		return fmt.Errorf("proxy.ech_policy must be %s or %s", ProxyECHAllowApprovedOuter, ProxyECHReject)
	}
	if _, err := c.Prohibited(nil); err != nil {
		return err
	}
	for name, v := range map[string]int{"handshake_timeout_sec": c.HandshakeTimeoutSec, "dial_timeout_sec": c.DialTimeoutSec} {
		if v < 1 || v > 120 {
			return fmt.Errorf("proxy.%s must be in 1..120", name)
		}
	}
	if c.IdleTimeoutSec < 1 || c.IdleTimeoutSec > 86400 {
		return errors.New("proxy.idle_timeout_sec must be in 1..86400")
	}
	if c.DNSTimeoutMs < 50 || c.DNSTimeoutMs > 30000 {
		return errors.New("proxy.dns_timeout_ms must be in 50..30000")
	}
	if c.DNSCacheMaxEntries < 1 || c.MaxConns < 1 || c.MaxQueuedEvents < 1 {
		return errors.New("proxy: dns_cache_max_entries, max_conns and max_queued_events must be positive")
	}
	return nil
}
