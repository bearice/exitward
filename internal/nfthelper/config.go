// Package nfthelper implements exitward-nft-helper, the privileged process
// that owns `table inet exitward`. It independently verifies signed agent
// policy envelopes, renders a deterministic nftables script, and applies it
// through a two-phase stage/commit protocol over an authenticated Unix socket.
package nfthelper

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

const (
	DefaultSocketPath    = "/run/exitward/nft-helper.sock"
	DefaultSocketMode    = "0660"
	DefaultHWMPath       = "/var/lib/exitward-nft-helper/policy.hwm"
	DefaultNixOSNFTPath  = "/run/current-system/sw/bin/nft"
	DefaultMaxClockSkew  = 300
	DefaultNFTTimeoutSec = 10
)

// ifaceRe bounds interface names to the kernel IFNAMSIZ limit and a safe
// character set; names are additionally quoted when rendered.
var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

// Config is the exitward-nft-helper YAML configuration.
type Config struct {
	SocketPath string `yaml:"socket_path"`
	SocketMode string `yaml:"socket_mode"`
	AllowedUID *int   `yaml:"allowed_uid"`
	AllowedGID *int   `yaml:"allowed_gid"`

	PublicKey     string `yaml:"public_key"`
	PublicKeyFile string `yaml:"public_key_file"`
	// PolicyKeys (additional_public_keys, mldsa65_public_keys,
	// signature_mode, ...) is decided by this privileged helper's own config,
	// never by anything the agent sends.
	config.PolicyKeys `yaml:",inline"`
	MaxClockSkewSec   int `yaml:"max_clock_skew_sec"`
	maxClockSkewSet   bool

	HWMPath       string `yaml:"hwm_path"`
	NFTPath       string `yaml:"nft_path"`
	NFTTimeoutSec int    `yaml:"nft_timeout_sec"`

	NetworkID     string   `yaml:"network_id"`
	LocalCIDRs    []string `yaml:"local_cidrs"`
	GatewayIPs    []string `yaml:"gateway_ips"`
	LANInterfaces []string `yaml:"lan_interfaces"`
	WANInterfaces []string `yaml:"wan_interfaces"`

	FwmarkValue uint32 `yaml:"fwmark_value"`
	FwmarkMask  uint32 `yaml:"fwmark_mask"`

	StrictBootstrapCIDRs           []string       `yaml:"strict_bootstrap_cidrs"`
	EnforceMandatoryDeniesAllModes bool           `yaml:"enforce_mandatory_denies_all_modes"`
	Proxy                          ProxyConfig    `yaml:"proxy"`
	DNSAllow                       DNSAllowConfig `yaml:"dns_allow"`
	DryRun                         bool           `yaml:"dry_run"`
}

// DNSAllow defaults and bounds (Phase 4 layered FQDN allow sets).
const (
	DefaultDNSAllowMinTTL      = 60
	DefaultDNSAllowMaxTTL      = 3600
	DefaultDNSAllowGrace       = 30
	DefaultDNSAllowMaxElements = 4096
)

// DNSAllowConfig enables Layer 1 of Phase 4: dynamic kernel-timeout allow
// sets fed by POST /v1/dns-allow. The helper re-evaluates every observation
// against its own verified signed bundle; disabled by default.
type DNSAllowConfig struct {
	Enabled     bool `yaml:"enabled"`
	MinTTLSec   int  `yaml:"min_ttl_sec"`
	MaxTTLSec   int  `yaml:"max_ttl_sec"`
	GraceSec    int  `yaml:"grace_sec"`
	MaxElements int  `yaml:"max_elements"`
	graceSet    bool
}

func (d *DNSAllowConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := checkKnownKeys(node, reflect.TypeOf(DNSAllowConfig{})); err != nil {
		return err
	}
	type plain DNSAllowConfig
	var v plain
	if err := node.Decode(&v); err != nil {
		return err
	}
	*d = DNSAllowConfig(v)
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "grace_sec" {
			d.graceSet = true
		}
	}
	return nil
}

// ProxyConfig enables TPROXY interception of enforced TCP 443 (and optionally
// TCP 80) towards a local transparent proxy. Disabled by default.
type ProxyConfig struct {
	Enabled      bool `yaml:"enabled"`
	TProxyPort   int  `yaml:"tproxy_port"`
	ProxyUID     *int `yaml:"proxy_uid"`
	EnableHTTP80 bool `yaml:"enable_http80"`
	// HTTPTProxyPort (Phase 3D) is where intercepted TCP/80 is delivered:
	// the agent's proxy.http_listen_v4 / http_listen_v6 port. 0 keeps the
	// legacy behaviour of sharing tproxy_port (which the TLS-SNI proxy
	// denies as not_tls).
	HTTPTProxyPort int `yaml:"http_tproxy_port"`
	// AllowedControlEndpoints permits the proxy UID in chain output to reach
	// exact LAN-hosted control-plane TCP endpoints (e.g. "192.0.2.10:8440")
	// when the transparent proxy shares a UID with exitward-agent. Every
	// other local_cidrs destination remains rejected by chain output.
	AllowedControlEndpoints []string `yaml:"allowed_control_endpoints"`
	// DefaultInspect (Phase 4) decides whether enforce_whitelist hosts whose
	// l7_inspect is "" (inherit) are TPROXY-redirected. Omitted = true, which
	// keeps the Phase 3B/3C behaviour; false makes TPROXY strictly opt-in for
	// hosts with l7_inspect "tls_sni".
	DefaultInspect *bool `yaml:"default_inspect"`
}

func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	if err := checkKnownKeys(node, reflect.TypeOf(Config{})); err != nil {
		return err
	}
	type plain Config
	var v plain
	if err := node.Decode(&v); err != nil {
		return err
	}
	*c = Config(v)
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "max_clock_skew_sec" {
			c.maxClockSkewSet = true
		}
	}
	return nil
}

// checkKnownKeys rejects unknown mapping keys (recursively for nested
// structs). yaml.v3 KnownFields does not propagate through custom unmarshalers.
func checkKnownKeys(node *yaml.Node, t reflect.Type) error {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	fields := map[string]reflect.Type{}
	var collect func(t reflect.Type)
	collect = func(t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			parts := strings.Split(f.Tag.Get("yaml"), ",")
			if len(parts) > 1 && parts[1] == "inline" && f.Type.Kind() == reflect.Struct {
				collect(f.Type)
				continue
			}
			if tag := parts[0]; tag != "" && tag != "-" {
				fields[tag] = f.Type
			}
		}
	}
	collect(t)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		ft, ok := fields[key]
		if !ok {
			return fmt.Errorf("line %d: field %s not found in nft-helper config", node.Content[i].Line, key)
		}
		if ft.Kind() == reflect.Struct {
			if err := checkKnownKeys(node.Content[i+1], ft); err != nil {
				return err
			}
		}
	}
	return nil
}

// LoadConfig reads, defaults and validates a helper config. Unknown keys are
// rejected so that a typo can never silently disable a security control.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read nft-helper config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse nft-helper config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) ApplyDefaults() {
	if strings.TrimSpace(c.SocketPath) == "" {
		c.SocketPath = DefaultSocketPath
	}
	if strings.TrimSpace(c.SocketMode) == "" {
		c.SocketMode = DefaultSocketMode
	}
	if strings.TrimSpace(c.HWMPath) == "" {
		c.HWMPath = DefaultHWMPath
	}
	if c.MaxClockSkewSec == 0 && !c.maxClockSkewSet {
		c.MaxClockSkewSec = DefaultMaxClockSkew
	}
	if c.NFTTimeoutSec == 0 {
		c.NFTTimeoutSec = DefaultNFTTimeoutSec
	}
	if strings.TrimSpace(c.NFTPath) == "" {
		c.NFTPath = defaultNFTPath()
	}
	if c.DNSAllow.MinTTLSec == 0 {
		c.DNSAllow.MinTTLSec = DefaultDNSAllowMinTTL
	}
	if c.DNSAllow.MaxTTLSec == 0 {
		c.DNSAllow.MaxTTLSec = DefaultDNSAllowMaxTTL
	}
	if c.DNSAllow.GraceSec == 0 && !c.DNSAllow.graceSet {
		c.DNSAllow.GraceSec = DefaultDNSAllowGrace
	}
	if c.DNSAllow.MaxElements == 0 {
		c.DNSAllow.MaxElements = DefaultDNSAllowMaxElements
	}
}

func defaultNFTPath() string {
	if fi, err := os.Stat(DefaultNixOSNFTPath); err == nil && fi.Mode().IsRegular() {
		return DefaultNixOSNFTPath
	}
	if p, err := exec.LookPath("nft"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return filepath.Clean(abs)
		}
	}
	return ""
}

// ParseSocketMode returns the socket permission bits. World access is refused.
func (c Config) ParseSocketMode() (os.FileMode, error) {
	m, err := strconv.ParseUint(strings.TrimSpace(c.SocketMode), 8, 32)
	if err != nil || m > 0o777 {
		return 0, fmt.Errorf("socket_mode must be an octal mode such as \"0660\" (got %q)", c.SocketMode)
	}
	if m&0o007 != 0 {
		return 0, fmt.Errorf("socket_mode %q must not grant access to other users", c.SocketMode)
	}
	return os.FileMode(m), nil
}

// ParseTrust accepts the same pinned key formats and settings as agent
// policy_sync.
func (c Config) ParseTrust() (*protocol.PolicyTrust, error) {
	return config.PolicySyncConfig{PublicKey: c.PublicKey, PublicKeyFile: c.PublicKeyFile, PolicyKeys: c.PolicyKeys}.ParseTrust()
}

// ValidateFwmark enforces strict masked mark ownership: the mask must own at
// least one bit, the value must be non-zero, and the value must not set bits
// outside the mask (which would clobber foreign VPN / multi-WAN marks).
func ValidateFwmark(value, mask uint32) error {
	if mask == 0 {
		return errors.New("fwmark_mask must be non-zero")
	}
	if value == 0 {
		return errors.New("fwmark_value must be non-zero")
	}
	if value&^mask != 0 {
		return fmt.Errorf("fwmark_value 0x%x sets bits outside fwmark_mask 0x%x", value, mask)
	}
	return nil
}

// MarkStatement renders `meta mark set meta mark & ~mask | value`, which only
// rewrites the owned bits and preserves every foreign mark bit.
func MarkStatement(value, mask uint32) string {
	return fmt.Sprintf("meta mark set meta mark & 0x%08x | 0x%08x", ^mask, value)
}

func (c *Config) Validate() error {
	if !filepath.IsAbs(c.SocketPath) {
		return errors.New("socket_path must be absolute")
	}
	if _, err := c.ParseSocketMode(); err != nil {
		return err
	}
	if c.AllowedUID == nil && c.AllowedGID == nil {
		return errors.New("at least one of allowed_uid or allowed_gid is required")
	}
	if (c.AllowedUID != nil && *c.AllowedUID < 0) || (c.AllowedGID != nil && *c.AllowedGID < 0) {
		return errors.New("allowed_uid and allowed_gid must be >= 0")
	}
	if _, err := c.ParseTrust(); err != nil {
		return err
	}
	if c.MaxClockSkewSec < 0 {
		return errors.New("max_clock_skew_sec must be >= 0")
	}
	if !filepath.IsAbs(c.HWMPath) {
		return errors.New("hwm_path must be absolute")
	}
	if c.NFTTimeoutSec < 1 || c.NFTTimeoutSec > 300 {
		return errors.New("nft_timeout_sec must be in 1..300")
	}
	if strings.TrimSpace(c.NetworkID) == "" {
		return errors.New("network_id is required")
	}
	if _, err := c.RenderConfig(); err != nil {
		return err
	}
	if !c.DryRun {
		if err := ValidateExecutable(c.NFTPath); err != nil {
			return fmt.Errorf("nft_path: %w", err)
		}
	}
	return nil
}

// ValidateExecutable requires an absolute, clean path to a regular executable file.
func ValidateExecutable(p string) error {
	if p == "" {
		return errors.New("nft binary not found; set nft_path")
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%q must be an absolute clean path", p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", p)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%q is not executable", p)
	}
	return nil
}

// RenderConfig is the strictly parsed subset of Config used by the renderer.
type RenderConfig struct {
	LocalCIDRs                     []netip.Prefix
	GatewayIPs                     []netip.Addr
	LANInterfaces                  []string
	WANInterfaces                  []string
	StrictBootstrapCIDRs           []netip.Prefix
	FwmarkValue                    uint32
	FwmarkMask                     uint32
	EnforceMandatoryDeniesAllModes bool
	Proxy                          RenderProxy
	DNSAllow                       RenderDNSAllow
}

// RenderDNSAllow is the validated dns_allow block.
type RenderDNSAllow struct {
	Enabled     bool
	MinTTLSec   int
	MaxTTLSec   int
	GraceSec    int
	MaxElements int
}

type RenderProxy struct {
	Enabled                 bool
	TProxyPort              int
	ProxyUID                int
	EnableHTTP80            bool
	HTTPTProxyPort          int
	AllowedControlEndpoints []netip.AddrPort
	// DefaultInspect: enforce_whitelist hosts with l7_inspect "" are
	// TPROXY-redirected (only meaningful when Enabled).
	DefaultInspect bool
}

// RenderConfig parses and validates every network literal in the config.
func (c Config) RenderConfig() (RenderConfig, error) {
	rc := RenderConfig{FwmarkValue: c.FwmarkValue, FwmarkMask: c.FwmarkMask, EnforceMandatoryDeniesAllModes: c.EnforceMandatoryDeniesAllModes}
	var err error
	if rc.LocalCIDRs, err = parsePrefixList("local_cidrs", c.LocalCIDRs); err != nil {
		return rc, err
	}
	if rc.StrictBootstrapCIDRs, err = parsePrefixList("strict_bootstrap_cidrs", c.StrictBootstrapCIDRs); err != nil {
		return rc, err
	}
	for _, s := range c.GatewayIPs {
		a, err := parseAddrStrict(s)
		if err != nil {
			return rc, fmt.Errorf("gateway_ips: %w", err)
		}
		rc.GatewayIPs = append(rc.GatewayIPs, a)
	}
	sort.Slice(rc.GatewayIPs, func(i, j int) bool { return rc.GatewayIPs[i].Less(rc.GatewayIPs[j]) })
	if rc.LANInterfaces, err = parseIfaces("lan_interfaces", c.LANInterfaces); err != nil {
		return rc, err
	}
	if rc.WANInterfaces, err = parseIfaces("wan_interfaces", c.WANInterfaces); err != nil {
		return rc, err
	}
	if c.FwmarkValue != 0 || c.FwmarkMask != 0 || c.Proxy.Enabled {
		if err := ValidateFwmark(c.FwmarkValue, c.FwmarkMask); err != nil {
			return rc, err
		}
	}
	if c.Proxy.Enabled {
		if c.Proxy.TProxyPort < 1 || c.Proxy.TProxyPort > 65535 {
			return rc, errors.New("proxy.tproxy_port must be in 1..65535")
		}
		if c.Proxy.ProxyUID == nil || *c.Proxy.ProxyUID < 0 {
			return rc, errors.New("proxy.proxy_uid is required (>= 0) when proxy is enabled")
		}
		if c.Proxy.HTTPTProxyPort < 0 || c.Proxy.HTTPTProxyPort > 65535 {
			return rc, errors.New("proxy.http_tproxy_port must be in 0..65535")
		}
		if c.Proxy.HTTPTProxyPort != 0 && !c.Proxy.EnableHTTP80 {
			return rc, errors.New("proxy.http_tproxy_port requires proxy.enable_http80")
		}
		ctrlEps, err := parseAddrPortList("proxy.allowed_control_endpoints", c.Proxy.AllowedControlEndpoints)
		if err != nil {
			return rc, err
		}
		rc.Proxy = RenderProxy{Enabled: true, TProxyPort: c.Proxy.TProxyPort, ProxyUID: *c.Proxy.ProxyUID, EnableHTTP80: c.Proxy.EnableHTTP80,
			HTTPTProxyPort: c.Proxy.HTTPTProxyPort, AllowedControlEndpoints: ctrlEps, DefaultInspect: c.Proxy.DefaultInspect == nil || *c.Proxy.DefaultInspect}
	} else if len(c.Proxy.AllowedControlEndpoints) > 0 {
		if _, err := parseAddrPortList("proxy.allowed_control_endpoints", c.Proxy.AllowedControlEndpoints); err != nil {
			return rc, err
		}
	}
	if rc.DNSAllow, err = c.DNSAllow.render(); err != nil {
		return rc, err
	}
	return rc, nil
}

// render validates the dns_allow bounds. Bounds are checked even while
// disabled so that flipping enabled can never surface a latent typo.
func (d DNSAllowConfig) render() (RenderDNSAllow, error) {
	min, max, grace, n := d.MinTTLSec, d.MaxTTLSec, d.GraceSec, d.MaxElements
	if min == 0 {
		min = DefaultDNSAllowMinTTL
	}
	if max == 0 {
		max = DefaultDNSAllowMaxTTL
	}
	if grace == 0 && !d.graceSet {
		grace = DefaultDNSAllowGrace
	}
	if n == 0 {
		n = DefaultDNSAllowMaxElements
	}
	switch {
	case min < 10 || min > 3600:
		return RenderDNSAllow{}, errors.New("dns_allow.min_ttl_sec must be in 10..3600")
	case max < min || max > 86400:
		return RenderDNSAllow{}, errors.New("dns_allow.max_ttl_sec must be in min_ttl_sec..86400")
	case grace < 0 || grace > 600:
		return RenderDNSAllow{}, errors.New("dns_allow.grace_sec must be in 0..600")
	case n < 64 || n > 65535:
		return RenderDNSAllow{}, errors.New("dns_allow.max_elements must be in 64..65535")
	}
	return RenderDNSAllow{Enabled: d.Enabled, MinTTLSec: min, MaxTTLSec: max, GraceSec: grace, MaxElements: n}, nil
}

func parseAddrPortList(field string, in []string) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(in))
	seen := map[netip.AddrPort]bool{}
	for _, s := range in {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s: invalid endpoint %q (want ip:port or [ipv6]:port)", field, s)
		}
		if ap.Port() == 0 {
			return nil, fmt.Errorf("%s: endpoint %q port must be in 1..65535", field, s)
		}
		if ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
			return nil, fmt.Errorf("%s: endpoint %q must not carry a zone or be IPv4-mapped", field, s)
		}
		if !seen[ap] {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr() != out[j].Addr() {
			return out[i].Addr().Less(out[j].Addr())
		}
		return out[i].Port() < out[j].Port()
	})
	return out, nil
}

func parseAddrStrict(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP %q", s)
	}
	if a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("IP %q must not carry a zone or be IPv4-mapped", s)
	}
	return a, nil
}

// parsePrefixStrict accepts a CIDR or bare IP and returns its masked prefix.
func parsePrefixStrict(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("CIDR %q must not carry a zone or be IPv4-mapped", s)
		}
		return p.Masked(), nil
	}
	a, err := parseAddrStrict(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parsePrefixList(field string, in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := parsePrefixStrict(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return prefixLess(out[i], out[j]) })
	return out, nil
}

func parseIfaces(field string, in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if !ifaceRe.MatchString(s) {
			return nil, fmt.Errorf("%s: invalid interface name %q", field, s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func prefixLess(a, b netip.Prefix) bool {
	if a.Addr() != b.Addr() {
		return a.Addr().Less(b.Addr())
	}
	return a.Bits() < b.Bits()
}
