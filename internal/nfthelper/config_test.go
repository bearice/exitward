package nfthelper

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigDefaultsAndStrictKeys(t *testing.T) {
	k := newTestKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "helper.yaml")
	body := "allowed_uid: 990\npublic_key: \"" + base64.StdEncoding.EncodeToString(k.pub) + "\"\n" +
		"network_id: net-test\ndry_run: true\nfwmark_value: 0x100\nfwmark_mask: 0xff00\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SocketPath != DefaultSocketPath || cfg.SocketMode != "0660" || cfg.HWMPath != DefaultHWMPath ||
		cfg.MaxClockSkewSec != 300 || cfg.NFTTimeoutSec != 10 || cfg.EnforceMandatoryDeniesAllModes || cfg.Proxy.Enabled {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.FwmarkValue != 0x100 || cfg.FwmarkMask != 0xff00 {
		t.Fatalf("hex fwmark not parsed: %#x/%#x", cfg.FwmarkValue, cfg.FwmarkMask)
	}
	if err := os.WriteFile(path, []byte(body+"enforce_mandatory_denies_all_mode: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("typo key must be rejected, got %v", err)
	}
}

func TestConfigValidationRejects(t *testing.T) {
	k := newTestKey(t)
	cases := map[string]func(*Config){
		"world socket mode":   func(c *Config) { c.SocketMode = "0666" },
		"non-octal mode":      func(c *Config) { c.SocketMode = "rw-rw----" },
		"relative socket":     func(c *Config) { c.SocketPath = "helper.sock" },
		"no peer constraint":  func(c *Config) { c.AllowedGID, c.AllowedUID = nil, nil },
		"negative uid":        func(c *Config) { c.AllowedUID = intp(-1) },
		"missing key":         func(c *Config) { c.PublicKey = "" },
		"relative hwm":        func(c *Config) { c.HWMPath = "policy.hwm" },
		"missing network":     func(c *Config) { c.NetworkID = "" },
		"bad local cidr":      func(c *Config) { c.LocalCIDRs = []string{"192.0.2.0/33"} },
		"injected cidr":       func(c *Config) { c.StrictBootstrapCIDRs = []string{"192.0.2.0/24 } ; flush ruleset"} },
		"zoned gateway":       func(c *Config) { c.GatewayIPs = []string{"fe80::1%lan0"} },
		"mapped gateway":      func(c *Config) { c.GatewayIPs = []string{"::ffff:192.0.2.1"} },
		"iface injection":     func(c *Config) { c.LANInterfaces = []string{"lan0\" accept"} },
		"iface too long":      func(c *Config) { c.WANInterfaces = []string{"abcdefghijklmnop"} },
		"fwmark outside mask": func(c *Config) { c.FwmarkValue, c.FwmarkMask = 0x10100, 0xff00 },
		"fwmark zero mask":    func(c *Config) { c.FwmarkValue, c.FwmarkMask = 0x1, 0 },
		"proxy no fwmark":     func(c *Config) { c.Proxy = ProxyConfig{Enabled: true, TProxyPort: 15001, ProxyUID: intp(991)} },
		"proxy no uid": func(c *Config) {
			c.FwmarkValue, c.FwmarkMask = 0x100, 0xff00
			c.Proxy = ProxyConfig{Enabled: true, TProxyPort: 15001}
		},
		"proxy bad port": func(c *Config) {
			c.FwmarkValue, c.FwmarkMask = 0x100, 0xff00
			c.Proxy = ProxyConfig{Enabled: true, TProxyPort: 70000, ProxyUID: intp(1)}
		},
		"nft path relative":    func(c *Config) { c.NFTPath = "nft" },
		"nft path not exec":    func(c *Config) { c.NFTPath = c.HWMPath + ".nope" },
		"bad nft timeout":      func(c *Config) { c.NFTTimeoutSec = 0 },
		"negative clock skew":  func(c *Config) { c.MaxClockSkewSec = -1 },
		"nft path unclean dir": func(c *Config) { c.NFTPath = "/usr/../usr/sbin/nft" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t, k)
			mut(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("%s: expected validation error", name)
			}
		})
	}
	// dry_run skips the nft binary requirement.
	cfg := testConfig(t, k)
	cfg.NFTPath, cfg.DryRun = "", true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("dry_run must not require nft: %v", err)
	}
}

func TestFwmarkMaskedMath(t *testing.T) {
	if err := ValidateFwmark(0x100, 0xff00); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]uint32{{0x1, 0x0}, {0x0, 0xff}, {0x1ff, 0xff}, {0x80000000, 0x7fffffff}} {
		if ValidateFwmark(c[0], c[1]) == nil {
			t.Fatalf("value %#x mask %#x must be rejected", c[0], c[1])
		}
	}
	if got, want := MarkStatement(0x100, 0xff00), "meta mark set meta mark & 0xffff00ff | 0x00000100"; got != want {
		t.Fatalf("mark statement %q, want %q", got, want)
	}
	// Semantics of the rendered expression: foreign bits are preserved and
	// only owned bits change, whatever the previous mark held.
	val, mask := uint32(0x100), uint32(0xff00)
	for _, foreign := range []uint32{0, 0x12340077, 0xffffffff, 0x0000ab00} {
		got := foreign&^mask | val
		if got&^mask != foreign&^mask {
			t.Fatalf("foreign bits clobbered: %#x -> %#x", foreign, got)
		}
		if got&mask != val {
			t.Fatalf("owned bits not set: %#x -> %#x", foreign, got)
		}
	}
}

func TestExampleConfigParses(t *testing.T) {
	raw, err := os.ReadFile("../../configs/nft-helper.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	k := newTestKey(t)
	body := strings.Replace(string(raw), "<base64 or hex Ed25519 public key>", base64.StdEncoding.EncodeToString(k.pub), 1)
	path := filepath.Join(t.TempDir(), "helper.yaml")
	body = strings.Replace(body, "dry_run: false", "dry_run: true", 1)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("example config must validate: %v", err)
	}
	if cfg.Proxy.Enabled || cfg.EnforceMandatoryDeniesAllModes || cfg.SocketMode != "0660" || len(cfg.StrictBootstrapCIDRs) != 1 {
		t.Fatalf("unexpected example defaults: %+v", cfg)
	}
	if cfg.Proxy.DefaultInspect == nil || !*cfg.Proxy.DefaultInspect || cfg.DNSAllow.Enabled || cfg.DNSAllow.MaxElements != 4096 || cfg.DNSAllow.GraceSec != 30 {
		t.Fatalf("unexpected Phase 4 example values: %+v %+v", cfg.Proxy, cfg.DNSAllow)
	}
	zeroGrace := strings.Replace(body, "  grace_sec: 30", "  grace_sec: 0", 1)
	if err := os.WriteFile(path, []byte(zeroGrace), 0o600); err != nil {
		t.Fatal(err)
	}
	if c2, err := LoadConfig(path); err != nil || c2.DNSAllow.GraceSec != 0 {
		t.Fatalf("explicit grace_sec 0 must be kept: %v %+v", err, c2)
	}
	badDNS := strings.Replace(body, "  max_elements: 4096", "  max_element: 4096", 1)
	if err := os.WriteFile(path, []byte(badDNS), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("dns_allow typo key must be rejected")
	}
	// Nested unknown keys are rejected too.
	bad := strings.Replace(body, "  enable_http80: false", "  enable_http_80: false", 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("nested typo key must be rejected")
	}
}

func TestConfigPhase4Defaults(t *testing.T) {
	k := newTestKey(t)
	c := testConfig(t, k)
	if c.DNSAllow.Enabled || c.DNSAllow.MinTTLSec != 60 || c.DNSAllow.MaxTTLSec != 3600 || c.DNSAllow.GraceSec != 30 || c.DNSAllow.MaxElements != 4096 {
		t.Fatalf("dns_allow defaults: %+v", c.DNSAllow)
	}
	for _, mut := range []func(*DNSAllowConfig){
		func(d *DNSAllowConfig) { d.MinTTLSec = 5 },
		func(d *DNSAllowConfig) { d.MinTTLSec = 3601 },
		func(d *DNSAllowConfig) { d.MinTTLSec, d.MaxTTLSec = 120, 100 },
		func(d *DNSAllowConfig) { d.MaxTTLSec = 86401 },
		func(d *DNSAllowConfig) { d.GraceSec = -1 },
		func(d *DNSAllowConfig) { d.GraceSec = 601 },
		func(d *DNSAllowConfig) { d.MaxElements = 63 },
		func(d *DNSAllowConfig) { d.MaxElements = 65536 },
	} {
		c := testConfig(t, k)
		mut(&c.DNSAllow)
		if err := c.Validate(); err == nil {
			t.Errorf("dns_allow bounds must be enforced: %+v", c.DNSAllow)
		}
	}
}
