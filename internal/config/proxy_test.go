package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProxyConfigDefaultsAndValidation(t *testing.T) {
	var c ProxyConfig
	c.ApplyDefaults()
	if c.Enabled || c.ListenV4 != DefaultProxyListenV4 || c.ListenV6 != DefaultProxyListenV6 ||
		c.DNSValidationMode != ProxyDNSValidateOriginalDst || c.ECHPolicy != ProxyECHAllowApprovedOuter {
		t.Fatalf("defaults %+v", c)
	}
	if err := c.Validate(false); err != nil {
		t.Fatalf("disabled must validate: %v", err)
	}
	c.Enabled = true
	if err := c.Validate(false); err == nil || !strings.Contains(err.Error(), "policy_sync") {
		t.Fatalf("needs policy_sync: %v", err)
	}
	if err := c.Validate(true); err == nil || !strings.Contains(err.Error(), "dns_resolvers") {
		t.Fatalf("needs resolvers: %v", err)
	}
	c.DNSResolvers = []string{"192.0.2.1", "[2001:db8::53]:5353"}
	if err := c.Validate(true); err != nil {
		t.Fatal(err)
	}
	rs, _ := c.Resolvers()
	if rs[0].String() != "192.0.2.1:53" || rs[1].String() != "[2001:db8::53]:5353" {
		t.Fatalf("resolvers %v", rs)
	}
	bad := []func(*ProxyConfig){
		func(p *ProxyConfig) { p.DNSResolvers = []string{"resolver.example"} },
		func(p *ProxyConfig) { p.DNSValidationMode = "trust_client" },
		func(p *ProxyConfig) { p.ECHPolicy = "anything" },
		func(p *ProxyConfig) { p.ListenV4 = "[::1]:15443" },
		func(p *ProxyConfig) { p.ListenV6 = "127.0.0.1:15443" },
		func(p *ProxyConfig) { p.ListenV4 = "localhost:15443" },
		func(p *ProxyConfig) { p.ListenV4, p.ListenV6 = "off", "off" },
		func(p *ProxyConfig) { p.ProhibitedCIDRs = []string{"not-a-cidr"} },
		func(p *ProxyConfig) { p.DialTimeoutSec = 0 },
	}
	for i, mut := range bad {
		cc := c
		mut(&cc)
		if cc.Validate(true) == nil {
			t.Errorf("case %d must fail: %+v", i, cc)
		}
	}
	v6only := c
	v6only.ListenV4 = "off"
	if err := v6only.Validate(true); err != nil || len(v6only.ListenAddrs()) != 1 {
		t.Fatalf("v6-only: %v %v", err, v6only.ListenAddrs())
	}
}

func TestAgentConfigProxyBlock(t *testing.T) {
	raw := `
server_url: "http://127.0.0.1:8080"
token: "t"
proxy:
  enabled: false
  dns_resolvers: ["192.0.2.53"]
`
	var c AgentConfig
	if err := yaml.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Proxy.Enabled || c.Proxy.ListenV4 != DefaultProxyListenV4 {
		t.Fatalf("proxy %+v", c.Proxy)
	}
	c.Proxy.Enabled = true
	if err := c.Validate(); err == nil {
		t.Fatal("proxy without policy_sync must fail")
	}
}
