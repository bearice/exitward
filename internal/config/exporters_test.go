package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPhase3DConfigBlocks(t *testing.T) {
	raw := `
server_url: "http://127.0.0.1:8080"
token: "t"
`
	var c AgentConfig
	if err := yaml.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Proxy.HTTPEnabled || c.Enforcement.EvictOnPolicyChange || c.Export.SuricataDataset.Enabled || c.Export.DNSRPZ.Enabled {
		t.Fatalf("phase 3d features must default off: %+v %+v %+v", c.Proxy, c.Enforcement, c.Export)
	}
	if c.Proxy.HTTPListenV4 != DefaultHTTPProxyListenV4 || c.Proxy.HTTPListenAddrs() != nil {
		t.Fatalf("http listen defaults %+v", c.Proxy)
	}

	full := `
server_url: "http://127.0.0.1:8080"
token: "t"
policy_sync: {enabled: true, public_key: "` + strings.Repeat("A", 43) + `="}
enforcement: {enabled: true, evict_on_policy_change: true}
proxy:
  enabled: true
  dns_resolvers: ["192.0.2.53"]
  http_enabled: true
export:
  suricata_dataset: {enabled: true, dir: /var/lib/exitward/suricata, reload_socket: /run/suricata/suricata-command.socket}
  dns_rpz: {enabled: true, path: /var/lib/exitward/rpz/exitward.rpz}
`
	var f AgentConfig
	if err := yaml.Unmarshal([]byte(full), &f); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := f.Proxy.HTTPListenAddrs(); len(got) != 2 || got[0] != DefaultHTTPProxyListenV4 {
		t.Fatalf("http addrs %v", got)
	}
	if f.Export.DNSRPZ.StatePath != "/var/lib/exitward/rpz/exitward.rpz.state.json" || f.Export.DNSRPZ.Zone != "rpz.exitward." ||
		f.Enforcement.EvictMaxPerRun != 256 {
		t.Fatalf("defaults %+v %+v", f.Export.DNSRPZ, f.Enforcement)
	}
	bad := []func(*AgentConfig){
		func(c *AgentConfig) { c.Proxy.HTTPListenV4 = c.Proxy.ListenV4 },
		func(c *AgentConfig) { c.Proxy.HTTPListenV4, c.Proxy.HTTPListenV6 = "off", "off" },
		func(c *AgentConfig) { c.Proxy.HTTPListenV6 = "127.0.0.1:15080" },
		func(c *AgentConfig) { c.Enforcement.Enabled = false },
		func(c *AgentConfig) { c.Enforcement.EvictMaxPerRun = -1 },
		func(c *AgentConfig) { c.Export.SuricataDataset.Dir = "relative" },
		func(c *AgentConfig) { c.Export.SuricataDataset.ReloadSocket = "relative.sock" },
		func(c *AgentConfig) { c.Export.DNSRPZ.Zone = "no-trailing-dot" },
		func(c *AgentConfig) { c.Export.DNSRPZ.StatePath = c.Export.DNSRPZ.Path },
		func(c *AgentConfig) { c.Export.DNSRPZ.TTL = -5 },
		func(c *AgentConfig) {
			c.PolicySync.Enabled = false
			c.Enforcement.Enabled = false
			c.Proxy.Enabled = false
		},
	}
	for i, mut := range bad {
		cc := f
		mut(&cc)
		if cc.Validate() == nil {
			t.Errorf("case %d must fail", i)
		}
	}
}
