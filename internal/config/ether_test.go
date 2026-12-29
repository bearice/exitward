package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadAgentYAML(t *testing.T, raw string) (*AgentConfig, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadAgentConfig(p)
}

func TestAgentSuricataEthernetConfig(t *testing.T) {
	cfg, err := LoadAgentConfig("../../configs/agent.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Suricata.EthernetMACBinding || len(cfg.Suricata.EthernetCIDRs) != 0 || len(cfg.Suricata.EthernetIgnoreMACs) != 0 {
		t.Fatalf("ethernet MAC binding must be opt-in and unset in the example: %+v", cfg.Suricata)
	}

	cfg, err = loadAgentYAML(t, `server_url: "http://127.0.0.1:8440"
local_cidrs: ["192.168.1.0/24", "10.42.0.0/16"]
suricata:
  enabled: true
  ethernet_mac_binding: true
  ethernet_ignore_macs: ["02:00:00:00:00:FE"]
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Suricata.EffectiveEthernetCIDRs(cfg.LocalCIDRs); len(got) != 2 {
		t.Fatalf("ethernet_cidrs must default to local_cidrs, got %v", got)
	}
	cfg, err = loadAgentYAML(t, `server_url: "http://127.0.0.1:8440"
local_cidrs: ["192.168.1.0/24", "10.42.0.0/16"]
suricata:
  enabled: true
  ethernet_mac_binding: true
  ethernet_cidrs: ["192.168.1.0/24", "2001:db8:1::/64"]
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Suricata.EffectiveEthernetCIDRs(cfg.LocalCIDRs); len(got) != 2 || got[1] != "2001:db8:1::/64" {
		t.Fatalf("explicit ethernet_cidrs must win, got %v", got)
	}

	for name, tc := range map[string]struct{ yaml, want string }{
		"bad_cidr":      {`suricata: {enabled: true, ethernet_mac_binding: true, ethernet_cidrs: ["192.168.1.0/33"]}`, "ethernet_cidrs"},
		"multicast_mac": {`suricata: {enabled: true, ethernet_mac_binding: true, ethernet_ignore_macs: ["01:00:5e:00:00:01"]}`, "ethernet_ignore_macs"},
		"zero_mac":      {`suricata: {enabled: true, ethernet_mac_binding: true, ethernet_ignore_macs: ["00:00:00:00:00:00"]}`, "ethernet_ignore_macs"},
		"garbage_mac":   {`suricata: {enabled: true, ethernet_ignore_macs: ["nope"]}`, "ethernet_ignore_macs"},
		"no_prefixes":   {`suricata: {enabled: true, ethernet_mac_binding: true}`, "requires suricata.ethernet_cidrs or local_cidrs"},
	} {
		t.Run(name, func(t *testing.T) {
			raw := "server_url: \"http://127.0.0.1:8440\"\n"
			if name != "no_prefixes" {
				raw += "local_cidrs: [\"192.168.1.0/24\"]\n"
			}
			_, err := loadAgentYAML(t, raw+tc.yaml+"\n")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
