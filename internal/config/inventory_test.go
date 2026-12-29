package config

import (
	"strings"
	"testing"
)

func inventoryBase() *ServerConfig {
	return &ServerConfig{
		Database: DatabaseConfig{Driver: "sqlite", DSN: "x.db"},
		Networks: []NetworkConfig{{ID: "n1", LocalCIDRs: []string{"192.0.2.0/24"}}, {ID: "n2"}},
	}
}

func TestStaticHostInventoryValidation(t *testing.T) {
	ok := inventoryBase()
	ok.StaticHosts = []StaticHostConfig{
		{ID: "ws", NetworkID: "n1", MAC: "02:00:5e:00:00:01", MACs: []string{"02-00-5E-00-00-02"}},
		{ID: "pods", NetworkID: "n1", CIDRs: []string{"198.51.100.0/24", "2001:db8:2::/48"}},
		{ID: "pods-narrow", NetworkID: "n1", CIDRs: []string{"198.51.100.128/25"}},
		{ID: "pods", NetworkID: "n2", CIDRs: []string{"198.51.100.0/24"}}, // same id/cidr, other network
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid inventory rejected: %v", err)
	}
	if got := ok.StaticHosts[0].AllMACs(); len(got) != 2 {
		t.Fatalf("AllMACs = %v", got)
	}
	bad := map[string][]StaticHostConfig{
		"invalid cidr":     {{ID: "a", NetworkID: "n1", CIDRs: []string{"198.51.100.0/33"}}},
		"invalid mac":      {{ID: "a", NetworkID: "n1", MACs: []string{"not-a-mac"}}},
		"48-bit unicast":   {{ID: "a", NetworkID: "n1", MAC: "01:00:5e:00:00:01"}},
		"already mapped":   {{ID: "a", NetworkID: "n1", CIDRs: []string{"198.51.100.0/24"}}, {ID: "b", NetworkID: "n1", CIDRs: []string{"198.51.100.7/24"}}},
		"already assigned": {{ID: "a", NetworkID: "n1", MAC: "02:00:5e:00:00:01"}, {ID: "b", NetworkID: "n1", MACs: []string{"02:00:5E:00:00:01"}}},
		"reserved prefix":  {{ID: "mac-02005e000001", NetworkID: "n1"}},
		"unknown network":  {{ID: "a", NetworkID: "nope"}},
		"duplicate":        {{ID: "a", NetworkID: "n1"}, {ID: "a", NetworkID: "n1"}},
		"plain IPv4":       {{ID: "a", NetworkID: "n1", CIDRs: []string{"::ffff:198.51.100.0/120"}}},
	}
	for want, hosts := range bad {
		c := inventoryBase()
		c.StaticHosts = hosts
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: got %v", want, err)
		}
	}
}

func TestAgentLeasesConfig(t *testing.T) {
	c := &AgentConfig{ServerURL: "https://exitward.example.invalid"}
	c.ApplyDefaults()
	if c.Leases.Enabled || c.Leases.Format != "auto" || c.Leases.PollIntervalSec != 30 {
		t.Fatalf("lease defaults: %+v", c.Leases)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Leases.Enabled = true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "leases.path") {
		t.Fatalf("missing path: %v", err)
	}
	c.Leases.Path = "/var/lib/misc/dnsmasq.leases"
	c.Leases.Format = "isc"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "leases.format") {
		t.Fatalf("bad format: %v", err)
	}
	c.Leases.Format = "kea"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestExampleConfigsValidate(t *testing.T) {
	sc, err := LoadServerConfig("../../configs/server.example.yaml")
	if err != nil {
		t.Fatalf("server example: %v", err)
	}
	cidrHosts := 0
	for _, h := range sc.StaticHosts {
		if len(h.CIDRs) > 0 {
			cidrHosts++
		}
	}
	if cidrHosts == 0 {
		t.Fatal("server example should document static_hosts[].cidrs")
	}
	ac, err := LoadAgentConfig("../../configs/agent.example.yaml")
	if err != nil {
		t.Fatalf("agent example: %v", err)
	}
	if ac.Leases.Enabled || ac.Leases.Path == "" {
		t.Fatalf("agent example leases: %+v", ac.Leases)
	}
}
