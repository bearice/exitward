package config

import (
	"strings"
	"testing"
)

func TestCrowdSecLAPIConfig(t *testing.T) {
	base := func() ServerConfig {
		c := ServerConfig{
			Database: DatabaseConfig{Driver: "sqlite", DSN: "x.db"},
			Networks: []NetworkConfig{{ID: "corp-lan"}},
		}
		c.ApplyDefaults()
		return c
	}
	c := base()
	if c.CrowdSecLAPI.Enabled || c.CrowdSecLAPI.PollIntervalSec != 60 || c.CrowdSecLAPI.TimeoutSec != 30 ||
		c.CrowdSecLAPI.MaxResponseBytes != 64<<20 || c.CrowdSecLAPI.SourceInstance != "crowdsec-lapi" {
		t.Fatalf("lapi defaults: %+v", c.CrowdSecLAPI)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled lapi must validate: %v", err)
	}
	ok := func(c *ServerConfig) {
		c.CrowdSecLAPI.Enabled, c.CrowdSecLAPI.NetworkID = true, "corp-lan"
		c.CrowdSecLAPI.URL, c.CrowdSecLAPI.APIKeyEnv = "http://127.0.0.1:8080", "EXITWARD_LAPI_KEY"
	}
	c = base()
	ok(&c)
	if err := c.Validate(); err != nil {
		t.Fatalf("valid lapi config rejected: %v", err)
	}
	for name, mut := range map[string]func(*ServerConfig){
		"no network":      func(c *ServerConfig) { c.CrowdSecLAPI.NetworkID = "" },
		"unknown network": func(c *ServerConfig) { c.CrowdSecLAPI.NetworkID = "other" },
		"bad url":         func(c *ServerConfig) { c.CrowdSecLAPI.URL = "127.0.0.1:8080" },
		"bad scheme":      func(c *ServerConfig) { c.CrowdSecLAPI.URL = "file:///etc/passwd" },
		"no key":          func(c *ServerConfig) { c.CrowdSecLAPI.APIKeyEnv = "" },
	} {
		c := base()
		ok(&c)
		mut(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "crowdsec_lapi") {
			t.Errorf("%s: expected crowdsec_lapi error, got %v", name, err)
		}
	}
}

func TestDNSTapConfig(t *testing.T) {
	c := AgentConfig{ServerURL: "http://127.0.0.1:8440"}
	c.ApplyDefaults()
	if c.DNSTap.Enabled || c.DNSTap.SocketMode != "0660" || c.DNSTap.MaxQueuedEvents != 8192 {
		t.Fatalf("dnstap defaults: %+v", c.DNSTap)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.DNSTap.Enabled = true
	if err := c.Validate(); err == nil {
		t.Fatal("enabled dnstap without listen_addr must fail")
	}
	c.DNSTap.ListenAddr = "unix:///run/exitward/dnstap.sock"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.DNSTap.SocketMode = "rw-rw----"
	if err := c.Validate(); err == nil {
		t.Fatal("non-octal socket_mode must fail")
	}
}

func TestAgentExampleDNSTapDisabled(t *testing.T) {
	cfg, err := LoadAgentConfig("../../configs/agent.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNSTap.Enabled || cfg.DNSTap.ListenAddr != "unix:///run/exitward/dnstap.sock" || cfg.DNSTap.MaxQueuedEvents != 8192 {
		t.Fatalf("example dnstap: %+v", cfg.DNSTap)
	}
}

func TestServerExampleLAPIDisabled(t *testing.T) {
	for _, env := range []string{"EXITWARD_AGENT_TOKEN", "EXITWARD_MCP_READ_TOKEN", "EXITWARD_ADMIN_TOKEN", "EXITWARD_GW_TOKEN"} {
		t.Setenv(env, "test-token-value-0123456789")
	}
	cfg, err := LoadServerConfig("../../configs/server.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CrowdSecLAPI.Enabled || cfg.CrowdSecLAPI.NetworkID != "corp-lan" || cfg.CrowdSecLAPI.APIKeyEnv == "" {
		t.Fatalf("example lapi: %+v", cfg.CrowdSecLAPI)
	}
}

func TestAgentHealthThresholds(t *testing.T) {
	cfg, err := LoadAgentConfig("../../configs/agent.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Suricata.CaptureDropThresholdPct != 1.0 || cfg.Suricata.CaptureDropWindowSec != 300 || cfg.Suricata.CaptureDropMinPackets != 100 || cfg.Suricata.SilenceAfterSec != 600 || cfg.DNSTap.SilenceAfterSec != 600 {
		t.Fatalf("example health thresholds: suricata=%+v dnstap=%+v", cfg.Suricata, cfg.DNSTap)
	}
	if h := cfg.Health; h.ErrorWindowSec != 600 || h.MalformedMinCount != 20 || h.MalformedRatioPct != 5 || h.LossMinCount != 3 || h.LossRatioPct != 0.5 {
		t.Fatalf("example health block: %+v", h)
	}
	for _, bad := range []func(c *AgentConfig){
		func(c *AgentConfig) { c.Suricata.CaptureDropThresholdPct = -1 },
		func(c *AgentConfig) { c.Suricata.CaptureDropThresholdPct = 101 },
		func(c *AgentConfig) { c.Suricata.CaptureDropWindowSec = -5 },
		func(c *AgentConfig) { c.Health.MalformedMinCount = -1 },
		func(c *AgentConfig) { c.Suricata.CaptureDropMinPackets = -1 },
		func(c *AgentConfig) { c.Health.LossRatioPct = 150 },
		func(c *AgentConfig) { c.Health.ErrorWindowSec = -1 },
	} {
		c := *cfg
		bad(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid suricata health config accepted: %+v", c.Suricata)
		}
	}
}
