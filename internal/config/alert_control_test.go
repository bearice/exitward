package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentExampleConfigAlertControl(t *testing.T) {
	cfg, err := LoadAgentConfig("../../configs/agent.example.yaml")
	if err != nil {
		t.Fatalf("agent example config: %v", err)
	}
	ac := cfg.AlertControl
	if ac.CoalesceWindowSec != 60 || ac.MaxCoalesceKeys != 4096 || len(ac.Filters) != 2 {
		t.Fatalf("unexpected example alert_control: %+v", ac)
	}
	if ac.Filters[0].Action != AlertActionDrop || ac.Filters[1].Action != AlertActionCoalesce {
		t.Fatalf("unexpected example actions: %+v", ac.Filters)
	}
}

func TestAgentAlertControlDefaultsDisabled(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(p, []byte("server_url: \"http://127.0.0.1:8440\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAgentConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AlertControl.CoalesceWindowSec != 0 || len(cfg.AlertControl.Filters) != 0 {
		t.Fatalf("alert control must default to disabled: %+v", cfg.AlertControl)
	}
	if cfg.AlertControl.MaxCoalesceKeys != DefaultMaxCoalesceKeys {
		t.Fatalf("max_coalesce_keys default = %d", cfg.AlertControl.MaxCoalesceKeys)
	}
}

func TestAlertControlValidate(t *testing.T) {
	base := func() AlertFilterRule {
		return AlertFilterRule{Reason: "noise", Action: AlertActionDrop, SID: 2000001}
	}
	cases := []struct {
		name    string
		mut     func(*AlertControlConfig)
		wantErr string
	}{
		{"valid drop sid", func(c *AlertControlConfig) {}, ""},
		{"valid coalesce suffix cidrs ports", func(c *AlertControlConfig) {
			c.Filters[0] = AlertFilterRule{
				Name: "x", Reason: "r", Action: AlertActionCoalesce, DomainSuffix: "example.com",
				SrcCIDRs: []string{"198.51.100.0/24", "2001:db8::/32"}, DstPorts: []int{1, 443, 65535}, WindowSec: 30,
			}
		}, ""},
		{"valid signature only", func(c *AlertControlConfig) {
			c.Filters[0] = AlertFilterRule{Reason: "r", Action: AlertActionDrop, SignatureExact: "ET INFO Example"}
		}, ""},
		{"valid domain exact", func(c *AlertControlConfig) {
			c.Filters[0] = AlertFilterRule{Reason: "r", Action: AlertActionDrop, DomainExact: "Host.Example.COM."}
		}, ""},
		{"unknown action", func(c *AlertControlConfig) { c.Filters[0].Action = "allow" }, "unknown action"},
		{"empty action", func(c *AlertControlConfig) { c.Filters[0].Action = "" }, "unknown action"},
		{"whitespace signature only", func(c *AlertControlConfig) {
			c.Filters[0] = AlertFilterRule{Reason: "r", Action: AlertActionDrop, SignatureExact: " \t "}
		}, "too broad"},
		{"empty reason", func(c *AlertControlConfig) { c.Filters[0].Reason = "  " }, "reason is required"},
		{"no narrowing matcher", func(c *AlertControlConfig) {
			c.Filters[0] = AlertFilterRule{Reason: "r", Action: AlertActionDrop, SrcCIDRs: []string{"198.51.100.0/24"}, DstPorts: []int{443}}
		}, "too broad"},
		{"negative sid", func(c *AlertControlConfig) { c.Filters[0].SID = -1 }, "sid must be positive"},
		{"bad cidr", func(c *AlertControlConfig) { c.Filters[0].SrcCIDRs = []string{"198.51.100.0/33"} }, "invalid src_cidr"},
		{"bad cidr text", func(c *AlertControlConfig) { c.Filters[0].SrcCIDRs = []string{"not-a-cidr"} }, "invalid src_cidr"},
		{"bad domain exact", func(c *AlertControlConfig) { c.Filters[0].DomainExact = "bad domain.example" }, "invalid domain_exact"},
		{"bad domain suffix ip", func(c *AlertControlConfig) { c.Filters[0].DomainSuffix = "203.0.113.42" }, "invalid domain_suffix"},
		{"bad domain suffix wildcard", func(c *AlertControlConfig) { c.Filters[0].DomainSuffix = "*.example.com" }, "invalid domain_suffix"},
		{"port zero", func(c *AlertControlConfig) { c.Filters[0].DstPorts = []int{0} }, "invalid dst_port"},
		{"port too big", func(c *AlertControlConfig) { c.Filters[0].DstPorts = []int{65536} }, "invalid dst_port"},
		{"negative window", func(c *AlertControlConfig) {
			c.Filters[0].Action = AlertActionCoalesce
			c.Filters[0].WindowSec = -5
		}, "window_sec must be >= 0"},
		{"window on drop", func(c *AlertControlConfig) { c.Filters[0].WindowSec = 10 }, "only valid with action"},
		{"negative global window", func(c *AlertControlConfig) { c.CoalesceWindowSec = -1 }, "coalesce_window_sec"},
		{"negative max keys", func(c *AlertControlConfig) { c.MaxCoalesceKeys = -1 }, "max_coalesce_keys"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := AlertControlConfig{Filters: []AlertFilterRule{base()}}
			tc.mut(&c)
			err := c.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestAgentConfigRejectsBadAlertControl(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	raw := `server_url: "http://127.0.0.1:8440"
alert_control:
  filters:
    - reason: "too broad"
      action: drop
      dst_ports: [443]
`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentConfig(p); err == nil || !strings.Contains(err.Error(), "too broad") {
		t.Fatalf("expected load-time rejection, got %v", err)
	}
}

func TestAlertFilterRuleLabelTrimmed(t *testing.T) {
	if l := (AlertFilterRule{Name: "  noisy  "}).Label(3); l != "noisy" {
		t.Fatalf("label = %q", l)
	}
	if l := (AlertFilterRule{Name: "   "}).Label(3); l != "filters[3]" {
		t.Fatalf("label = %q", l)
	}
}

func TestAgentConntrackDefaults(t *testing.T) {
	ex, err := LoadAgentConfig("../../configs/agent.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Conntrack.Enabled || ex.Conntrack.EmitNew || ex.Conntrack.ReceiveBufferBytes != 4194304 || ex.Conntrack.MaxQueuedEvents != 4096 {
		t.Fatalf("unexpected example conntrack: %+v", ex.Conntrack)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(p, []byte("server_url: \"http://127.0.0.1:8440\"\nconntrack:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAgentConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Conntrack
	if !c.Enabled || c.EmitNew || c.ReceiveBufferBytes != 4<<20 || c.MaxQueuedEvents != 4096 {
		t.Fatalf("unexpected conntrack defaults: %+v", c)
	}
}
