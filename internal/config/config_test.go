package config

import "testing"

func TestServerExampleConfigLoads(t *testing.T) {
	for _, env := range []string{"EXITWARD_AGENT_TOKEN", "EXITWARD_MCP_READ_TOKEN", "EXITWARD_ADMIN_TOKEN", "EXITWARD_GW_TOKEN"} {
		t.Setenv(env, "test-token-value-0123456789")
	}
	cfg, err := LoadServerConfig("../../configs/server.example.yaml")
	if err != nil {
		t.Fatalf("example config: %v", err)
	}
	if !cfg.Triage.SuppressQUICNoSNI || cfg.Triage.ReviewFirstSeenInObserve {
		t.Fatalf("example triage defaults wrong: %+v", cfg.Triage)
	}
	if cfg.Enrichment.Enabled || cfg.Export.CrowdSec.Enabled {
		t.Fatal("enrichment/export must be disabled in the example")
	}
}

func TestPortRanges(t *testing.T) {
	r, err := ParsePortRange("30300-30599")
	if err != nil || !r.Contains(30300) || !r.Contains(30599) || r.Contains(30600) {
		t.Fatalf("range parse: %+v %v", r, err)
	}
	if r, err := ParsePortRange("443"); err != nil || !r.Contains(443) || r.Contains(444) {
		t.Fatalf("single port: %+v %v", r, err)
	}
	for _, bad := range []string{"", "a-b", "10-5", "1-65536", "-1"} {
		if _, err := ParsePortRange(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestDefaultsAreSafe(t *testing.T) {
	var tc TriageConfig
	if tc.SuppressQUICNoSNI || tc.ReviewFirstSeenInObserve {
		t.Fatal("Go defaults must be false")
	}
	if !tc.Beacon.IsEnabled() {
		t.Fatal("beacon scoring enabled by default")
	}
	p := PolicyConfig{}.WithDefaults()
	if p.MaxTempTTLSec != 86400 || p.ConfirmationTTLSec != 300 {
		t.Fatalf("policy defaults: %+v", p)
	}
}
