package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAlertVolumeDefaults(t *testing.T) {
	var tc TriageConfig
	if got := tc.DNSStaleAttribution(); got != 2*time.Hour {
		t.Fatalf("default dns_stale_attribution_sec = %v, want 2h", got)
	}
	if !tc.DemotesRawIP("mobile") || !tc.DemotesRawIP("workstation") {
		t.Fatal("mobile and workstation are demoted by default")
	}
	for _, r := range []string{"server", "infra", "iot", "container", "unknown", "vpn_client"} {
		if tc.DemotesRawIP(r) {
			t.Fatalf("role %s must not be demoted by default", r)
		}
	}
	if tc.RawIPDemoteUploadBytes() != 10<<20 {
		t.Fatalf("default upload threshold %d", tc.RawIPDemoteUploadBytes())
	}
	var n NotificationsConfig
	if n.ReviewRealert() != 24*time.Hour {
		t.Fatalf("default review_realert_sec = %v", n.ReviewRealert())
	}
}

func TestAlertVolumeYAML(t *testing.T) {
	for _, env := range []string{"EXITWARD_AGENT_TOKEN", "EXITWARD_MCP_READ_TOKEN", "EXITWARD_ADMIN_TOKEN", "EXITWARD_GW_TOKEN"} {
		t.Setenv(env, "test-token-value-0123456789")
	}
	base, err := os.ReadFile("../../configs/server.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The example sets every key explicitly; drop those lines so each case
	// states only what it overrides.
	var kept []string
	for _, l := range strings.Split(string(base), "\n") {
		k := strings.TrimSpace(l)
		if strings.HasPrefix(k, "review_realert_sec:") || strings.HasPrefix(k, "dns_stale_attribution_sec:") || strings.HasPrefix(k, "raw_ip_demote_") {
			continue
		}
		kept = append(kept, l)
	}
	stripped := strings.Join(kept, "\n")
	load := func(notif, triage string) (*ServerConfig, error) {
		s := stripped
		s = strings.Replace(s, "\nnotifications:\n", "\nnotifications:\n"+notif, 1)
		s = strings.Replace(s, "\ntriage:\n", "\ntriage:\n"+triage, 1)
		p := filepath.Join(t.TempDir(), "server.yaml")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadServerConfig(p)
	}
	def, err := load("", "")
	if err != nil {
		t.Fatal(err)
	}
	if def.Notifications.ReviewRealert() != 24*time.Hour || def.Triage.DNSStaleAttribution() != 2*time.Hour || !def.Triage.DemotesRawIP("mobile") {
		t.Fatalf("omitted keys must take the defaults: %+v", def.Triage)
	}
	ex, err := LoadServerConfig("../../configs/server.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Notifications.ReviewRealert() != 24*time.Hour || ex.Triage.DNSStaleAttribution() != 2*time.Hour || !ex.Triage.DemotesRawIP("workstation") || ex.Triage.RawIPDemoteUploadBytes() != 10<<20 {
		t.Fatal("the example must spell out the defaults")
	}
	cfg, err := load("  review_realert_sec: 0\n", "  dns_stale_attribution_sec: 0\n  raw_ip_demote_roles: []\n  raw_ip_demote_max_bytes_out: 1048576\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifications.ReviewRealert() != 0 || cfg.Triage.DNSStaleAttribution() != 0 || cfg.Triage.DemotesRawIP("mobile") || cfg.Triage.RawIPDemoteUploadBytes() != 1<<20 {
		t.Fatalf("explicit zero/empty values must disable: %+v %+v", cfg.Notifications.ReviewRealertSec, cfg.Triage)
	}
	if _, err := load("", "  raw_ip_demote_roles: [mobile, iot]\n"); err == nil || !strings.Contains(err.Error(), `unsupported role "iot"`) {
		t.Fatalf("iot must not be demotable: %v", err)
	}
}

func TestRawIPDemotePorts(t *testing.T) {
	var tc TriageConfig
	for _, c := range []struct {
		role, proto string
		port        int
		want        bool
	}{
		{"workstation", "tcp", 443, true}, {"workstation", "udp", 443, true}, {"workstation", "tcp", 993, true},
		{"workstation", "tcp", 4444, false}, {"workstation", "tcp", 8080, false}, {"workstation", "udp", 27036, false},
		{"mobile", "tcp", 5223, true}, {"mobile", "udp", 50123, true}, {"mobile", "tcp", 8883, false}, {"mobile", "tcp", 53, false},
		{"mobile", "udp", 53, false}, {"mobile", "udp", 853, false},
		{"container", "tcp", 443, true}, {"container", "tcp", 4444, false},
	} {
		if got := tc.RawIPDemotesPort(c.role, c.proto, c.port); got != c.want {
			t.Errorf("default RawIPDemotesPort(%s, %s/%d) = %v, want %v", c.role, c.proto, c.port, got, c.want)
		}
	}
	tc.RawIPDemotePorts = map[string][]string{"workstation": {"udp/53"}}
	if !tc.RawIPDemotesPort("workstation", "udp", 53) {
		t.Fatal("an explicit udp/53 entry demotes")
	}
	tc.RawIPDemotePorts = map[string][]string{"workstation": {"TCP/8443"}, "mobile": {}}
	if !tc.RawIPDemotesPort("workstation", "tcp", 8443) || tc.RawIPDemotesPort("workstation", "tcp", 443) || tc.RawIPDemotesPort("mobile", "udp", 443) {
		t.Fatal("configured ports replace the defaults per role")
	}
	cfg := &ServerConfig{Database: DatabaseConfig{Driver: "sqlite", DSN: "x.db"}}
	cfg.Triage.RawIPDemotePorts = map[string][]string{"workstation": {"tcp/4444x"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "raw_ip_demote_ports") {
		t.Fatalf("bad port entry must be rejected: %v", err)
	}
	cfg.Triage.RawIPDemotePorts = map[string][]string{"server": {"tcp/443"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "raw_ip_demote_ports") {
		t.Fatalf("server role must be rejected: %v", err)
	}
}
