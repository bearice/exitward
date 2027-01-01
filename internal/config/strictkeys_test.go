package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exampleConfig(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../configs/server.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loadText(t *testing.T, text string) (*ServerConfig, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadServerConfig(p)
}

func mustReplace(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("example config no longer contains %q", old)
	}
	return strings.Replace(s, old, new, 1)
}

// TestUnknownKeysStrict: a misspelled or misplaced key under notifications
// or triage fails the load and names the key; elsewhere it is a warning.
func TestUnknownKeysStrict(t *testing.T) {
	base := exampleConfig(t)
	if c, err := loadText(t, base); err != nil || len(c.UnknownKeys) != 0 {
		t.Fatalf("example config must load cleanly: %v %v", err, c)
	}
	const digestOn = "  digest:\n    enabled: false\n"
	for _, c := range []struct {
		name, text, want string
	}{
		{"misspelled digest key", mustReplace(t, base, digestOn, "  digest:\n    enable: true\n"), "notifications.digest.enable"},
		{"misplaced digest under smtp", mustReplace(t, base, "  smtp:\n    enabled: false\n", "  smtp:\n    digest:\n      enabled: true\n    enabled: false\n"), "notifications.smtp.digest"},
		{"misspelled notifications key", mustReplace(t, base, "  min_severity: \"medium\"", "  min_severty: \"medium\""), "notifications.min_severty"},
		{"old category cap key", mustReplace(t, base, "  ids_noncritical_sids: []", "  ids_noncritical_categories: [\"Potential Corporate Privacy Violation\"]"), "triage.ids_noncritical_categories"},
		{"misspelled triage key", mustReplace(t, base, "  large_upload_bytes: 52428800", "  large_upload_byte: 52428800"), "triage.large_upload_byte"},
		{"unknown key in a triage list entry", mustReplace(t, base, "  ids_noncritical_sids: []", "  ids_noncritical_sids:\n    - sid: 3300053\n      role: [mobile]"), "triage.ids_noncritical_sids[0].role"},
		{"unknown key in triage.beacon", mustReplace(t, base, "    min_samples: 8 ", "    min_sample: 8 "), "triage.beacon.min_sample"},
	} {
		_, err := loadText(t, c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error naming %s", c.name, err, c.want)
		}
	}
	// Outside notifications and triage an unknown key is a warning.
	c, err := loadText(t, mustReplace(t, base, "listen_addr:", "listen_adress: \"x\"\nlisten_addr:"))
	if err != nil || len(c.UnknownKeys) != 1 || c.UnknownKeys[0].Path != "listen_adress" {
		t.Fatalf("top-level unknown key: want one warning, got %v %v", err, c)
	}
}

// TestProposedSaberSettingsLoad: the notifications and triage settings
// proposed for saber load, and the delivery mode says what will be mailed.
func TestProposedSaberSettingsLoad(t *testing.T) {
	base := exampleConfig(t)
	text := mustReplace(t, base, "  # categories: [\"gateway_health\"]\n", "  categories: [\"gateway_health\", \"review\"]\n")
	text = mustReplace(t, text, "  min_severity: \"medium\"", "  min_severity: \"high\"")
	text = mustReplace(t, text, "  digest:\n    enabled: false\n", "  digest:\n    enabled: true\n")
	text = mustReplace(t, text, "    timezone: \"UTC\"", "    timezone: \"Asia/Tokyo\"")
	text = mustReplace(t, text, "  smtp:\n    enabled: false\n", "  smtp:\n    enabled: true\n")
	text = mustReplace(t, text, "  ids_noncritical_sids: []", `  ids_noncritical_sids:
    - {sid: 3300053, note: "Apple connectivity check"}
    - {sid: 3300050, roles: [mobile], note: "plain HTTP from Android"}
    - {sid: 3301086, roles: [workstation], note: "Windows Schannel JA3"}`)
	text = mustReplace(t, text, `  raw_ip_critical_roles: ["server", "infra", "iot"]`, `  raw_ip_critical_roles: ["server", "infra"]`)
	c, err := loadText(t, text)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Triage.IDSSIDNonCritical(3300050, "mobile") || c.Triage.IDSSIDNonCritical(3300050, "server") ||
		!c.Triage.IDSSIDNonCritical(3300053, "iot") || c.Triage.IDSSIDNonCritical(3321420, "workstation") {
		t.Fatal("SID list roles")
	}
	mode := c.Notifications.DeliveryMode()
	for _, want := range []string{"gateway health: at once", "critical and above at once", "critical and above at once, high held for a daily digest at 09:00 Asia/Tokyo"} {
		if !strings.Contains(mode, want) {
			t.Errorf("delivery mode %q lacks %q", mode, want)
		}
	}
}

func TestIDSSIDRuleValidation(t *testing.T) {
	base := exampleConfig(t)
	for _, c := range []struct{ entry, want string }{
		{"    - {sid: 0}", "sid must be a positive integer"},
		{"    - {sid: 3300053}\n    - {sid: 3300053, roles: [mobile]}", "listed twice"},
		{"    - {sid: 3300053, roles: [phone]}", `unknown role "phone"`},
	} {
		_, err := loadText(t, mustReplace(t, base, "  ids_noncritical_sids: []", "  ids_noncritical_sids:\n"+c.entry))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %s", c.entry, err, c.want)
		}
	}
	_, err := loadText(t, mustReplace(t, base, `  raw_ip_high_ports: {iot: ["tcp/80", "tcp/443", "udp/80", "udp/443"]}`, `  raw_ip_high_ports: {iot: ["tcp/http"]}`))
	if err == nil || !strings.Contains(err.Error(), "raw_ip_high_ports.iot") {
		t.Errorf("bad raw_ip_high_ports entry: %v", err)
	}
}

func TestRawIPCriticalPorts(t *testing.T) {
	roles := []string{"server", "infra"}
	tc := TriageConfig{RawIPCriticalRoles: &roles}
	for _, c := range []struct {
		role, proto string
		port        int
		want        bool
	}{
		{"server", "tcp", 443, true},
		{"iot", "tcp", 443, false},
		{"iot", "udp", 80, false},
		{"iot", "tcp", 23, true},
		{"iot", "tcp", 6667, true},
		{"iot", "tcp", 3333, true},
		{"iot", "udp", 53, true},
		{"workstation", "tcp", 4444, false}, // not listed: high everywhere (demotion handles ports)
		{"mobile", "tcp", 8080, false},
	} {
		if got := tc.RawIPCritical(c.role, c.proto, c.port); got != c.want {
			t.Errorf("%s %s/%d: got %v want %v", c.role, c.proto, c.port, got, c.want)
		}
	}
	// Default roles keep iot critical on every port.
	if !(TriageConfig{}).RawIPCritical("iot", "tcp", 443) {
		t.Fatal("default raw_ip_critical_roles include iot")
	}
	// An empty map turns the port rule off.
	off := TriageConfig{RawIPCriticalRoles: &roles, RawIPHighPorts: map[string][]string{}}
	if off.RawIPCritical("iot", "tcp", 23) {
		t.Fatal("empty raw_ip_high_ports: iot is high on every port")
	}
}

func TestDeliveryMode(t *testing.T) {
	var n NotificationsConfig
	if !strings.HasPrefix(n.DeliveryMode(), "off:") {
		t.Fatal("no channel")
	}
	n.SMTP = SMTPConfig{Enabled: true, Host: "mx", To: []string{"a@b"}}
	n.MinSeverity = "high"
	if m := n.DeliveryMode(); !strings.Contains(m, "every alert at high and above mailed at once (no digest)") {
		t.Fatal(m)
	}
	n.Categories = []string{AlertCategoryGatewayHealth}
	if m := n.DeliveryMode(); !strings.Contains(m, "review alerts: not delivered") {
		t.Fatal(m)
	}
	n.Categories = nil
	n.Digest = DigestConfig{Enabled: true, ImmediateMinSeverity: "high"}
	if m := n.DeliveryMode(); !strings.Contains(m, "holds nothing") {
		t.Fatal(m)
	}
}
