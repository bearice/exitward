package config

import (
	"strings"
	"testing"
)

// TestDigestHostRuleMatch: an alert is held only when every signal behind it
// is named by a rule for that exact host.
func TestDigestHostRuleMatch(t *testing.T) {
	n := NotificationsConfig{Digest: DigestConfig{Enabled: true, HostRules: []DigestHostRule{
		{Host: "eth-docker", SIDs: []int{3303749, 3317263}, Note: "peer lists"},
		{Host: "gina", RawIPPorts: []string{"udp/30303-30313", "udp/9000"}, Note: "eth discovery"},
	}}}
	for _, c := range []struct {
		name    string
		host    string
		reasons []string
		sid     int
		proto   string
		port    int
		want    bool
	}{
		{"listed SID on its host", "eth-docker", []string{"ids_alert"}, 3303749, "tcp", 30303, true},
		{"listed SID plus first_seen", "eth-docker", []string{"ids_alert", "first_seen"}, 3317263, "udp", 9000, true},
		{"unlisted SID", "eth-docker", []string{"ids_alert"}, 3300305, "tcp", 22, false},
		{"listed SID on another host", "gina", []string{"ids_alert"}, 3303749, "tcp", 30303, false},
		{"listed SID with ti_hit", "eth-docker", []string{"ids_alert", "ti_hit"}, 3303749, "tcp", 30303, false},
		{"listed SID with raw_ip and no raw_ip_ports", "eth-docker", []string{"ids_alert", "raw_ip"}, 3303749, "tcp", 30303, false},
		{"ids_alert without a SID", "eth-docker", []string{"ids_alert"}, 0, "tcp", 30303, false},
		{"gina raw IP udp in range", "gina", []string{"raw_ip"}, 0, "udp", 30311, true},
		{"gina raw IP udp single port", "gina", []string{"raw_ip", "first_seen"}, 0, "udp", 9000, true},
		{"gina raw IP tcp same port", "gina", []string{"raw_ip"}, 0, "tcp", 30303, false},
		{"gina raw IP udp/443 (Cloudflare)", "gina", []string{"raw_ip"}, 0, "udp", 443, false},
		{"gina raw IP tcp/443", "gina", []string{"raw_ip", "no_sni"}, 0, "tcp", 443, false},
		{"gina raw IP in range with an IDS hit", "gina", []string{"raw_ip", "ids_alert"}, 3303749, "udp", 30303, false},
		{"gina raw IP with beacon", "gina", []string{"raw_ip", "beacon_suspected"}, 0, "udp", 30303, false},
		{"gina raw IP with large_upload", "gina", []string{"raw_ip", "large_upload"}, 0, "udp", 30303, false},
		{"gina first_seen only (nothing named)", "gina", []string{"first_seen"}, 0, "udp", 30303, false},
		{"unknown host", "nas", []string{"raw_ip"}, 0, "udp", 30303, false},
	} {
		got := n.DigestHostRuleFor(c.host, c.reasons, c.sid, c.proto, c.port) != nil
		if got != c.want {
			t.Errorf("%s: held=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestHoldsReviewAlerts(t *testing.T) {
	n := NotificationsConfig{Digest: DigestConfig{Enabled: true}, SMTP: SMTPConfig{Enabled: true, Host: "mx", To: []string{"a@example.net"}}}
	if !n.HoldsReviewAlerts() {
		t.Fatal("digest on, a channel on, all categories: review alerts are held")
	}
	n.Categories = []string{AlertCategoryGatewayHealth}
	if n.HoldsReviewAlerts() {
		t.Fatal("review not in categories: nothing may be held (the alert is recorded as undelivered)")
	}
	n.Categories = nil
	n.Digest.Enabled = false
	if n.HoldsReviewAlerts() {
		t.Fatal("digest off")
	}
	n.Digest.Enabled = true
	n.SMTP.Enabled = false
	if n.HoldsReviewAlerts() {
		t.Fatal("no channel")
	}
}

func TestDigestHostRuleValidation(t *testing.T) {
	for _, c := range []struct {
		r    DigestHostRule
		want string
	}{
		{DigestHostRule{SIDs: []int{1}, Note: "x"}, "host is required"},
		{DigestHostRule{Host: "gina", SIDs: []int{1}}, "note is required"},
		{DigestHostRule{Host: "gina", Note: "x"}, "list sids, raw_ip_ports or both"},
		{DigestHostRule{Host: "gina", SIDs: []int{0}, Note: "x"}, "must be positive"},
		{DigestHostRule{Host: "gina", RawIPPorts: []string{"udp/*"}, Note: "x"}, "raw_ip_ports entry"},
		{DigestHostRule{Host: "gina", RawIPPorts: []string{"udp/9010-9000"}, Note: "x"}, "raw_ip_ports entry"},
		{DigestHostRule{Host: "gina", RawIPPorts: []string{"icmp/0"}, Note: "x"}, "raw_ip_ports entry"},
		{DigestHostRule{Host: "gina", RawIPPorts: []string{"udp/70000"}, Note: "x"}, "raw_ip_ports entry"},
		{DigestHostRule{Host: "gina", RawIPPorts: []string{"30303"}, Note: "x"}, "raw_ip_ports entry"},
	} {
		d := DigestConfig{HostRules: []DigestHostRule{c.r}}
		if err := d.validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: got %v, want %q", c.r, err, c.want)
		}
	}
	ok := DigestConfig{HostRules: []DigestHostRule{{Host: "gina", RawIPPorts: []string{"udp/30303-30313", "UDP/9000"}, SIDs: []int{3303749}, Note: "x"}}}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
}

// TestDigestHostRulesLoad: host_rules load from YAML, an unknown key in a
// rule fails the load, and the delivery mode names the hosts.
func TestDigestHostRulesLoad(t *testing.T) {
	base := exampleConfig(t)
	text := mustReplace(t, base, "  digest:\n    enabled: false\n", "  digest:\n    enabled: true\n")
	text = mustReplace(t, text, "  smtp:\n    enabled: false\n", "  smtp:\n    enabled: true\n")
	text = mustReplace(t, text, "    host_rules: []\n", `    host_rules:
      - {host: eth-docker, sids: [3303749, 3317263], note: "peer lists"}
      - {host: gina, raw_ip_ports: ["udp/30303-30313"], note: "eth discovery"}
`)
	c, err := loadText(t, text)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Notifications.Digest.HostRules) != 2 || c.Notifications.Digest.HostRules[1].RawIPPorts[0] != "udp/30303-30313" {
		t.Fatalf("rules %+v", c.Notifications.Digest.HostRules)
	}
	mode := c.Notifications.DeliveryMode()
	if !strings.Contains(mode, "digest host rules: 2, holding named signals of eth-docker, gina at any severity") {
		t.Fatalf("delivery mode %q", mode)
	}
	if _, err := loadText(t, mustReplace(t, text, "{host: eth-docker, sids:", "{host: eth-docker, sid:")); err == nil || !strings.Contains(err.Error(), "notifications.digest.host_rules[0].sid") {
		t.Fatalf("misspelled rule key: %v", err)
	}
	if _, err := loadText(t, mustReplace(t, text, `note: "eth discovery"`, `ports: ["udp/1"], note: "eth discovery"`)); err == nil || !strings.Contains(err.Error(), "host_rules[1].ports") {
		t.Fatalf("misplaced rule key: %v", err)
	}
}
