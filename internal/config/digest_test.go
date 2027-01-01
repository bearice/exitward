package config

import (
	"strings"
	"testing"
)

func TestDigestConfig(t *testing.T) {
	var n NotificationsConfig
	if n.HoldsForDigest("high") || n.HoldsForDigest("medium") {
		t.Fatal("digest is off by default: nothing is held")
	}
	n.Digest.Enabled = true
	if !n.HoldsForDigest("high") || !n.HoldsForDigest("medium") || n.HoldsForDigest("critical") {
		t.Fatal("default immediate_min_severity is critical")
	}
	n.Digest.ImmediateMinSeverity = "high"
	if n.HoldsForDigest("high") || !n.HoldsForDigest("medium") {
		t.Fatal("immediate_min_severity high")
	}
	if n.Digest.Items() != 15 || n.Digest.Location().String() != "UTC" {
		t.Fatal("defaults")
	}
	if h, m, err := n.Digest.ClockTime(); err != nil || h != 9 || m != 0 {
		t.Fatalf("default time %d:%d %v", h, m, err)
	}
	for _, c := range []struct {
		d    DigestConfig
		want string
	}{
		{DigestConfig{Time: "9am"}, "notifications.digest.time"},
		{DigestConfig{Time: "24:00"}, "notifications.digest.time"},
		{DigestConfig{Timezone: "Mars/Olympus"}, "notifications.digest.timezone"},
		{DigestConfig{ImmediateMinSeverity: "urgent"}, "immediate_min_severity"},
		{DigestConfig{ConsoleURL: "javascript:alert(1)"}, "console_url"},
		{DigestConfig{ConsoleURL: "https://x/\r\nBcc: y"}, "console_url"},
	} {
		if err := c.d.validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: got %v, want %s error", c.d, err, c.want)
		}
	}
	ok := DigestConfig{Enabled: true, Time: "09:00", Timezone: "Asia/Tokyo", ConsoleURL: "https://egress.apps.kuma.homes/"}
	if err := ok.validate(); err != nil || ok.Location().String() != "Asia/Tokyo" {
		t.Fatalf("valid config rejected: %v", err)
	}
}
