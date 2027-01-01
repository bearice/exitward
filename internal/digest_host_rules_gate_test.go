package integration_test

// Digest host rules gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// notifications.digest.host_rules hold the named signals of one host for the
// daily digest at any severity, including critical and protected hosts. Any
// other signal, the same SID on another host, and the host's raw IP on other
// ports stay immediate. The review is still raised and keeps its severity.

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/store"
)

func TestDigestHostRulesGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runDigestHostRulesGate(t, st) })
	}
}

var gateHostRules = []config.DigestHostRule{
	// pod (container): two P2P reputation SIDs go to the digest.
	{Host: "pod", SIDs: []int{2040001, 2040003}, Note: "node P2P peers on reputation lists"},
	// camera (protected IoT, raw IP is critical): UDP peer discovery ports.
	{Host: "camera", RawIPPorts: []string{"udp/30303-30313"}, Note: "discovery to peers"},
}

func runDigestHostRulesGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	sink := &hookSink{}
	hs := httptest.NewServer(sink)
	defer hs.Close()
	srv := hs.URL
	var ncfg config.NotificationsConfig
	e := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.Notifications.Webhooks = []config.WebhookConfig{{Name: "test", Enabled: true, URL: srv}}
		c.Notifications.Digest = config.DigestConfig{Enabled: true, Time: "09:00", Timezone: "Asia/Tokyo", HostRules: gateHostRules}
		ncfg = c.Notifications
	})
	e.epoch = "ep-dhr"
	d := notify.NewDispatcher(st, ncfg)

	// Held: a listed critical SID on pod, and the protected camera's raw IP
	// on a listed UDP port (critical by design).
	e.send(e.ids(e.at(0), "192.0.2.44", "203.0.113.60", 30303, 2040001, "critical"))
	e.send(e.udpFlow(e.at(0), "192.0.2.42", "203.0.113.61", 30305, 4000))
	// Immediate: an unlisted SID on pod, the listed SID on another host
	// (nas), the camera's raw IP on udp/443 and on tcp/30305.
	e.send(e.ids(e.at(time.Minute), "192.0.2.44", "203.0.113.62", 443, 2040002, "critical"))
	e.send(e.ids(e.at(time.Minute), "192.0.2.45", "203.0.113.63", 30303, 2040001, "critical"))
	e.send(e.udpFlow(e.at(time.Minute), "192.0.2.42", "203.0.113.64", 443, 4000))
	e.send(e.flow(e.at(time.Minute), "192.0.2.42", "203.0.113.65", 30305, 4000))

	// The reviews are raised and keep their severity.
	for _, c := range []struct{ host, target string }{{"pod", "203.0.113.60"}, {"camera", "203.0.113.61"}} {
		if r := e.review(c.host, c.target); r == nil {
			t.Fatalf("%s -> %s: review must still be raised", c.host, c.target)
		}
	}

	if _, err := d.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	alerts := sink.take("alert")
	if len(alerts) != 4 {
		t.Fatalf("want 4 immediate alerts, got %d: %v", len(alerts), alerts)
	}
	for _, a := range alerts {
		title, _ := a["title"].(string)
		if a["severity"] != "critical" {
			t.Errorf("immediate alert %q severity %v, want critical", title, a["severity"])
		}
		for _, held := range []string{"203.0.113.60", "203.0.113.61"} {
			if strings.Contains(title, held) {
				t.Fatalf("held alert was mailed at once: %q", title)
			}
		}
	}
	if left, _ := st.ClaimPendingAlerts(ctx, 50, time.Now().Add(time.Hour), time.Second); len(left) != 0 {
		t.Fatalf("held alerts must not be pending: %+v", left)
	}

	// Digest: first tick is the anchor; the next period lists both held
	// critical alerts.
	now := time.Now().UTC()
	_, p0 := notify.DigestPeriodFor(ncfg.Digest, now)
	if sent, err := d.RunDigest(ctx, now); err != nil || sent {
		t.Fatalf("anchor: %v %v", sent, err)
	}
	if sent, err := d.RunDigest(ctx, p0.Add(24*time.Hour+time.Second)); err != nil || !sent {
		t.Fatalf("digest not sent: %v %v", sent, err)
	}
	got := sink.take("digest")
	if len(got) != 1 {
		t.Fatalf("want one digest, got %d", len(got))
	}
	body, _ := got[0]["body"].(string)
	t.Logf("%s", body)
	for _, want := range []string{"Alerts held for this digest: 2 (2 critical)", "pod -> 203.0.113.60", "camera (protected) -> 203.0.113.61 udp/30305",
		"Critical alerts already mailed in this period: 4"} {
		if !strings.Contains(body, want) {
			t.Errorf("digest lacks %q", want)
		}
	}

	// With "review" not in categories nothing is held: the alert stays
	// pending and the dispatcher records it as undelivered, as before.
	e2 := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.Notifications.Webhooks = []config.WebhookConfig{{Name: "test", Enabled: true, URL: srv}}
		c.Notifications.Categories = []string{config.AlertCategoryGatewayHealth}
		c.Notifications.Digest = config.DigestConfig{Enabled: true, HostRules: gateHostRules}
	})
	e2.epoch = "ep-dhr2"
	e2.send(e2.ids(e2.at(0), "192.0.2.44", "203.0.113.70", 30303, 2040003, "critical"))
	if p := e2.drain(); len(p) != 1 || p[0].Severity != "critical" {
		t.Fatalf("categories without review: want the alert pending (not held), got %+v", p)
	}
}
