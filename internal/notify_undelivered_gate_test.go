package integration_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/store"
)

// TestNotifyUndeliveredGate covers notifications.categories and honest
// records on every store: without a channel nothing is recorded as sent and
// nothing is sent once a channel is enabled later; stale rows (e.g. written
// before this change or while no dispatcher ran) are not sent in a burst;
// a gateway_health filter delivers lost/recovered/adapter health but not
// review alerts; undelivered rows are pruned after a day, not kept.
func TestNotifyUndeliveredGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runNotifyUndeliveredGate(t, st) })
	}
}

func runNotifyUndeliveredGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	hook := &fakeHook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	dispatcher := func(withChannel bool, categories ...string) *notify.Dispatcher {
		cfg := config.NotificationsConfig{MinSeverity: "medium", Categories: categories,
			// A configured but disabled channel counts as no channel.
			SMTP: config.SMTPConfig{Enabled: false, Host: "lynx.home.arpa", Port: 25, To: []string{"owner@example.invalid"}}}
		if withChannel {
			cfg.Webhooks = []config.WebhookConfig{{Name: "fake", Enabled: true, URL: srv.URL}}
		}
		return notify.NewDispatcher(st, cfg)
	}
	run := func(d *notify.Dispatcher) int {
		t.Helper()
		n, err := d.RunOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	seq := 0
	enqueue := func(key, review, title string, created time.Time) {
		t.Helper()
		seq++
		ok, err := st.EnqueueAlert(ctx, store.AlertOutboxRecord{NetworkID: "net-u", ReviewItemID: review, DedupKey: key,
			Severity: "high", Title: title, Body: "b", CreatedAt: created, NextAttempt: time.Now().UTC()})
		if err != nil || !ok {
			t.Fatalf("enqueue %s: %v %v", key, ok, err)
		}
	}
	pendingCount := func() int {
		t.Helper()
		got, err := st.ClaimPendingAlerts(ctx, 100, time.Now().UTC().Add(365*24*time.Hour), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range got {
			if err := st.DeferAlert(ctx, a.ID, time.Now().UTC().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		return len(got)
	}
	// pruneUndelivered returns how many rows retention removes a day and a
	// bit from now: only undelivered rows are that short-lived (sent and
	// failed-after-attempts rows are kept 30 days).
	pruneUndelivered := func() int64 {
		t.Helper()
		stats, err := st.PruneRetention(ctx, config.RetentionConfig{}, time.Hour, time.Now().UTC().Add(25*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return stats.AlertsDeleted
	}
	now := time.Now().UTC()

	// 1. No channel enabled: review and liveness alerts are recorded as
	// undelivered (not sent, not retried). Enabling a channel later sends
	// none of them.
	enqueue("net-u:h1:1.2.3.4:tcp:443:new_destination:1", "rev-1", "REVIEW 1", now)
	enqueue("agent_lost:net-u:gw-1:1", "", "LOST gw-1", now)
	if n := run(dispatcher(false)); n != 0 {
		t.Fatalf("reported %d sent without a channel", n)
	}
	if n := pendingCount(); n != 0 {
		t.Fatalf("%d rows still pending without a channel", n)
	}
	run(dispatcher(true))
	if got := hook.take(); len(got) != 0 {
		t.Fatalf("burst after enabling a channel: %q", got)
	}
	if n := pruneUndelivered(); n != 2 {
		t.Fatalf("undelivered rows pruned after a day: %d, want 2 (recorded as sent?)", n)
	}

	// 2. Rows that are already old when a dispatcher with a channel first
	// sees them (written before this change, or while the server was
	// down): ordinary alerts are not sent; a liveness notice within its
	// 72 hours still is.
	enqueue("net-u:h1:1.2.3.4:tcp:443:new_destination:2", "rev-2", "REVIEW old", now.Add(-2*time.Hour))
	enqueue("agent_health:net-u:gw-1:dnstap:error:2", "", "HEALTH old", now.Add(-2*time.Hour))
	enqueue("agent_lost:net-u:gw-2:1", "", "LOST gw-2 old", now.Add(-2*time.Hour))
	enqueue("net-u:h1:1.2.3.4:tcp:443:new_destination:3", "rev-3", "REVIEW fresh", now)
	run(dispatcher(true))
	if got := hook.take(); len(got) != 2 || got[0] != "LOST gw-2 old" || got[1] != "REVIEW fresh" {
		t.Fatalf("after stale rows: %q", got)
	}
	if n := pruneUndelivered(); n != 2 {
		t.Fatalf("stale rows recorded as undelivered: %d, want 2", n)
	}

	// 3. notifications.categories: [gateway_health]: lost, recovered and
	// adapter health are delivered; the review alert is not, and is not
	// recorded as sent.
	enqueue("net-u:h1:1.2.3.4:tcp:443:new_destination:4", "rev-4", "REVIEW filtered", now)
	enqueue("agent_lost:net-u:gw-3:1", "", "LOST gw-3", now)
	enqueue("agent_recovered:net-u:gw-3:1", "", "RESOLVED gw-3", now.Add(time.Millisecond))
	enqueue("agent_health:net-u:gw-3:dnstap:error:4", "", "HEALTH gw-3", now.Add(2*time.Millisecond))
	if n := run(dispatcher(true, config.AlertCategoryGatewayHealth)); n != 3 {
		t.Fatalf("sent %d, want 3", n)
	}
	if got := hook.take(); len(got) != 3 || got[0] != "LOST gw-3" || got[1] != "RESOLVED gw-3" || got[2] != "HEALTH gw-3" {
		t.Fatalf("health-only delivery: %q", got)
	}
	if n := pendingCount(); n != 0 {
		t.Fatalf("%d rows still pending", n)
	}
	if n := pruneUndelivered(); n != 1 {
		t.Fatalf("filtered review recorded as undelivered: %d, want 1", n)
	}
	// Dropping the filter later does not bring it back.
	run(dispatcher(true))
	if got := hook.take(); len(got) != 0 {
		t.Fatalf("filtered alert sent later: %q", got)
	}
}
