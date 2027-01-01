package integration_test

// Daily digest gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN): review
// alerts below digest.immediate_min_severity are held and summarised once a
// day; critical ones and gateway health notices are sent at once. Exactly one
// digest per period across restarts and failed sends; no burst when first
// enabled; held alerts are recorded as held / digested, never sent or failed.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/store"
)

type hookSink struct {
	mu   sync.Mutex
	fail bool
	got  []map[string]any // accepted payloads
	hits int
}

func (h *hookSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hits++
	if h.fail {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	var m map[string]any
	_ = json.NewDecoder(r.Body).Decode(&m)
	h.got = append(h.got, m)
}

func (h *hookSink) take(kind string) []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out, rest []map[string]any
	for _, m := range h.got {
		if m["type"] == kind {
			out = append(out, m)
		} else {
			rest = append(rest, m)
		}
	}
	h.got = rest
	return out
}

func (h *hookSink) setFail(v bool) { h.mu.Lock(); h.fail = v; h.mu.Unlock() }

func TestAlertDigestGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runAlertDigestGate(t, st) })
	}
}

func runAlertDigestGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	sink := &hookSink{}
	srv := httptest.NewServer(sink)
	defer srv.Close()
	var ncfg config.NotificationsConfig
	e := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.Notifications.Webhooks = []config.WebhookConfig{{Name: "test", Enabled: true, URL: srv.URL}}
		c.Notifications.Digest = config.DigestConfig{Enabled: true, Time: "09:00", Timezone: "Asia/Tokyo", ConsoleURL: "https://egress.example/"}
		ncfg = c.Notifications
	})
	e.epoch = "ep-digest"
	d := notify.NewDispatcher(st, ncfg)
	run := func() {
		t.Helper()
		if _, err := d.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	digest := func(at time.Time) bool {
		t.Helper()
		sent, err := d.RunDigest(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return sent
	}

	// A high review alert (laptop raw IP on tcp/4444) is held; a critical
	// one (IoT plug to a new raw IP) and a gateway health notice go out at once.
	e.send(e.flow(e.at(0), "192.0.2.41", "198.51.100.70", 4444, 4000))
	e.send(e.flow(e.at(0), "192.0.2.43", "198.51.100.71", 443, 4000))
	if _, err := st.EnqueueAlert(ctx, store.AlertOutboxRecord{NetworkID: avNet, DedupKey: "agent_lost:" + avNet + ":gw-av:1", Severity: "high",
		Title: "[Exitward][HIGH] gateway lost", Body: "lost"}); err != nil {
		t.Fatal(err)
	}
	run()
	alerts := sink.take("alert")
	if len(alerts) != 2 {
		t.Fatalf("want the critical review alert and the gateway notice at once, got %d: %v", len(alerts), alerts)
	}
	for _, a := range alerts {
		if a["severity"] == "high" && a["review_item_id"] != "" {
			t.Fatalf("a high review alert must be held, got %v", a)
		}
	}
	if left, _ := st.ClaimPendingAlerts(ctx, 50, time.Now().Add(time.Hour), time.Second); len(left) != 0 {
		t.Fatalf("held alert must not stay pending: %+v", left)
	}

	now := time.Now().UTC()
	_, p0 := notify.DigestPeriodFor(ncfg.Digest, now)
	// First tick ever: anchor only, nothing sent (no burst when switched on).
	if digest(now) || len(sink.take("digest")) != 0 {
		t.Fatal("enabling the digest must not send at once")
	}
	if digest(now.Add(time.Minute)) {
		t.Fatal("same period: nothing to send")
	}

	// Next scheduled time: the internet is down. Retried with backoff.
	t1 := p0.Add(24*time.Hour + time.Second)
	sink.setFail(true)
	if digest(t1) {
		t.Fatal("failed send reported as sent")
	}
	hits := sink.hits
	if digest(t1.Add(10 * time.Second)); sink.hits != hits {
		t.Fatal("retry before its backoff")
	}
	if digest(t1.Add(20 * time.Second)); sink.hits != hits+1 {
		t.Fatal("retry after backoff expected")
	}
	// A claimed (in-flight) digest blocks the next period from merging it.
	claimAt := t1.Add(time.Hour)
	dg, err := st.ClaimAlertDigest(ctx, claimAt, time.Minute)
	if err != nil || dg == nil {
		t.Fatalf("claim: %+v %v", dg, err)
	}
	key2, p2 := notify.DigestPeriodFor(ncfg.Digest, t1.Add(24*time.Hour))
	if rec, err := st.OpenAlertDigest(ctx, store.DigestPeriod{Key: key2, End: p2, Now: claimAt.Add(time.Second)}); err != nil || rec != nil {
		t.Fatalf("must not open a new period while a digest is being sent: %+v %v", rec, err)
	}
	if err := st.MarkAlertDigestResult(ctx, dg.ID, false, "test", claimAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	// Still down the whole day; the next period merges the unsent digest:
	// one mail for both days when the internet is back, never two.
	t2 := t1.Add(24 * time.Hour)
	sink.setFail(false)
	if !digest(t2) {
		t.Fatal("merged digest must be sent")
	}
	got := sink.take("digest")
	if len(got) != 1 {
		t.Fatalf("want exactly one digest, got %d", len(got))
	}
	body, _ := got[0]["body"].(string)
	title, _ := got[0]["title"].(string)
	t.Logf("%s\n%s", title, body)
	for _, want := range []string{"Alerts held for this digest: 1 (1 high)", "laptop -> 198.51.100.70 tcp/4444",
		"Critical alerts already mailed in this period: 1", "plug -> 198.51.100.71", "Console: https://egress.example/"} {
		if !strings.Contains(body, want) {
			t.Errorf("digest lacks %q", want)
		}
	}
	if !strings.HasPrefix(title, "[Exitward] Daily digest ") {
		t.Fatalf("title %q", title)
	}

	// Restart (new dispatcher) and later ticks in the same period: nothing.
	d = notify.NewDispatcher(st, ncfg)
	if digest(t2.Add(time.Minute)) || digest(t2.Add(2*time.Hour)) || len(sink.take("digest")) != 0 {
		t.Fatal("exactly one digest per period")
	}
	// Next period: the digested alert is not repeated and nothing is new,
	// so no mail.
	if digest(t2.Add(24*time.Hour)) || len(sink.take("digest")) != 0 {
		t.Fatal("nothing to report must send no mail")
	}
	// Honest records: the held alert was never counted as sent on its own.
	stats, err := st.AlertDigestStats(ctx, p0.Add(-48*time.Hour), t2.Add(48*time.Hour), []string{"high", "critical"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range stats.Immediate {
		if a.Severity == "high" && a.ReviewItemID != "" {
			t.Fatalf("held alert recorded as sent: %+v", a)
		}
	}
	if len(stats.Immediate) != 1 || stats.OpenReviews < 2 {
		t.Fatalf("stats %+v", stats)
	}

	// Clock stepped forward a year and back: the digest row opened at the
	// false time must not stop digests until real time catches up.
	tFuture := t2.Add(365 * 24 * time.Hour)
	digest(tFuture)
	e.send(e.flow(e.at(time.Hour), "192.0.2.41", "198.51.100.73", 4444, 4000))
	run()
	if n := len(sink.take("alert")); n != 0 {
		t.Fatalf("high alert must be held, %d sent", n)
	}
	if !digest(t2.Add(48 * time.Hour)) {
		t.Fatal("after a clock step back, the next scheduled digest must be sent")
	}
	got = sink.take("digest")
	if len(got) != 1 || !strings.Contains(got[0]["body"].(string), "198.51.100.73") {
		t.Fatalf("digest after the clock step: %v", got)
	}

	// Findings below min_severity that never alerted are counted as
	// visible only in the Console.
	coStats := func() int {
		t.Helper()
		s, err := st.AlertDigestStats(ctx, e.at(-time.Hour), time.Now().UTC().Add(time.Hour), nil)
		if err != nil {
			t.Fatal(err)
		}
		return s.ConsoleOnly
	}
	before := coStats()
	e.send(e.flow(e.at(2*time.Hour), "192.0.2.40", "198.51.100.74", 443, 4000)) // phone, demoted to medium
	run()
	if got := coStats(); got != before+1 {
		t.Fatalf("medium finding: console-only %d -> %d, want +1", before, got)
	}
	e.send(e.flow(e.at(2*time.Hour), "192.0.2.41", "198.51.100.75", 4444, 4000)) // laptop, high: held alert
	run()
	if got := coStats(); got != before+1 {
		t.Fatalf("a finding that alerted is not console-only: %d -> %d", before, got)
	}

	// Digest off (the default): the same high alert is sent at once.
	var plain config.NotificationsConfig
	e2 := newAVEnv(t, st, func(c *config.ServerConfig) {
		c.Notifications.Webhooks = []config.WebhookConfig{{Name: "test", Enabled: true, URL: srv.URL}}
		plain = c.Notifications
	})
	e2.epoch = "ep-digest-off"
	e2.send(e2.flow(e2.at(0), "192.0.2.41", "198.51.100.72", 4444, 4000))
	if _, err := notify.NewDispatcher(st, plain).RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(sink.take("alert")); n != 1 {
		t.Fatalf("without the digest the high alert is mailed at once, got %d", n)
	}
}
