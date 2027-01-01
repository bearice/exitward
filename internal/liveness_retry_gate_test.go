package integration_test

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

// TestLivenessNoticeRetryGate covers long retries of gateway liveness
// notices on every store: a lost notice outlasts a long internet outage
// (across dispatcher restarts) while an ordinary alert still stops after
// about 8 minutes; the 72-hour limit; notices about one gateway are
// delivered in order; a retrying notice holds up neither other alerts nor
// other gateways; partial delivery falls back to the ordinary limit; and
// retention never prunes a pending notice.
func TestLivenessNoticeRetryGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runLivenessNoticeRetryGate(t, st) })
	}
}

type fakeHook struct {
	mu        sync.Mutex
	down      bool
	delivered []string
}

func (f *fakeHook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var p map[string]any
	_ = json.NewDecoder(r.Body).Decode(&p)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	s, _ := p["title"].(string)
	f.delivered = append(f.delivered, s)
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeHook) setDown(v bool) { f.mu.Lock(); f.down = v; f.mu.Unlock() }

func (f *fakeHook) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.delivered
	f.delivered = nil
	return out
}

func runLivenessNoticeRetryGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	hook := &fakeHook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	newDispatcher := func(urls ...string) *notify.Dispatcher {
		var whs []config.WebhookConfig
		for i, u := range urls {
			whs = append(whs, config.WebhookConfig{Name: "fake" + string(rune('a'+i)), Enabled: true, URL: u})
		}
		return notify.NewDispatcher(st, config.NotificationsConfig{MinSeverity: "info", Webhooks: whs})
	}
	run := func(d *notify.Dispatcher) {
		t.Helper()
		if _, err := d.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	enqueue := func(key, title string, createdAt time.Time) {
		t.Helper()
		ok, err := st.EnqueueAlert(ctx, store.AlertOutboxRecord{NetworkID: "net-r", DedupKey: key, Severity: "high",
			Title: title, Body: "b", CreatedAt: createdAt, NextAttempt: time.Now().UTC().Add(time.Hour)})
		if err != nil || !ok {
			t.Fatalf("enqueue %s: %v %v", key, ok, err)
		}
	}
	// Time is simulated by moving next_attempt: pendingRows returns every
	// pending row and leaves them all not due; due makes the given ones
	// due now.
	pendingRows := func() map[string]store.AlertOutboxRecord {
		t.Helper()
		got, err := st.ClaimPendingAlerts(ctx, 100, time.Now().UTC().Add(365*24*time.Hour), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]store.AlertOutboxRecord{}
		for _, a := range got {
			if err := st.DeferAlert(ctx, a.ID, time.Now().UTC().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			out[a.DedupKey] = a
		}
		return out
	}
	due := func(keys ...string) {
		t.Helper()
		rows := pendingRows()
		for _, k := range keys {
			a, ok := rows[k]
			if !ok {
				t.Fatalf("%s is not pending", k)
			}
			if err := st.DeferAlert(ctx, a.ID, time.Now().UTC().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
		}
	}
	pending := func(key string) bool {
		t.Helper()
		_, ok := pendingRows()[key]
		return ok
	}

	// 1. The internet stays down for hours: the lost notice keeps retrying
	// past the ordinary limit, across dispatcher (server) restarts, with
	// the backoff capped at 5 minutes; an ordinary alert queued at the same
	// time stops after 6 attempts, as before. When the link returns the
	// lost notice is delivered once.
	lostKey := "agent_lost:net-r:gw-1:1"
	ordKey := "review:net-r:ordinary-1"
	created := time.Now().UTC().Add(-10 * time.Hour)
	enqueue(lostKey, "LOST gw-1", created)
	enqueue(ordKey, "ORDINARY 1", created.Add(time.Second))
	hook.setDown(true)
	for i := 0; i < 12; i++ {
		if pending(ordKey) {
			due(lostKey, ordKey)
		} else {
			due(lostKey)
		}
		run(newDispatcher(srv.URL)) // fresh each time: nothing is held in memory
		a := pendingRows()[lostKey]
		if a.Attempts != i+1 || !strings.Contains(a.LastError, "HTTP 502") {
			t.Fatalf("lost notice after attempt %d: %+v", i+1, a)
		}
	}
	if pending(ordKey) {
		t.Fatalf("ordinary alert still retried after 6 attempts")
	}
	if got := hook.take(); len(got) != 0 {
		t.Fatalf("delivered while down: %q", got)
	}
	// Backoff cap: after 12 attempts the next retry is at most 5 minutes out.
	due(lostKey)
	before := time.Now().UTC()
	run(newDispatcher(srv.URL))
	after := time.Now().UTC()
	got, err := st.ClaimPendingAlerts(ctx, 100, after.Add(notify.LivenessMaxBackoff+time.Second), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].DedupKey != lostKey {
		t.Fatalf("retry not within %s: %+v", notify.LivenessMaxBackoff, got)
	}
	if early, _ := st.ClaimPendingAlerts(ctx, 100, before.Add(notify.LivenessMaxBackoff-time.Second), time.Second); len(early) != 0 {
		t.Fatalf("retry earlier than the capped backoff: %+v", early)
	}
	// Retention, however far ahead, never prunes a pending notice.
	if _, err := st.PruneRetention(ctx, config.RetentionConfig{}, time.Hour, time.Now().UTC().Add(400*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !pending(lostKey) {
		t.Fatalf("retention pruned a pending notice")
	}
	hook.setDown(false)
	due(lostKey)
	run(newDispatcher(srv.URL))
	if got := hook.take(); len(got) != 1 || got[0] != "LOST gw-1" {
		t.Fatalf("lost notice after the link returned: %q", got)
	}
	if pending(lostKey) {
		t.Fatalf("delivered notice still pending")
	}

	// 2. The 72-hour limit: a notice that old is given up on its next failure.
	oldKey := "agent_recovered:net-r:gw-old:1"
	enqueue(oldKey, "RESOLVED gw-old", time.Now().UTC().Add(-notify.LivenessRetryFor-time.Minute))
	hook.setDown(true)
	due(oldKey)
	run(newDispatcher(srv.URL))
	if pending(oldKey) {
		t.Fatalf("notice older than %s still retried", notify.LivenessRetryFor)
	}

	// 3. Order per gateway: a recovery notice for outage 1 is still waiting
	// to retry when gw-2 is lost again. Lost #2 is due first but is held
	// until the recovery is delivered; gw-3's notice and an ordinary alert
	// are not held up meanwhile.
	t0 := time.Now().UTC()
	rec1 := "agent_recovered:net-r:gw-2:1"
	lost2 := "agent_lost:net-r:gw-2:2"
	other := "agent_lost:net-r:gw-3:1"
	ord2 := "review:net-r:ordinary-2"
	enqueue(rec1, "RESOLVED gw-2 #1", t0.Add(-3*time.Second))
	due(rec1)
	run(newDispatcher(srv.URL)) // fails: internet still down
	hook.setDown(false)
	enqueue(lost2, "LOST gw-2 #2", t0.Add(-2*time.Second))
	enqueue(other, "LOST gw-3", t0.Add(-time.Second))
	enqueue(ord2, "ORDINARY 2", t0)
	// rec1 is not due yet (its retry is in the future); the others are.
	due(lost2, other, ord2)
	run(newDispatcher(srv.URL))
	if got := hook.take(); len(got) != 2 || got[0] != "LOST gw-3" || got[1] != "ORDINARY 2" {
		t.Fatalf("while gw-2's recovery waits: %q", got)
	}
	if !pending(lost2) {
		t.Fatalf("lost #2 not held for the earlier recovery")
	}
	// The held notice was put back without counting an attempt.
	if a := pendingRows()[lost2]; a.Attempts != 0 || a.LastError != "" {
		t.Fatalf("held notice counted as a failure: %+v", a)
	}
	due(rec1, lost2)
	run(newDispatcher(srv.URL))
	if got := hook.take(); len(got) != 2 || got[0] != "RESOLVED gw-2 #1" || got[1] != "LOST gw-2 #2" {
		t.Fatalf("gw-2 notices out of order: %q", got)
	}

	// 4. Partial delivery: one channel accepts, another keeps failing. The
	// outage has been reported, so the notice falls back to the ordinary
	// limit instead of repeating on the good channel for 72 hours.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer bad.Close()
	partKey := "agent_lost:net-r:gw-4:1"
	enqueue(partKey, "LOST gw-4", time.Now().UTC())
	attempts := 0
	for ; attempts < 20 && (attempts == 0 || pending(partKey)); attempts++ {
		due(partKey)
		run(newDispatcher(srv.URL, bad.URL))
	}
	if attempts != notify.DefaultRetries+1 {
		t.Fatalf("partially delivered notice made %d attempts, want %d", attempts, notify.DefaultRetries+1)
	}
	if got := hook.take(); len(got) != attempts {
		t.Fatalf("good channel got %d copies over %d attempts", len(got), attempts)
	}
}
