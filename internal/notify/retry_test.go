package notify

import (
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

func TestNextRetrySchedule(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(key string, attempts int, age time.Duration, partial bool) *time.Time {
		return NextRetry(store.AlertOutboxRecord{DedupKey: key, Attempts: attempts, CreatedAt: now.Add(-age)}, partial, now)
	}

	// Ordinary alerts: unchanged, 15 s doubling, given up after 5 retries.
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute}
	for i, w := range want {
		if got := at("review:x", i, 0, false); got == nil || got.Sub(now) != w {
			t.Fatalf("ordinary attempt %d: %v, want +%s", i, got, w)
		}
	}
	if got := at("review:x", 5, 0, false); got != nil {
		t.Fatalf("ordinary alert retried after 5 retries: %v", got)
	}

	// Liveness notices: same start, capped at 5 minutes, until 72 h old.
	for _, key := range []string{"agent_lost:net-a:gw-a:123", "agent_recovered:net-a:gw-a:123"} {
		wantL := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
		for i, w := range wantL {
			if got := at(key, i, time.Hour, false); got == nil || got.Sub(now) != w {
				t.Fatalf("%s attempt %d: %v, want +%s", key, i, got, w)
			}
		}
		if got := at(key, 800, LivenessRetryFor-time.Minute, false); got == nil || got.Sub(now) != LivenessMaxBackoff {
			t.Fatalf("%s near the deadline: %v", key, got)
		}
		if got := at(key, 800, LivenessRetryFor, false); got != nil {
			t.Fatalf("%s retried after %s: %v", key, LivenessRetryFor, got)
		}
		// Accepted by some channel: back to the ordinary limit.
		if got := at(key, 2, time.Minute, true); got == nil || got.Sub(now) != time.Minute {
			t.Fatalf("%s partial early retry: %v", key, got)
		}
		if got := at(key, 5, time.Minute, true); got != nil {
			t.Fatalf("%s partial retried past the ordinary limit: %v", key, got)
		}
	}
}

func TestLivenessKeyPrefixes(t *testing.T) {
	got := LivenessKeyPrefixes(store.AlertOutboxRecord{DedupKey: "agent_recovered:net:a:gw:1:1700000000000000"})
	if len(got) != 2 || got[0] != "agent_lost:net:a:gw:1:" || got[1] != "agent_recovered:net:a:gw:1:" {
		t.Fatalf("prefixes: %q", got)
	}
	for _, k := range []string{"review:x", "agent_health:net:gw:1", "agent_lost:", "agent_lost:nocolon"} {
		if LivenessKeyPrefixes(store.AlertOutboxRecord{DedupKey: k}) != nil || IsLivenessAlert(store.AlertOutboxRecord{DedupKey: k}) {
			t.Fatalf("%q treated as a liveness notice", k)
		}
	}
}

func TestCategory(t *testing.T) {
	cases := []struct {
		a    store.AlertOutboxRecord
		want string
	}{
		{store.AlertOutboxRecord{DedupKey: "agent_lost:net:gw:1"}, "gateway_health"},
		{store.AlertOutboxRecord{DedupKey: "agent_recovered:net:gw:1"}, "gateway_health"},
		{store.AlertOutboxRecord{DedupKey: "agent_health:net:gw:dnstap:error:1"}, "gateway_health"},
		{store.AlertOutboxRecord{DedupKey: "net:host:1.2.3.4:tcp:443:new_destination:1", ReviewItemID: "r1"}, "review"},
		// A network named like a prefix cannot make a review look like health.
		{store.AlertOutboxRecord{DedupKey: "agent_lost:host:1.2.3.4:tcp:443:x:1", ReviewItemID: "r1"}, "review"},
		{store.AlertOutboxRecord{DedupKey: "something-else"}, "other"},
	}
	for _, c := range cases {
		if got := Category(c.a); got != c.want {
			t.Fatalf("Category(%+v) = %q, want %q", c.a, got, c.want)
		}
	}
	if IsLivenessAlert(store.AlertOutboxRecord{DedupKey: "agent_lost:host:x:1", ReviewItemID: "r1"}) {
		t.Fatal("review alert treated as a liveness notice")
	}
}
