package integration_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	crowdseclapi "github.com/bearice/exitward/internal/adapters/crowdsec_lapi"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

type failingDeltaStore struct {
	store.Store
	fail bool
}

func (s *failingDeltaStore) ApplyExternalDecisionDelta(ctx context.Context, a, b string, u []store.ExternalDecisionRecord, d []string, f bool, g int64, n time.Time) error {
	if s.fail {
		return errors.New("injected delta failure")
	}
	return s.Store.ApplyExternalDecisionDelta(ctx, a, b, u, d, f, g, n)
}

// TestAuditM1LAPIResyncAfterLostDelta: one failed apply (or malformed /
// ambiguous response) forces the very next poll to be a startup=true full
// resync; existing rows survive until a valid snapshot commits; invalid
// envelopes never replace state; resync_interval_sec forces reconciliation.
func TestAuditM1LAPIResyncAfterLostDelta(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		s := &failingDeltaStore{Store: db}
		var mu sync.Mutex
		var modes []string
		body := ""
		ban := `{"new":[{"id":1,"scope":"Ip","value":"198.51.100.9","duration":"1h","type":"ban"}],"deleted":null}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			modes = append(modes, r.URL.Query().Get("startup"))
			if body != "" {
				fmt.Fprint(w, body)
				return
			}
			if r.URL.Query().Get("startup") == "true" || len(modes) == 2 {
				fmt.Fprint(w, ban)
			} else {
				fmt.Fprint(w, `{"new":null,"deleted":null}`)
			}
		}))
		defer srv.Close()
		clock := time.Now().UTC()
		poll, err := crowdseclapi.New(config.CrowdSecLAPIConfig{URL: srv.URL, NetworkID: "net-p", APIKey: "fixture", ResyncIntervalSec: 600}, s)
		if err != nil {
			t.Fatal(err)
		}
		poll.SetClock(func() time.Time { return clock })
		matches := func() int {
			items, err := db.MatchExternalDecisions(ctx, "net-p", "198.51.100.9", "", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return len(items)
		}
		// 1 full (empty, nothing active) -> 2 delta with the ban whose apply fails -> 3 must be full.
		for i := 0; i < 3; i++ {
			s.fail = i == 1
			if err := poll.PollOnce(ctx); (err != nil) != s.fail {
				t.Fatalf("poll %d: %v", i, err)
			}
		}
		mu.Lock()
		got := fmt.Sprint(modes)
		mu.Unlock()
		if got != "[true false true]" || matches() != 1 {
			t.Fatalf("modes %s matches %d", got, matches())
		}
		if poll.Stats().LastError != "" {
			t.Fatalf("last error not cleared by successful resync: %q", poll.Stats().LastError)
		}

		// Invalid envelopes are rejected and never wipe the mirror.
		for _, bad := range []string{`null`, `{}`, `{"foo":1}`, `{"new":{},"deleted":null}`, `[]`, `{"new":null}`} {
			mu.Lock()
			body = bad
			mu.Unlock()
			if err := poll.PollOnce(ctx); err == nil {
				t.Fatalf("envelope %s accepted", bad)
			}
			if matches() != 1 {
				t.Fatalf("envelope %s wiped active decisions", bad)
			}
		}
		// Recovery after a bad body is a full snapshot.
		mu.Lock()
		body, modes = ban, nil
		mu.Unlock()
		if err := poll.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
		// Periodic reconciliation.
		mu.Lock()
		body = `{"new":null,"deleted":null}`
		mu.Unlock()
		if err := poll.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(11 * time.Minute)
		if err := poll.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		got = fmt.Sprint(modes)
		mu.Unlock()
		if got != "[true false true]" {
			t.Fatalf("recovery/periodic modes %s", got)
		}
		if matches() != 0 {
			t.Fatal("periodic full resync with an empty snapshot must drop stale rows")
		}
	})
}
