package integration_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// Final-verification regression tests for v0.3.0 (2a7c585 follow-ups).

type failTargetStore struct {
	store.Store
	target string
}

func (s *failTargetStore) UpsertBaseline(ctx context.Context, b store.BaselineRecord) (bool, error) {
	if b.Target == s.target {
		return false, errors.New("injected baseline failure for " + s.target)
	}
	return s.Store.UpsertBaseline(ctx, b)
}

func graceFlowTo(id, dst string, now time.Time) protocol.TelemetryEvent {
	ev := graceFlow(id, now)
	ev.Flow.DstIP = dst
	return ev
}

// TestFinalRepeatedReconcileIsolatesFailures: of two due buffered flows
// only #2 fails. #1 commits on the first pass and is never charged #2's
// failures; #2 is dropped after five of its own failures and the drop is
// surfaced (error + counter), never a silent nil.
func TestFinalRepeatedReconcileIsolatesFailures(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		cfg := enrichGateConfig()
		cfg.Limits.DNSReconcileGraceSec = 10
		c := correlator.New(&failTargetStore{Store: db, target: "203.0.113.81"}, cfg)
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		p := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Role: "ingest_only"}
		if _, err := c.ProcessBatch(ctx, p, auditBatch(t, "iso", 1, graceFlowTo("iso-1", "203.0.113.80", now), graceFlowTo("iso-2", "203.0.113.81", now))); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 5; i++ {
			err := c.ReconcilePending(ctx, now.Add(time.Minute))
			if err == nil || !strings.Contains(err.Error(), "injected baseline failure") {
				t.Fatalf("pass %d: err=%v, want #2's failure", i, err)
			}
			if bs := rawBaselines(t, db, "203.0.113.80"); len(bs) != 1 || bs[0].HitCount != 1 || bs[0].BytesOutTotal != 1200 {
				t.Fatalf("pass %d: healthy flow #1 baseline %+v (want committed once)", i, bs)
			}
			dropped := strings.Contains(err.Error(), "dropped buffered flow iso-2")
			if dropped != (i == 5) {
				t.Fatalf("pass %d: dropped=%v err=%v", i, dropped, err)
			}
		}
		if n := c.PendingDropped(); n != 1 {
			t.Fatalf("drop counter = %d, want 1", n)
		}
		if err := c.ReconcilePending(ctx, now.Add(2*time.Minute)); err != nil {
			t.Fatalf("buffer should be empty: %v", err)
		}
		if bs := rawBaselines(t, db, "203.0.113.80"); bs[0].HitCount != 1 {
			t.Fatalf("flow #1 finalized twice: %+v", bs)
		}
		if bs := rawBaselines(t, db, "203.0.113.81"); len(bs) != 0 {
			t.Fatalf("failing flow left baselines: %+v", bs)
		}
	})
}

type recordingExporter struct {
	mu  sync.Mutex
	got []correlator.ExportedAnomaly
}

func (r *recordingExporter) ExportAnomaly(_ context.Context, a correlator.ExportedAnomaly) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, a)
	return nil
}

// serializationFailStore injects one PostgreSQL 40001 at commit time.
type serializationFailStore struct {
	store.Store
	armed atomic.Bool
}

func (s *serializationFailStore) CommitIngestBatch(ctx context.Context, a, b string, n int64) error {
	if s.armed.CompareAndSwap(true, false) {
		return &pgconn.PgError{Code: "40001", Message: "injected serialization failure"}
	}
	return s.Store.CommitIngestBatch(ctx, a, b, n)
}

// TestFinalExportStagedUntilCommit: a batch attempt rolled back by a
// retryable 40001 (retried inside WithBatchTx on PostgreSQL, by the agent
// on SQLite) exports exactly one CrowdSec record, for the committed review.
func TestFinalExportStagedUntilCommit(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		s := &serializationFailStore{Store: db}
		c := correlator.New(s, enrichGateConfig())
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		x := &recordingExporter{}
		c.SetExporter(x)
		s.armed.Store(true)
		p := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Role: "ingest_only"}
		b := auditBatch(t, "export", 1, auditTLS("export-1", "192.0.2.43", "export.example.org", 45555))
		if _, err := c.ProcessBatch(ctx, p, b); err != nil {
			if db.Driver() == "postgres" {
				t.Fatalf("postgres should retry 40001 internally: %v", err)
			}
			if rep, err := c.ProcessBatch(ctx, p, b); err != nil || rep.Duplicate {
				t.Fatalf("agent retry: %+v %v", rep, err)
			}
		}
		revs := activeReviews(t, db, "net-e", "warn-c", "export.example.org")
		if len(revs) != 1 {
			t.Fatalf("reviews: %+v", revs)
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if len(x.got) != 1 || x.got[0].ReviewID != revs[0].ID {
			t.Fatalf("exports %+v, want exactly one for committed review %s", x.got, revs[0].ID)
		}
	})
}

// TestFinalPGConcurrentEligibleTransition: an eligible upsert racing an
// uncommitted exempt insert of the same key waits for it and then reports
// the exempt_only -> eligible transition (isNew=true) atomically.
func TestFinalPGConcurrentEligibleTransition(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		if db.Driver() != "postgres" {
			t.Skip("PostgreSQL row-lock race (SQLite serializes writers)")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c := correlator.New(db, enrichGateConfig())
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		rec := func(exempt bool) store.BaselineRecord {
			return store.BaselineRecord{NetworkID: "net-e", HostID: "warn-c", TargetType: "domain", Target: "race-exempt.example.org", L4Proto: "tcp", DstPort: 443,
				SignalSources: "l7", FirstSeen: now, LastSeen: now, HitCount: 1, BytesOutTotal: 10, ExemptOnly: exempt}
		}
		inserted := make(chan struct{})
		release := make(chan struct{})
		exemptDone := make(chan error, 1)
		go func() {
			exemptDone <- db.WithBatchTx(ctx, func(txCtx context.Context) error {
				isNew, err := db.UpsertBaseline(txCtx, rec(true))
				if err != nil {
					return err
				}
				if !isNew {
					return errors.New("exempt insert should be new")
				}
				close(inserted)
				<-release // hold the insert uncommitted
				return nil
			})
		}()
		<-inserted
		type res struct {
			isNew bool
			err   error
		}
		eligible := make(chan res, 1)
		go func() {
			isNew, err := db.UpsertBaseline(ctx, rec(false))
			eligible <- res{isNew, err}
		}()
		select {
		case r := <-eligible:
			t.Fatalf("eligible upsert did not wait for the uncommitted insert: %+v", r)
		case <-time.After(300 * time.Millisecond):
		}
		close(release)
		if err := <-exemptDone; err != nil {
			t.Fatal(err)
		}
		r := <-eligible
		if r.err != nil || !r.isNew {
			t.Fatalf("eligible upsert after exempt insert: isNew=%v err=%v (want transition reported as new)", r.isNew, r.err)
		}
		bs, err := db.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-e"}, Search: "race-exempt.example.org", Limit: 10})
		if err != nil || len(bs) != 1 || bs[0].ExemptOnly || bs[0].HitCount != 2 || bs[0].BytesOutTotal != 20 {
			t.Fatalf("baseline: %v %+v", err, bs)
		}
		// Further sightings are neither new nor re-flip anything.
		if isNew, err := db.UpsertBaseline(ctx, rec(false)); err != nil || isNew {
			t.Fatalf("third sighting isNew=%v err=%v", isNew, err)
		}
		if isNew, err := db.UpsertBaseline(ctx, rec(true)); err != nil || isNew {
			t.Fatalf("later exempt sighting isNew=%v err=%v", isNew, err)
		}
		bs, _ = db.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-e"}, Search: "race-exempt.example.org", Limit: 10})
		if bs[0].ExemptOnly || bs[0].HitCount != 4 {
			t.Fatalf("baseline after more sightings: %+v", bs)
		}
	})
}

// TestFinalCapAbove200: with max_active_reviews_per_host = 201 and 201
// active reviews, a repeat flow for the lowest-ranked (201st) existing key
// updates that review (occurrence 2) instead of overflowing.
func TestFinalCapAbove200(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		e.cfg.Limits.MaxActiveReviewsPerHost = 201
		target := "203.0.113.70"
		old := time.Now().UTC().Add(-time.Hour)
		mk := func(port, risk int) {
			if _, _, err := db.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-2", TargetType: "raw_ip", Target: target,
				L4Proto: "tcp", DstPort: port, TriggerReasons: []string{"raw_ip"}, Status: "needs_human", RiskScore: risk, EvidenceDigest: "d",
				EvidenceJSON: `{"seed":true}`, CreatedAt: old, UpdatedAt: old}); err != nil {
				t.Fatal(err)
			}
		}
		mk(8201, 1) // lowest risk, oldest: ranked last
		for port := 8001; port <= 8200; port++ {
			mk(port, 50)
		}
		e.send(t, e.flow("cap201", "192.0.2.23", target, "tcp", 41201, 8201))
		port := 8201
		items, err := db.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-p"}, HostID: "ws-2", Target: target, L4Proto: store.StrPtr("tcp"), DstPort: &port, ActiveOnly: true})
		if err != nil || len(items) != 1 || items[0].OccurrenceCount != 2 {
			t.Fatalf("201st key review: %v %+v (want occurrence 2)", err, items)
		}
		if ov := activeReviews(t, db, "net-p", "ws-2", "__cardinality_overflow__"); len(ov) != 0 {
			t.Fatalf("repeat flow for an existing review overflowed: %+v", ov)
		}
	})
}
