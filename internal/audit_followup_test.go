package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// Follow-up regression tests for the v0.3.0 re-review (d556691).

func graceFlow(id string, now time.Time) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: id, SensorInstanceID: "s", SensorRunID: "r", SensorFlowID: id, ObservedAt: now,
		Flow: &protocol.FlowSummary{SrcIP: "192.0.2.43", SrcPort: 41000, DstIP: "203.0.113.60", DstPort: 8443, L4Proto: "tcp",
			BytesOut: 1200, BytesIn: 900, DurationSec: 5, StartedAt: now, EndedAt: now, State: "closed"}}
}

func rawBaselines(t *testing.T, db store.Store, target string) []store.BaselineRecord {
	t.Helper()
	bs, err := db.ListBaselines(context.Background(), store.BaselineQuery{NetworkIDs: []string{"net-e"}, Search: target, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func activeReviews(t *testing.T, db store.Store, network, host, target string) []store.ReviewItemRecord {
	t.Helper()
	items, err := db.ListReviewItems(context.Background(), store.ReviewQuery{NetworkIDs: []string{network}, HostID: host, Target: target, ActiveOnly: true, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return items
}

// TestFollowupH4GraceRetryNoDoubleCount: a flow buffered for late DNS by a
// batch that then rolls back is discarded with the transaction, so the
// retried batch buffers it exactly once: 1 hit, 1,200 bytes, 1 occurrence.
func TestFollowupH4GraceRetryNoDoubleCount(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		cfg := enrichGateConfig()
		cfg.Limits.DNSReconcileGraceSec = 10
		s := &commitFailStore{Store: db, fail: true}
		c := correlator.New(s, cfg)
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		p := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Role: "ingest_only"}
		b := auditBatch(t, "grace", 1, graceFlow("grace-1", now))
		if _, err := c.ProcessBatch(ctx, p, b); err == nil {
			t.Fatal("expected injected failure")
		}
		s.fail = false
		if rep, err := c.ProcessBatch(ctx, p, b); err != nil || rep.Processed != 1 {
			t.Fatalf("retry: %+v %v", rep, err)
		}
		if bs := rawBaselines(t, db, "203.0.113.60"); len(bs) != 0 {
			t.Fatalf("flow should still be buffered: %+v", bs)
		}
		if err := c.ReconcilePending(ctx, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		bs := rawBaselines(t, db, "203.0.113.60")
		if len(bs) != 1 || bs[0].HitCount != 1 || bs[0].BytesOutTotal != 1200 {
			t.Fatalf("baseline after retry+reconcile: %+v (want 1 hit, 1200 bytes)", bs)
		}
		revs := activeReviews(t, db, "net-e", "warn-c", "203.0.113.60")
		if len(revs) != 1 || revs[0].OccurrenceCount != 1 {
			t.Fatalf("reviews: %+v (want 1 review, 1 occurrence)", revs)
		}
		// Nothing is left to reconcile a second time.
		if err := c.ReconcilePending(ctx, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if bs := rawBaselines(t, db, "203.0.113.60"); bs[0].HitCount != 1 {
			t.Fatalf("reconciled twice: %+v", bs)
		}
	})
}

type failBaselineStore struct {
	store.Store
	fail atomic.Bool
}

func (s *failBaselineStore) UpsertBaseline(ctx context.Context, b store.BaselineRecord) (bool, error) {
	if s.fail.Load() {
		return false, errors.New("injected baseline failure")
	}
	return s.Store.UpsertBaseline(ctx, b)
}

// TestFollowupH4ReconcileRollbackPropagates: a failure inside the reconcile
// transaction is returned (never swallowed), rolls back every effect, and
// keeps the due flow buffered so the next pass finalizes it exactly once.
func TestFollowupH4ReconcileRollbackPropagates(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		cfg := enrichGateConfig()
		cfg.Limits.DNSReconcileGraceSec = 10
		s := &failBaselineStore{Store: db}
		c := correlator.New(s, cfg)
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		p := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Role: "ingest_only"}
		if _, err := c.ProcessBatch(ctx, p, auditBatch(t, "rec", 1, graceFlow("rec-1", now))); err != nil {
			t.Fatal(err)
		}
		s.fail.Store(true)
		for i := 0; i < 2; i++ {
			if err := c.ReconcilePending(ctx, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "injected baseline failure") {
				t.Fatalf("attempt %d: reconcile error = %v, want propagated failure", i, err)
			}
			if bs := rawBaselines(t, db, "203.0.113.60"); len(bs) != 0 {
				t.Fatalf("rolled-back reconcile left baselines: %+v", bs)
			}
		}
		s.fail.Store(false)
		if err := c.ReconcilePending(ctx, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		bs := rawBaselines(t, db, "203.0.113.60")
		if len(bs) != 1 || bs[0].HitCount != 1 || bs[0].BytesOutTotal != 1200 {
			t.Fatalf("baseline after recovered reconcile: %+v", bs)
		}
		if err := c.ReconcilePending(ctx, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if bs := rawBaselines(t, db, "203.0.113.60"); bs[0].HitCount != 1 {
			t.Fatalf("flow finalized twice: %+v", bs)
		}
	})
}

// TestFollowupH4CrossOrderBatchesRetry: two batches upserting baselines
// (A, B) and (B, A) meet at a barrier inside their transactions. On
// PostgreSQL this deadlocks (40P01); the outermost WithBatchTx retries the
// loser and both succeed with exact counts (no lost or doubled effects).
func TestFollowupH4CrossOrderBatchesRetry(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		c := correlator.New(db, enrichGateConfig())
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		rec := func(target string) store.BaselineRecord {
			return store.BaselineRecord{NetworkID: "net-e", HostID: "obs-a", TargetType: "domain", Target: target, L4Proto: "tcp", DstPort: 443,
				SignalSources: "l7", FirstSeen: now, LastSeen: now, HitCount: 1, BytesOutTotal: 10}
		}
		for _, tg := range []string{"order-a.example.org", "order-b.example.org"} {
			if _, err := db.UpsertBaseline(ctx, rec(tg)); err != nil {
				t.Fatal(err)
			}
		}
		pg := db.Driver() == "postgres"
		var arrived atomic.Int32
		release := make(chan struct{})
		barrier := func() {
			if arrived.Add(1) == 2 {
				close(release)
			}
			select {
			case <-release:
			case <-time.After(5 * time.Second):
			}
		}
		var attempts atomic.Int32
		run := func(first, second string) error {
			n := 0
			return db.WithBatchTx(ctx, func(txCtx context.Context) error {
				n++
				attempts.Add(1)
				if _, err := db.UpsertBaseline(txCtx, rec(first)); err != nil {
					return err
				}
				if n == 1 && pg {
					barrier()
				}
				_, err := db.UpsertBaseline(txCtx, rec(second))
				return err
			})
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); errs[0] = run("order-a.example.org", "order-b.example.org") }()
		go func() { defer wg.Done(); errs[1] = run("order-b.example.org", "order-a.example.org") }()
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("batch %d: %v", i, err)
			}
		}
		if pg && attempts.Load() < 3 {
			t.Fatalf("expected a deadlock retry on PostgreSQL, attempts=%d", attempts.Load())
		}
		for _, tg := range []string{"order-a.example.org", "order-b.example.org"} {
			bs, err := db.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-e"}, Search: tg, Limit: 10})
			if err != nil || len(bs) != 1 || bs[0].HitCount != 3 || bs[0].BytesOutTotal != 30 {
				t.Fatalf("%s: %v %+v (want 3 hits, 30 bytes)", tg, err, bs)
			}
		}
	})
}

// TestFollowupM2ExemptThenEligibleIsFirstSighting: the first eligible
// sighting of a key previously seen only via a baseline-only exemption is
// treated as new: it enqueues enrichment and opens the warn-mode review.
func TestFollowupM2ExemptThenEligibleIsFirstSighting(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		q := &recordingEnqueuer{}
		e.cor.SetEnricher(q)
		p := e.principalFor(t, "admin-secret")
		no := false
		if _, err := e.svc.CreateFlowExemption(ctx, p, policy.TriageRequest{NetworkID: "net-p", Reason: "backup agent",
			Exemption: &dyntriage.ExemptionSpec{ScopeType: "host", ScopeID: "ws-2", Proto: "tcp", SrcPorts: []int{45555}, SkipBaseline: &no}}); err != nil {
			t.Fatal(err)
		}
		target := "transition.example.org"
		e.send(t, auditTLS("ex-1", "192.0.2.23", target, 45555))
		if n := len(e.reviewsFor(t, "ws-2", target)); n != 0 || q.count("domain|"+target) != 0 {
			t.Fatalf("exempt sighting: reviews=%d jobs=%d", n, q.count("domain|"+target))
		}
		e.send(t, auditTLS("el-1", "192.0.2.23", target, 45556))
		if n := q.count("domain|" + target); n != 1 {
			t.Fatalf("enrichment jobs after first eligible sighting = %d, want 1", n)
		}
		revs := e.reviewsFor(t, "ws-2", target)
		if len(revs) != 1 || !contains(revs[0].TriggerReasons, "first_seen") {
			t.Fatalf("first eligible sighting reviews: %+v", revs)
		}
		bs, err := db.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-p"}, HostID: "ws-2", Search: target, Limit: 10})
		if err != nil || len(bs) != 1 || bs[0].ExemptOnly || bs[0].HitCount != 2 {
			t.Fatalf("baseline: %v %+v", err, bs)
		}
		// A further eligible sighting is not new again.
		e.send(t, auditTLS("el-2", "192.0.2.23", target, 45557))
		if n := q.count("domain|" + target); n != 1 {
			t.Fatalf("second eligible sighting re-enqueued: %d", n)
		}
		if revs := e.reviewsFor(t, "ws-2", target); len(revs) != 1 || revs[0].OccurrenceCount != 1 {
			t.Fatalf("second eligible sighting touched review: %+v", revs)
		}
	})
}

type reasonRaceStore struct {
	store.Store
	inject bool
}

func (s *reasonRaceStore) UpdateReviewReasonsEvidence(ctx context.Context, network, id string, ver int64, digest string, reasons []string, risk int, ev, newDigest string, at time.Time) (bool, error) {
	if s.inject {
		s.inject = false
		if ok, err := s.Store.UpdateReviewEvidence(ctx, network, id, digest, `{"other":true}`, "concurrent-write", at); !ok || err != nil {
			return false, fmt.Errorf("competing writer failed: %v %v", ok, err)
		}
	}
	return s.Store.UpdateReviewReasonsEvidence(ctx, network, id, ver, digest, reasons, risk, ev, newDigest, at)
}

// TestFollowupM3ReasonAdditionCAS: adding newly_registered_domain to an
// active review merges reasons and evidence under CAS, so a concurrent
// evidence write is re-read and kept rather than overwritten.
func TestFollowupM3ReasonAdditionCAS(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		target := "race.example.org"
		e.send(t, auditTLS("race", "192.0.2.21", target, 45555))
		before := e.reviewsFor(t, "ws-1", target)
		if len(before) != 1 {
			t.Fatalf("setup reviews: %+v", before)
		}
		c := correlator.New(&reasonRaceStore{Store: db, inject: true}, e.cfg)
		age := 2
		if err := c.ApplyEnrichment(ctx, target, &store.EnrichmentRecord{TargetType: "domain", Target: "example.org", Status: "fresh", DomainAgeDays: &age, Registrar: "Race reg"}); err != nil {
			t.Fatal(err)
		}
		after := e.reviewsFor(t, "ws-1", target)
		if len(after) != 1 {
			t.Fatalf("reviews after: %+v", after)
		}
		it := after[0]
		if !contains(it.TriggerReasons, "newly_registered_domain") || !contains(it.TriggerReasons, "first_seen") {
			t.Fatalf("reasons not merged: %v", it.TriggerReasons)
		}
		if !strings.Contains(it.EvidenceJSON, `"other"`) || !strings.Contains(it.EvidenceJSON, "Race reg") {
			t.Fatalf("concurrent evidence write lost: %s", it.EvidenceJSON)
		}
		if it.OccurrenceCount != before[0].OccurrenceCount {
			t.Fatalf("enrichment counted as an occurrence: %d -> %d", before[0].OccurrenceCount, it.OccurrenceCount)
		}
	})
}

// TestFollowupM3PartialTIRemoval: when one of two TI matches disappears from
// a newer feed snapshot, only the removed match moves to history; the
// still-active match stays current.
func TestFollowupM3PartialTIRemoval(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		target := "ti2.example.org"
		e.send(t, auditTLS("ti2", "192.0.2.21", target, 45555))
		apply := func(ti string) map[string]any {
			t.Helper()
			if err := e.cor.ApplyEnrichment(ctx, target, &store.EnrichmentRecord{TargetType: "domain", Target: "example.org", Status: "unavailable", TIMatchesJSON: ti}); err != nil {
				t.Fatal(err)
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(e.reviewsFor(t, "ws-1", target)[0].EvidenceJSON), &ev); err != nil {
				t.Fatal(err)
			}
			return ev
		}
		apply(`[{"indicator":"ti2.example.org","kind":"domain","feed":"feed-a"},{"indicator":"example.org","kind":"domain_suffix","feed":"feed-b"}]`)
		ev := apply(`[{"indicator":"ti2.example.org","kind":"domain","feed":"feed-a"}]`)
		enr, _ := ev["enrichment"].(map[string]any)
		cur, _ := json.Marshal(enr["ti_matches"])
		hist, _ := json.Marshal(ev["ti_matches_historical"])
		if !strings.Contains(string(cur), "feed-a") || strings.Contains(string(cur), "feed-b") {
			t.Fatalf("current TI matches: %s", cur)
		}
		if !strings.Contains(string(hist), "feed-b") || strings.Contains(string(hist), "feed-a") {
			t.Fatalf("history must hold only the removed match: %s", hist)
		}
		// Clearing the remaining match moves it too, without duplicating feed-b.
		ev = apply(`[]`)
		hist, _ = json.Marshal(ev["ti_matches_historical"])
		if strings.Count(string(hist), "feed-b") != 1 || strings.Count(string(hist), "feed-a") != 1 {
			t.Fatalf("history after clear: %s", hist)
		}
	})
}

// TestFollowupReviewCapAppliesToCreationOnly: at max_active_reviews_per_host
// = 1, the host's existing active review still receives enrichment reasons
// and repeat raw-IP occurrences; only a new review overflows.
func TestFollowupReviewCapAppliesToCreationOnly(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		e.cfg.Limits.MaxActiveReviewsPerHost = 1
		target := "capped.example.org"
		e.send(t, auditTLS("cap", "192.0.2.21", target, 45555))
		if n := len(activeReviews(t, db, "net-p", "ws-1", "")); n != 1 {
			t.Fatalf("setup: %d active reviews", n)
		}
		age := 3
		if err := e.cor.ApplyEnrichment(ctx, target, &store.EnrichmentRecord{TargetType: "domain", Target: "example.org", Status: "fresh", DomainAgeDays: &age, Registrar: "Cap reg"}); err != nil {
			t.Fatal(err)
		}
		it := e.reviewsFor(t, "ws-1", target)[0]
		if !contains(it.TriggerReasons, "newly_registered_domain") || !strings.Contains(it.EvidenceJSON, "Cap reg") {
			t.Fatalf("review at cap not updated: %v %s", it.TriggerReasons, it.EvidenceJSON)
		}

		// Raw-IP path on ws-2: the second flow updates the existing review
		// instead of overflowing.
		e.send(t, e.flow("cap-raw-1", "192.0.2.23", "203.0.113.61", "tcp", 41001, 8443))
		e.send(t, e.flow("cap-raw-2", "192.0.2.23", "203.0.113.61", "tcp", 41002, 8443))
		raw := activeReviews(t, db, "net-p", "ws-2", "203.0.113.61")
		if len(raw) != 1 || raw[0].OccurrenceCount != 2 {
			t.Fatalf("raw review at cap: %+v", raw)
		}
		if ov := activeReviews(t, db, "net-p", "ws-2", "__cardinality_overflow__"); len(ov) != 0 {
			t.Fatalf("update of an existing review overflowed: %+v", ov)
		}
		// A genuinely new review on ws-2 still overflows.
		e.send(t, e.flow("cap-raw-3", "192.0.2.23", "203.0.113.62", "tcp", 41003, 8443))
		if n := len(activeReviews(t, db, "net-p", "ws-2", "203.0.113.62")); n != 0 {
			t.Fatalf("cap bypassed for a new review: %d", n)
		}
		if ov := activeReviews(t, db, "net-p", "ws-2", "__cardinality_overflow__"); len(ov) != 1 {
			t.Fatalf("new review at cap should overflow: %+v", ov)
		}
	})
}
