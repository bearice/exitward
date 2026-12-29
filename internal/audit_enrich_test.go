package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

type commitFailStore struct {
	store.Store
	fail bool
}

func (s *commitFailStore) CommitIngestBatch(ctx context.Context, a, b string, n int64) error {
	if s.fail {
		return errors.New("injected commit failure")
	}
	return s.Store.CommitIngestBatch(ctx, a, b, n)
}

func auditTLS(id, src, sni string, port int) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: id, SensorInstanceID: "s", SensorRunID: "r", SensorFlowID: id,
		ObservedAt: time.Now().UTC(), L7: &protocol.L7Observation{SrcIP: src, DstIP: "198.51.100.12", SrcPort: port, DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: sni}}
}

func auditBatch(t *testing.T, epoch string, seq int64, events ...protocol.TelemetryEvent) *protocol.IngestBatch {
	t.Helper()
	h, err := protocol.ComputeEventsHash(events)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: epoch, BatchSeq: seq, PayloadSHA256: h, SentAt: time.Now().UTC(), Events: events}
}

// TestAuditH4BatchRetryKeepsEnrichment: a failure just before
// CommitIngestBatch rolls back the claim AND the baseline on both drivers,
// so the retry re-observes the first sighting and enqueues observe-mode
// enrichment exactly once.
func TestAuditH4BatchRetryKeepsEnrichment(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		s := &commitFailStore{Store: db, fail: true}
		c := correlator.New(s, enrichGateConfig())
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		q := &recordingEnqueuer{}
		c.SetEnricher(q)
		b := auditBatch(t, "retry", 1, auditTLS("retry", "192.0.2.41", "retry.example.org", 45555))
		p := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Role: "ingest_only"}
		if _, err := c.ProcessBatch(ctx, p, b); err == nil {
			t.Fatal("expected injected failure")
		}
		if bs, err := db.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-e"}, Search: "retry.example.org"}); err != nil || len(bs) != 0 {
			t.Fatalf("failed batch must roll back its baseline: %v %+v", err, bs)
		}
		s.fail = false
		rep, err := c.ProcessBatch(ctx, p, b)
		if err != nil || rep.Duplicate || rep.Processed != 1 {
			t.Fatalf("retry: %+v %v", rep, err)
		}
		bs, err := db.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: []string{"net-e"}, Search: "retry.example.org"})
		if err != nil || len(bs) != 1 || bs[0].HitCount != 1 {
			t.Fatalf("baseline after retry: %v %+v", err, bs)
		}
		if n := q.count("domain|retry.example.org"); n != 1 {
			t.Fatalf("enrichment jobs = %d (%v), want 1", n, q.jobs)
		}
		// A replay of the committed batch is a duplicate with no new effects.
		if rep, err := c.ProcessBatch(ctx, p, b); err != nil || !rep.Duplicate {
			t.Fatalf("replay: %+v %v", rep, err)
		}
	})
}

// TestAuditH4ConcurrentBatches drives many concurrent shared-transaction
// batches (overlapping hosts/targets) to catch deadlocks, pool exhaustion
// or "conn busy" misuse of the batch transaction (run with -race).
func TestAuditH4ConcurrentBatches(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		c := correlator.New(db, enrichGateConfig())
		if err := c.SeedStaticInventory(ctx); err != nil {
			t.Fatal(err)
		}
		c.SetEnricher(&recordingEnqueuer{})
		p := &authz.AgentPrincipal{AgentID: "gw-e", NetworkID: "net-e", Role: "ingest_only"}
		var wg sync.WaitGroup
		errs := make(chan error, 64)
		for w := 0; w < 12; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < 5; i++ {
					var evs []protocol.TelemetryEvent
					for k := 0; k < 4; k++ {
						src := []string{"192.0.2.41", "192.0.2.42", "192.0.2.43"}[(w+k)%3]
						evs = append(evs, auditTLS(fmt.Sprintf("c-%d-%d-%d", w, i, k), src, fmt.Sprintf("c%d.example.org", (i+k)%6), 40000+k))
					}
					// Duplicate delivery of the same batch from two workers.
					b := auditBatch(t, fmt.Sprintf("ep-%d", w%6), int64(i+1), evs...)
					if _, err := c.ProcessBatch(ctx, p, b); err != nil && !errors.Is(err, store.ErrBatchInProgress) && !errors.Is(err, store.ErrPayloadMismatch) {
						errs <- err
						return
					}
				}
			}(w)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent batch: %v", err)
		}
		if ctx.Err() != nil {
			t.Fatal("concurrent batches timed out (deadlock?)")
		}
	})
}

// TestAuditM2SourcePortExemptionSurvivesFanout: a source-port-scoped,
// baseline-only exemption keeps the exempt host review-free after an
// asynchronous NRD result, while a host with mixed exempt + eligible
// sightings of the same key still surfaces the review.
func TestAuditM2SourcePortExemptionSurvivesFanout(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		p := e.principalFor(t, "admin-secret")
		no := false
		for _, host := range []string{"ws-1", "ws-2"} {
			if _, err := e.svc.CreateFlowExemption(ctx, p, policy.TriageRequest{NetworkID: "net-p", Reason: "backup agent",
				Exemption: &dyntriage.ExemptionSpec{ScopeType: "host", ScopeID: host, Proto: "tcp", SrcPorts: []int{45555}, SkipBaseline: &no}}); err != nil {
				t.Fatal(err)
			}
		}
		target := "shared.example.org"
		e.send(t, auditTLS("exempt-1", "192.0.2.21", target, 45555)) // ws-1: exempt only
		e.send(t, auditTLS("exempt-2", "192.0.2.23", target, 45555)) // ws-2: exempt ...
		e.send(t, auditTLS("elig-2", "192.0.2.23", target, 45556))   // ... and eligible, same key
		if n := len(e.reviewsFor(t, "ws-1", target)); n != 0 {
			t.Fatalf("exempt sighting raised %d reviews", n)
		}
		// Resolve ws-2's first_seen so only the baseline fan-out can re-raise it.
		for _, it := range e.reviewsFor(t, "ws-2", target) {
			if err := db.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				return tx.ResolveReview(ctx, "net-p", it.ID, it.Version, it.EvidenceDigest, "approved", "allow", "ok", "t", time.Now().UTC())
			}); err != nil {
				t.Fatal(err)
			}
		}
		age := 1
		if err := e.cor.ApplyEnrichment(ctx, target, &store.EnrichmentRecord{TargetType: "domain", Target: target, Status: "fresh", DomainAgeDays: &age}); err != nil {
			t.Fatal(err)
		}
		if n := len(e.reviewsFor(t, "ws-1", target)); n != 0 {
			t.Fatalf("exempt-only host got %d reviews from enrichment fan-out", n)
		}
		active := 0
		for _, it := range e.reviewsFor(t, "ws-2", target) {
			if store.IsActiveReviewStatus(it.Status) && contains(it.TriggerReasons, "newly_registered_domain") {
				active++
			}
		}
		if active != 1 {
			t.Fatalf("mixed exempt+eligible host must surface the NRD review, got %d", active)
		}
	})
}

type casRaceStore struct {
	store.Store
	inject bool
}

func (s *casRaceStore) UpdateReviewEvidence(ctx context.Context, network, id, digest, ev, newDigest string, at time.Time) (bool, error) {
	if s.inject {
		s.inject = false
		if ok, err := s.Store.UpdateReviewEvidence(ctx, network, id, digest, `{"other":true}`, "concurrent", at); !ok || err != nil {
			return false, fmt.Errorf("competing writer failed: %v %v", ok, err)
		}
	}
	return s.Store.UpdateReviewEvidence(ctx, network, id, digest, ev, newDigest, at)
}

// TestAuditM3EvidenceRefresh: identical enrichment is a true no-op (no
// version churn, LLM pending state unchanged); a lost CAS race re-merges
// onto the winner instead of silently dropping the update; a later empty TI
// verdict moves matches to ti_matches_historical.
func TestAuditM3EvidenceRefresh(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		target := "shared.example.org"
		e.send(t, auditTLS("shared", "192.0.2.21", target, 45555))
		get := func() store.ReviewItemRecord { return e.reviewsFor(t, "ws-1", target)[0] }
		assess := func() {
			it := get()
			if ok, err := db.InsertAssessmentBound(ctx, store.AssessmentRecord{ReviewItemID: it.ID, ActorType: "llm_triage", ActorID: "test",
				EvidenceDigest: it.EvidenceDigest, RecommendedAction: "escalate", RiskScore: 50, Reasoning: "fixture"}); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
		pending := func() int {
			items, err := db.ListReviewsPendingTriage(ctx, 50)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, it := range items {
				if it.Target == target {
					n++
				}
			}
			return n
		}
		rec := &store.EnrichmentRecord{TargetType: "domain", Target: "example.org", Status: "unavailable",
			TIMatchesJSON: `[{"indicator":"shared.example.org","kind":"domain","feed":"sample"}]`}
		apply := func() {
			t.Helper()
			if err := e.cor.ApplyEnrichment(ctx, target, rec); err != nil {
				t.Fatal(err)
			}
		}
		apply()
		assess()
		first := get()
		if pending() != 0 {
			t.Fatal("assessed review should not be pending")
		}
		apply() // identical content
		second := get()
		if second.Version != first.Version || second.EvidenceDigest != first.EvidenceDigest || pending() != 0 {
			t.Fatalf("identical enrichment churned: v%d->v%d pending=%d", first.Version, second.Version, pending())
		}
		// TI cleared: current context drops the match, history retains it, trigger stays.
		rec.TIMatchesJSON = "[]"
		apply()
		third := get()
		var ev map[string]any
		_ = json.Unmarshal([]byte(third.EvidenceJSON), &ev)
		enr, _ := ev["enrichment"].(map[string]any)
		if enr["ti_matches"] != nil || ev["ti_matches_historical"] == nil || !contains(third.TriggerReasons, "ti_hit") {
			t.Fatalf("stale TI presented as current: %s %v", third.EvidenceJSON, third.TriggerReasons)
		}
		apply() // still a no-op
		if v := get().Version; v != third.Version {
			t.Fatalf("repeat empty verdict churned v%d->v%d", third.Version, v)
		}

		// Lost CAS race: both the competing write and the registrar survive.
		c := correlator.New(&casRaceStore{Store: db, inject: true}, e.cfg)
		if err := c.ApplyEnrichment(ctx, target, &store.EnrichmentRecord{TargetType: "domain", Target: "example.org", Status: "fresh", Registrar: "Fixture reg", TIMatchesJSON: "[]"}); err != nil {
			t.Fatal(err)
		}
		final := get().EvidenceJSON
		if !strings.Contains(final, "Fixture reg") || !strings.Contains(final, `"other"`) {
			t.Fatalf("CAS race lost an update: %s", final)
		}
	})
}

// TestAuditM4FanoutPaginatesAllReviews: more than one page of active reviews
// for one target are all refreshed (no 200-row truncation), and baseline
// fan-out uses exact-target matching (related names do not compete).
func TestAuditM4FanoutPaginatesAllReviews(t *testing.T) {
	eachStore(t, func(t *testing.T, db store.Store) {
		ctx := context.Background()
		e := newDynEnv(t, db)
		target := "198.51.100.12"
		for n := 0; n < 450; n++ {
			if _, _, err := db.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "raw_ip", Target: target,
				L4Proto: "tcp", DstPort: n + 1, TriggerReasons: []string{"raw_ip"}, Status: "needs_human", RiskScore: 50, EvidenceDigest: "old",
				EvidenceJSON: `{"before":true}`}); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.cor.ApplyEnrichment(ctx, target, &store.EnrichmentRecord{TargetType: "raw_ip", Target: target, Status: "fresh", Org: "fixture"}); err != nil {
			t.Fatal(err)
		}
		count, old := 0, 0
		for after := ""; ; {
			its, err := db.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-p"}, Target: target, ByID: true, AfterID: after, Limit: 200})
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range its {
				count++
				if it.EvidenceDigest == "old" {
					old++
				}
			}
			if len(its) < 200 {
				break
			}
			after = its[len(its)-1].ID
		}
		if count != 450 || old != 0 {
			t.Fatalf("reviews %d, unchanged %d", count, old)
		}

		// Baseline fan-out: 1100 related-name baselines must not crowd out
		// the exact target (the old substring search stopped at 1000).
		dom := "exact.example.org"
		now := time.Now().UTC()
		for i := 0; i < 1100; i++ {
			if _, err := db.UpsertBaseline(ctx, store.BaselineRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "domain",
				Target: fmt.Sprintf("x%d.%s", i, dom), ETLDPlusOne: "example.org", L4Proto: "tcp", DstPort: 443, SignalSources: "tls_sni",
				FirstSeen: now, LastSeen: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.UpsertBaseline(ctx, store.BaselineRecord{NetworkID: "net-p", HostID: "ws-2", TargetType: "domain", Target: dom,
			ETLDPlusOne: "example.org", L4Proto: "tcp", DstPort: 443, SignalSources: "tls_sni", FirstSeen: now.Add(-time.Hour), LastSeen: now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		age := 2
		if err := e.cor.ApplyEnrichment(ctx, dom, &store.EnrichmentRecord{TargetType: "domain", Target: dom, Status: "fresh", DomainAgeDays: &age}); err != nil {
			t.Fatal(err)
		}
		if n := len(e.reviewsFor(t, "ws-2", dom)); n != 1 {
			t.Fatalf("exact-target baseline not escalated: %d reviews", n)
		}
	})
}
