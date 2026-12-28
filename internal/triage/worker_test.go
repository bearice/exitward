package triage_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
	"github.com/bearice/exitward/internal/triage"
)

type fakeAssessor struct{ calls atomic.Int32 }

func (f *fakeAssessor) Enabled() bool { return true }
func (f *fakeAssessor) Assess(_ context.Context, in triage.Input) (*store.AssessmentRecord, error) {
	f.calls.Add(1)
	return &store.AssessmentRecord{ID: store.NewID(), ActorType: "llm", ActorID: "fake", RecommendedAction: "escalate",
		RiskScore: 50, Confidence: 0.5, Reasoning: "fake", CreatedAt: time.Now().UTC()}, nil
}

func TestWorkerDurableBudgetAndRecommendationOnly(t *testing.T) {
	ctx := context.Background()
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "t.db"), MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"a.example.org", "b.example.org", "c.example.org"} {
		if _, _, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "n", HostID: "h", TargetType: "domain", Target: target,
			L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, RiskScore: 40, EvidenceDigest: "d-" + target, EvidenceJSON: `{"x":1}`}); err != nil {
			t.Fatal(err)
		}
	}
	fa := &fakeAssessor{}
	n, err := triage.NewWorker(st, fa, 2, 5).RunOnce(ctx)
	if n != 2 || !errors.Is(err, triage.ErrBudgetExceeded) {
		t.Fatalf("first run: n=%d err=%v", n, err)
	}
	// A fresh worker (e.g. after restart) shares the durable daily budget.
	n, err = triage.NewWorker(st, fa, 2, 5).RunOnce(ctx)
	if n != 0 || !errors.Is(err, triage.ErrBudgetExceeded) || fa.calls.Load() != 2 {
		t.Fatalf("budget not durable: n=%d err=%v calls=%d", n, err, fa.calls.Load())
	}
	// Recommendation only: reviews remain open.
	items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"n"}, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if !store.IsActiveReviewStatus(it.Status) {
			t.Fatalf("worker changed review status: %+v", it)
		}
	}
	rules, _ := st.ListPolicyRules(ctx, []string{"n"}, "", "")
	if len(rules) != 0 {
		t.Fatalf("worker created policy rules: %+v", rules)
	}
}
