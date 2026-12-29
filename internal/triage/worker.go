package triage

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/store"
)

// Assessor is the recommendation source (the OpenAI-compatible Client).
type Assessor interface {
	Enabled() bool
	Assess(ctx context.Context, in Input) (*store.AssessmentRecord, error)
}

// Worker periodically assesses open reviews that lack an LLM assessment for
// their current evidence_digest. It is strictly recommendation-only: it never
// resolves reviews and never calls the policy service, so auto_approve and
// auto_deny are unreachable. Failures (disabled, over budget, timeout,
// refusal, invalid output) leave the item in needs_human.
type Worker struct {
	store       store.Store
	assessor    Assessor
	dailyBudget int
	batch       int
	now         func() time.Time

	mu      sync.Mutex
	backoff map[string]time.Time // review_id|digest -> retry-after
	stats   WorkerStats
}

type WorkerStats struct {
	Assessed       int64 `json:"assessed"`
	Failed         int64 `json:"failed"`
	BudgetExceeded int64 `json:"budget_exceeded"`
	StaleDropped   int64 `json:"stale_dropped"`
}

func NewWorker(st store.Store, a Assessor, dailyBudget, batch int) *Worker {
	if batch <= 0 {
		batch = 5
	}
	return &Worker{store: st, assessor: a, dailyBudget: dailyBudget, batch: batch, now: func() time.Time { return time.Now().UTC() }, backoff: map[string]time.Time{}}
}

func (w *Worker) Stats() WorkerStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stats
}

// lookupEnrichment returns the cached enrichment for a review target: the
// exact target first (target-specific TI matches), then the registrable
// domain (RDAP age) for domains. Lookup failures simply omit the context.
func (w *Worker) lookupEnrichment(ctx context.Context, targetType, target string) *store.EnrichmentRecord {
	if targetType != "domain" && targetType != "raw_ip" {
		return nil
	}
	exact, _ := w.store.GetEnrichment(ctx, targetType, target)
	if targetType != "domain" {
		return exact
	}
	reg := domain.ETLDPlusOne(target)
	if reg == "" || reg == target {
		return exact
	}
	base, _ := w.store.GetEnrichment(ctx, targetType, reg)
	switch {
	case exact == nil:
		return base
	case base == nil:
		return exact
	}
	// Target-specific rows carry the registrable domain's RDAP data plus the
	// target's own TI matches; prefer the fresher RDAP fields if they differ.
	merged := *exact
	if base.FetchedAt.After(exact.FetchedAt) {
		merged.DomainAgeDays, merged.Registrar = base.DomainAgeDays, base.Registrar
	}
	return &merged
}

// RunOnce assesses up to batch pending reviews. Returns assessments stored.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	if w.assessor == nil || !w.assessor.Enabled() {
		return 0, nil
	}
	items, err := w.store.ListReviewsPendingTriage(ctx, w.batch*3)
	if err != nil {
		return 0, err
	}
	stored := 0
	attempts := 0
	for _, it := range items {
		if attempts >= w.batch || ctx.Err() != nil {
			break
		}
		key := it.ID + "|" + it.EvidenceDigest
		w.mu.Lock()
		retryAt, backingOff := w.backoff[key]
		w.mu.Unlock()
		if backingOff && w.now().Before(retryAt) {
			continue
		}
		// Durable aggregate daily budget shared by every worker/process.
		ok, err := w.store.ConsumeLLMBudget(ctx, w.now().Format("2006-01-02"), w.dailyBudget)
		if err != nil {
			return stored, err
		}
		if !ok {
			w.mu.Lock()
			w.stats.BudgetExceeded++
			w.mu.Unlock()
			return stored, ErrBudgetExceeded
		}
		attempts++
		host, err := w.store.GetHost(ctx, it.NetworkID, it.HostID)
		if err != nil {
			host = &store.HostRecord{Role: "unknown"}
		}
		in := Input{
			ReviewID:        it.ID,
			EvidenceDigest:  it.EvidenceDigest,
			HostRole:        host.Role,
			HostProtected:   host.Protected,
			HostNotes:       host.Notes, // redacted by Client unless include_host_notes
			TargetType:      it.TargetType,
			Target:          it.Target,
			L4Proto:         it.L4Proto,
			DstPort:         it.DstPort,
			TriggerReasons:  it.TriggerReasons,
			OccurrenceCount: it.OccurrenceCount,
			EvidenceSummary: it.EvidenceJSON,
			Enrichment:      BuildEnrichmentContext(w.lookupEnrichment(ctx, it.TargetType, it.Target)),
			// Redacted by Client unless include_host_context/include_host_notes.
			HostContext: hostctx.ParseStored(string(host.Context)),
		}
		rec, err := w.assessor.Assess(ctx, in)
		if err != nil {
			w.mu.Lock()
			w.stats.Failed++
			w.backoff[key] = w.now().Add(15 * time.Minute)
			w.mu.Unlock()
			if errors.Is(err, ErrBudgetExceeded) {
				return stored, err
			}
			continue
		}
		// Bind to the evidence digest the model actually saw; refuse if newer
		// evidence arrived while the request was in flight.
		rec.EvidenceDigest = it.EvidenceDigest
		rec.ReviewItemID = it.ID
		inserted, err := w.store.InsertAssessmentBound(ctx, *rec)
		if err != nil {
			return stored, err
		}
		w.mu.Lock()
		if inserted {
			w.stats.Assessed++
			stored++
		} else {
			w.stats.StaleDropped++
		}
		delete(w.backoff, key)
		w.mu.Unlock()
	}
	return stored, nil
}
