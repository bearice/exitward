package correlator

import (
	"context"
	"errors"
	"time"

	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/store"
)

type batchTriageKey struct{}

// batchTriage caches the DB flow exemptions and resolved triage settings per
// network for the lifetime of one ingest batch (or reconcile pass). Each is
// loaded lazily at most once, so a large batch costs O(1) queries per network
// and a new batch always sees fresh operator changes.
type batchTriage struct {
	exemptions   map[string][]dyntriage.CompiledExemption
	settings     map[string]dyntriage.Effective
	policyRules  map[string][]eval.PolicyRule
	stateVersion map[string]int64
}

func withBatchTriage(ctx context.Context) context.Context {
	return context.WithValue(ctx, batchTriageKey{}, &batchTriage{
		exemptions:   map[string][]dyntriage.CompiledExemption{},
		settings:     map[string]dyntriage.Effective{},
		policyRules:  map[string][]eval.PolicyRule{},
		stateVersion: map[string]int64{},
	})
}

func (e *Engine) policyStateVersion(ctx context.Context, networkID string) (int64, error) {
	cache, _ := ctx.Value(batchTriageKey{}).(*batchTriage)
	if cache != nil {
		if v, ok := cache.stateVersion[networkID]; ok {
			return v, nil
		}
	}
	v, err := e.store.GetNetworkStateVersion(ctx, networkID)
	if err != nil {
		return 0, err
	}
	if cache != nil {
		cache.stateVersion[networkID] = v
	}
	return v, nil
}

// activeExemptions returns the network's active DB flow exemptions.
func (e *Engine) activeExemptions(ctx context.Context, networkID string) ([]dyntriage.CompiledExemption, error) {
	cache, _ := ctx.Value(batchTriageKey{}).(*batchTriage)
	if cache != nil {
		if v, ok := cache.exemptions[networkID]; ok {
			return v, nil
		}
	}
	recs, err := e.store.ListActiveFlowExemptions(ctx, networkID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := dyntriage.CompileRecords(recs)
	if cache != nil {
		cache.exemptions[networkID] = out
	}
	return out, nil
}

// triageSettings resolves the network's DB triage overrides over the YAML
// defaults (YAML alone when the network has no row).
func (e *Engine) triageSettings(ctx context.Context, networkID string) (dyntriage.Effective, error) {
	cache, _ := ctx.Value(batchTriageKey{}).(*batchTriage)
	if cache != nil {
		if v, ok := cache.settings[networkID]; ok {
			return v, nil
		}
	}
	eff := e.triageYAML
	rec, err := e.store.GetNetworkTriageSettings(ctx, networkID)
	switch {
	case err == nil:
		ov, perr := dyntriage.ParseOverrides(rec.SettingsJSON)
		if perr != nil {
			// A corrupt row must never silently widen suppression: fall back to YAML.
			break
		}
		eff = dyntriage.Resolve(e.cfg.Triage, ov)
	case errors.Is(err, store.ErrNotFound):
	default:
		return dyntriage.Effective{}, err
	}
	if cache != nil {
		cache.settings[networkID] = eff
	}
	return eff, nil
}

// activeEvalRules loads one coherent ruleset per network and ingest batch.
func (e *Engine) activeEvalRules(ctx context.Context, networkID string) ([]eval.PolicyRule, error) {
	cache, _ := ctx.Value(batchTriageKey{}).(*batchTriage)
	if cache != nil {
		if v, ok := cache.policyRules[networkID]; ok {
			return v, nil
		}
	}
	recs, err := e.store.ListActivePolicyRules(ctx, networkID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]eval.PolicyRule, 0, len(recs))
	for _, r := range recs {
		out = append(out, eval.PolicyRule{ID: r.ID, NetworkID: r.NetworkID, ScopeType: r.ScopeType, ScopeID: r.ScopeID, Action: r.Action, MatchType: r.MatchType, Pattern: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, ExpiresAt: r.ExpiresAt, Enabled: r.Enabled})
	}
	if cache != nil {
		cache.policyRules[networkID] = out
	}
	return out, nil
}
