package correlator

import (
	"context"
	"errors"
	"time"

	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/store"
)

type batchTriageKey struct{}

// batchTriage caches the DB flow exemptions and resolved triage settings per
// network for the lifetime of one ingest batch (or reconcile pass). Each is
// loaded lazily at most once, so a large batch costs O(1) queries per network
// and a new batch always sees fresh operator changes.
type batchTriage struct {
	exemptions map[string][]dyntriage.CompiledExemption
	settings   map[string]dyntriage.Effective
}

func withBatchTriage(ctx context.Context) context.Context {
	return context.WithValue(ctx, batchTriageKey{}, &batchTriage{
		exemptions: map[string][]dyntriage.CompiledExemption{},
		settings:   map[string]dyntriage.Effective{},
	})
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
