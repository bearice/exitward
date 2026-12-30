package correlator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// ExitwardProvenance tags records produced by Exitward exports.
const ExitwardProvenance = "exitward"

// isExitwardProvenance detects signals that originate from Exitward's own
// exported anomaly logs (e.g. a CrowdSec scenario fed by the JSONL export).
func isExitwardProvenance(sig *protocol.ExternalSignal) bool {
	if sig == nil {
		return false
	}
	for _, k := range []string{"provenance", "parent_provenance", "origin"} {
		if strings.EqualFold(strings.TrimSpace(sig.Metadata[k]), ExitwardProvenance) {
			return true
		}
	}
	scen := strings.ToLower(strings.TrimSpace(sig.SignatureOrScenario))
	return strings.HasPrefix(scen, "exitward/") || strings.HasPrefix(scen, "exitward-")
}

// PeriodicityScore maps inter-arrival regularity to [0,1]. A coefficient of
// variation at MaxCV scores exactly 0.8 (the default threshold); perfectly
// periodic traffic scores 1.0; CV >= 5*MaxCV scores 0.
func PeriodicityScore(st store.BeaconStats, bc config.BeaconConfig) float64 {
	bc = bc.WithDefaults()
	if st.Samples < int64(bc.MinSamples) || st.MeanSec < float64(bc.MinIntervalSec) {
		return 0
	}
	variance := 0.0
	if st.Samples > 1 {
		variance = st.M2 / float64(st.Samples-1)
	}
	cv := math.Sqrt(math.Max(variance, 0)) / st.MeanSec
	return math.Max(0, math.Min(1, 1-0.2*cv/bc.MaxCV))
}

const longTunnelScore = 0.9

func beaconCV(st store.BeaconStats) float64 {
	if st.Samples < 2 || st.MeanSec <= 0 {
		return 0
	}
	return math.Sqrt(math.Max(st.M2/float64(st.Samples-1), 0)) / st.MeanSec
}

// scoreBeacon updates the Welford inter-arrival accumulator for a newly seen
// flow and raises beacon_suspected when regular periodicity first crosses the
// threshold, or when a raw-IP flow is a sustained long-duration tunnel.
//
// Periodic sampling happens once per flow (inserted). The long-tunnel
// threshold is evaluated separately on the first duration transition across
// it, so with conntrack emit_new the closing (or an updated) summary of an
// already-seen flow still raises a long tunnel (prevDurSec is the duration
// stored before this sighting).
func (e *Engine) scoreBeacon(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, flowStart time.Time, durSec int, inserted bool, prevDurSec int) error {
	if host == nil {
		return nil
	}
	if !inserted && (targetType != "raw_ip" || durSec <= prevDurSec) {
		return nil
	}
	ts, err := e.triageSettings(ctx, host.NetworkID)
	if err != nil {
		return err
	}
	bc := ts.BeaconConfig()
	if !bc.IsEnabled() {
		return nil
	}
	if proto == "" {
		proto = "tcp"
	}
	longTunnel := targetType == "raw_ip" && durSec >= bc.LongTunnelSec && (inserted || prevDurSec < bc.LongTunnelSec)
	if !inserted && !longTunnel {
		return nil
	}
	// Dismissal cooldown: after an operator dismissed beacon_suspected for
	// this exact key, samples at or before resolved_at never re-raise it and
	// the periodic accumulator restarts with the first later flow.
	cutoff, err := e.beaconDismissalCutoff(ctx, host, targetType, target, proto, port)
	if err != nil {
		return err
	}
	historical := !cutoff.IsZero() && !flowStart.UTC().Truncate(time.Microsecond).After(cutoff)
	if !inserted {
		if historical {
			return nil
		}
		// Duration transition on an already-sampled flow: no new periodic
		// sample, only the long-tunnel trigger.
		return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, &anomalyTrigger{
			reasons: []string{"beacon_suspected"}, risk: 70, severity: "high",
			evidence: map[string]any{"long_tunnel": true, "duration_sec": durSec},
		}, flowStart)
	}
	prevScore := 0.0
	st, err := e.store.UpdateBeaconStats(ctx, store.BaselineKey{
		NetworkID: host.NetworkID, HostID: host.ID, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port,
	}, flowStart, bc.MinIntervalSec, cutoff, func(st store.BeaconStats) float64 {
		prevScore = st.BeaconScore
		sc := PeriodicityScore(st, bc)
		if longTunnel {
			sc = math.Max(sc, longTunnelScore)
		}
		return sc
	})
	if errors.Is(err, store.ErrNotFound) {
		return nil // baseline suppressed by cardinality cap
	}
	if err != nil {
		return err
	}
	if historical {
		return nil // a pre-dismissal sample never re-raises a dismissed beacon
	}
	periodic := PeriodicityScore(st, bc)
	crossed := periodic >= bc.ScoreThreshold && prevScore < bc.ScoreThreshold
	if !crossed && !longTunnel {
		return nil
	}
	if targetType == "domain" && !longTunnel && !(host.Protected || host.Role == "server" || host.Role == "infra" || host.Role == "iot") {
		// Periodic polling of named services from workstations is common
		// (update checks, telemetry); keep the score without paging anyone.
		return nil
	}
	risk, sev := 70, "high"
	if targetType == "domain" {
		risk, sev = 55, "medium"
	}
	ev := map[string]any{
		"beacon_score":      math.Round(st.BeaconScore*1000) / 1000,
		"samples":           st.Samples,
		"mean_interval_sec": math.Round(st.MeanSec*10) / 10,
		"cv":                math.Round(beaconCV(st)*1000) / 1000,
	}
	if longTunnel {
		ev["long_tunnel"] = true
		ev["duration_sec"] = durSec
	}
	return e.raiseReviewAndAlert(ctx, host, targetType, target, proto, port, &anomalyTrigger{
		reasons: []string{"beacon_suspected"}, risk: risk, severity: sev, evidence: ev,
	}, flowStart)
}

// beaconDismissalCutoff returns the resolved_at of the newest review for the
// exact (host, target_type, target, l4_proto, dst_port) key carrying
// beacon_suspected when an operator dismissed it (status suppressed,
// resolution dismiss), else the zero time. An active, approved, denied or
// host-merged newest review imposes no cooldown.
func (e *Engine) beaconDismissalCutoff(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int) (time.Time, error) {
	items, err := e.store.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{host.NetworkID}, HostID: host.ID,
		Target: target, TargetType: targetType, L4Proto: &proto, DstPort: &port, TriggerReason: "beacon_suspected",
		Order: store.ReviewOrderNewest, Limit: 1})
	if err != nil || len(items) == 0 {
		return time.Time{}, err
	}
	it := items[0]
	if it.HostID != host.ID || it.Target != target || it.TargetType != targetType || it.L4Proto != proto || it.DstPort != port ||
		it.Status != "suppressed" || it.Resolution != beaconDismissResolution || it.ResolvedAt == nil {
		return time.Time{}, nil
	}
	return it.ResolvedAt.UTC().Truncate(time.Microsecond), nil
}

// beaconDismissResolution is policy.ResolveDismiss (not imported: policy
// depends on the store, the correlator must not depend on policy).
const beaconDismissResolution = "dismiss"

// afterReviewCreated runs best-effort side hooks for a newly opened review.
func (e *Engine) afterReviewCreated(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, trig *anomalyTrigger, item *store.ReviewItemRecord, obsAt time.Time) {
	if target == "__cardinality_overflow__" {
		return
	}
	if targetType == "domain" || targetType == "raw_ip" {
		// raw_ip, ids_alert and beacon_suspected reviews on IP targets get
		// RDAP org/ASN + TI context; domain reviews get RDAP age + TI.
		e.enqueueEnrichment(ctx, targetType, target)
	}
	if e.exporter != nil {
		a := ExportedAnomaly{
			NetworkID: host.NetworkID, HostID: host.ID, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port,
			Reasons: trig.reasons, Severity: trig.severity, Risk: trig.risk, ReviewID: item.ID, ObservedAt: obsAt, Evidence: trig.evidence,
		}
		// Inside a batch the export is staged and published only after the
		// transaction commits, so a rolled-back (or retried) attempt never
		// exports a review that does not exist.
		if p, ok := ctx.Value(pendingEnrichKey{}).(*pendingEnrichments); ok && p != nil {
			p.addExport(a)
			return
		}
		_ = e.exporter.ExportAnomaly(ctx, a)
	}
}

type pendingEnrichKey struct{}
type noEnrichEnqueueKey struct{}

// pendingEnrichments collects post-commit side effects raised inside an
// ingest transaction (enrichment requests and external anomaly exports);
// they are published only after the transaction commits and discarded with
// a rolled-back attempt (reset at the start of every attempt).
type pendingEnrichments struct {
	mu      sync.Mutex
	seen    map[string]bool
	items   [][2]string
	exports []ExportedAnomaly
}

func (p *pendingEnrichments) reset() {
	p.mu.Lock()
	p.seen, p.items, p.exports = nil, nil, nil
	p.mu.Unlock()
}

func (p *pendingEnrichments) addExport(a ExportedAnomaly) {
	p.mu.Lock()
	p.exports = append(p.exports, a)
	p.mu.Unlock()
}

func (p *pendingEnrichments) add(targetType, target string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := targetType + "|" + target
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	if p.seen[k] {
		return
	}
	p.seen[k] = true
	p.items = append(p.items, [2]string{targetType, target})
}

// enqueueEnrichment requests a non-forced lookup. Inside an ingest batch the
// request is deferred until commit; inside ApplyEnrichment it is dropped (the
// record being applied is already the freshest result).
func (e *Engine) enqueueEnrichment(ctx context.Context, targetType, target string) {
	if e.enricher == nil || target == "" || target == "__cardinality_overflow__" {
		return
	}
	if skip, _ := ctx.Value(noEnrichEnqueueKey{}).(bool); skip {
		return
	}
	if p, ok := ctx.Value(pendingEnrichKey{}).(*pendingEnrichments); ok && p != nil {
		p.add(targetType, target)
		return
	}
	e.enricher.Enqueue(targetType, target, false)
}

// flushEnrichments publishes the committed side effects staged in p.
func (e *Engine) flushEnrichments(ctx context.Context, p *pendingEnrichments) {
	if p == nil {
		return
	}
	p.mu.Lock()
	items, exports := p.items, p.exports
	p.seen, p.items, p.exports = nil, nil, nil
	p.mu.Unlock()
	if e.enricher != nil {
		for _, it := range items {
			e.enricher.Enqueue(it[0], it[1], false)
		}
	}
	if e.exporter != nil {
		for _, a := range exports {
			_ = e.exporter.ExportAnomaly(ctx, a)
		}
	}
}

// Enrichment-driven risk floors.
const (
	tiHitRisk = 90
	nrdRisk   = 80
)

// enrichmentSummary is the compact, policy-neutral context attached to review
// evidence (and therefore covered by the evidence digest the LLM worker and
// operators bind to). Volatile fields (status, fetch times) are excluded so
// cache refreshes with unchanged content never churn evidence digests.
func enrichmentSummary(rec *store.EnrichmentRecord) map[string]any {
	out := map[string]any{}
	if rec.ASN != "" {
		out["asn"] = rec.ASN
	}
	if rec.Org != "" {
		out["org"] = rec.Org
	}
	if rec.DomainAgeDays != nil {
		out["domain_age_days"] = *rec.DomainAgeDays
	}
	if rec.RegisteredAt != nil {
		out["registered_at"] = rec.RegisteredAt.UTC().Format(time.RFC3339)
	}
	if rec.Registrar != "" {
		out["registrar"] = rec.Registrar
	}
	if ms := decodeTIMatches(rec.TIMatchesJSON); len(ms) > 0 {
		out["ti_matches"] = ms
	}
	if len(out) == 0 {
		return nil
	}
	if rec.RDAPServer != "" {
		out["rdap_server"] = rec.RDAPServer
	}
	if rec.TargetType == "domain" && rec.Target != "" {
		out["registrable_domain"] = rec.Target
	}
	return out
}

type tiMatch struct {
	Indicator string `json:"indicator"`
	Kind      string `json:"kind"`
	Feed      string `json:"feed"`
}

func decodeTIMatches(s string) []tiMatch {
	var out []tiMatch
	if strings.TrimSpace(s) == "" || json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}

// canonicalJSON re-encodes v through a generic decode so map key order and
// typed-vs-decoded struct field order cannot make equal content compare
// unequal (json.Marshal sorts map keys; structs keep field order).
func canonicalJSON(v any) ([]byte, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return nil, false
	}
	out, err := json.Marshal(generic)
	return out, err == nil
}

// sameJSON reports whether a and b have identical canonical JSON content.
func sameJSON(a, b any) bool {
	ab, ok1 := canonicalJSON(a)
	bb, ok2 := canonicalJSON(b)
	return ok1 && ok2 && bytes.Equal(ab, bb)
}

// tiEvaluated reports whether rec carries an authoritative TI verdict (a
// JSON array, possibly empty), as opposed to no TI information at all.
func tiEvaluated(rec *store.EnrichmentRecord) bool {
	t := strings.TrimSpace(rec.TIMatchesJSON)
	if !strings.HasPrefix(t, "[") {
		return false
	}
	var v []json.RawMessage
	return json.Unmarshal([]byte(t), &v) == nil
}

// historicalTIKey holds TI matches that triggered (or were attached to) a
// review earlier but are no longer present in the current feed context. The
// ti_hit trigger reason itself is retained; "enrichment" only ever describes
// the current context.
const historicalTIKey = "ti_matches_historical"

// mergeEnrichmentEvidence folds the current enrichment summary into a review
// evidence map. It returns the new evidence and whether its canonical
// content changed. TI matches that vanished from the current verdict are
// moved to ti_matches_historical instead of being presented as current.
func mergeEnrichmentEvidence(evidence map[string]any, summary map[string]any, tiCurrent bool) (map[string]any, bool) {
	before, _ := canonicalJSON(evidence)
	next := make(map[string]any, len(evidence)+1)
	for k, v := range evidence {
		next[k] = v
	}
	old, _ := next["enrichment"].(map[string]any)
	oldTI, hadTI := old["ti_matches"]
	if hadTI && tiCurrent {
		// Diff individual matches: only those absent from the current
		// verdict move to history; still-active matches stay current.
		current := map[string]bool{}
		if newTI, ok := summary["ti_matches"]; ok {
			for _, m := range anyList(newTI) {
				if b, ok := canonicalJSON(m); ok {
					current[string(b)] = true
				}
			}
		}
		hist, _ := next[historicalTIKey].([]any)
		seen := map[string]bool{}
		for _, h := range hist {
			if b, ok := canonicalJSON(h); ok {
				seen[string(b)] = true
			}
		}
		for _, m := range anyList(oldTI) {
			if b, ok := canonicalJSON(m); ok && !current[string(b)] && !seen[string(b)] {
				seen[string(b)] = true
				hist = append(hist, m)
			}
		}
		if len(hist) > 0 {
			next[historicalTIKey] = hist
		}
	}
	switch {
	case summary != nil:
		next["enrichment"] = summary
	case hadTI && tiCurrent:
		// No current context at all: keep prior non-TI context (e.g. RDAP)
		// but stop presenting stale TI matches as current.
		trimmed := make(map[string]any, len(old))
		for k, v := range old {
			if k != "ti_matches" {
				trimmed[k] = v
			}
		}
		if len(trimmed) == 0 {
			delete(next, "enrichment")
		} else {
			next["enrichment"] = trimmed
		}
	}
	after, _ := canonicalJSON(next)
	return next, !bytes.Equal(before, after)
}

// anyList flattens a decoded or typed JSON list into generic elements.
func anyList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out []any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// maxEvidenceCASAttempts bounds read/merge/CAS retries for one review.
const maxEvidenceCASAttempts = 5

// refreshReviewEvidence merges the current enrichment context into one
// active review with a bounded read/merge/compare-and-swap loop: a lost race
// re-reads the row and re-merges onto the winner's evidence (so neither
// update is lost); a row that is no longer active is skipped; an unchanged
// canonical result is a no-op (no version churn).
func (e *Engine) refreshReviewEvidence(ctx context.Context, it store.ReviewItemRecord, summary map[string]any, tiCurrent bool, now time.Time) error {
	for attempt := 0; attempt < maxEvidenceCASAttempts; attempt++ {
		evidence := map[string]any{}
		_ = json.Unmarshal([]byte(it.EvidenceJSON), &evidence)
		next, changed := mergeEnrichmentEvidence(evidence, summary, tiCurrent)
		if !changed {
			return nil
		}
		evBytes, _ := json.Marshal(next)
		ok, err := e.store.UpdateReviewEvidence(ctx, it.NetworkID, it.ID, it.EvidenceDigest, string(evBytes), store.SHA256Hex(evBytes), now)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		d, err := e.store.GetReviewDetail(ctx, []string{it.NetworkID}, it.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if !store.IsActiveReviewStatus(d.Item.Status) {
			return nil
		}
		it = d.Item
	}
	return fmt.Errorf("apply enrichment: review %s evidence kept changing concurrently", it.ID)
}

// addReviewReasons escalates an active review with new enrichment reasons.
// Reasons, risk and evidence are merged and written together under a
// bounded read/merge/CAS loop (on version + evidence digest), so a
// concurrent evidence or reason write is re-read and merged rather than
// overwritten by the stale pre-read row.
func (e *Engine) addReviewReasons(ctx context.Context, host *store.HostRecord, it store.ReviewItemRecord, reasons []string, risk int, sev string, summary map[string]any, tiCurrent bool, now time.Time) error {
	for attempt := 0; attempt < maxEvidenceCASAttempts; attempt++ {
		var missing []string
		for _, r := range reasons {
			if !slices.Contains(it.TriggerReasons, r) {
				missing = append(missing, r)
			}
		}
		if len(missing) == 0 {
			return e.refreshReviewEvidence(ctx, it, summary, tiCurrent, now)
		}
		evidence := map[string]any{}
		_ = json.Unmarshal([]byte(it.EvidenceJSON), &evidence)
		evidence, _ = mergeEnrichmentEvidence(evidence, summary, tiCurrent)
		evidence["host_id"] = host.ID
		evBytes, _ := json.Marshal(evidence)
		merged := store.MergeStringSlices(it.TriggerReasons, missing)
		newRisk := max(it.RiskScore, risk)
		ok, err := e.store.UpdateReviewReasonsEvidence(ctx, it.NetworkID, it.ID, it.Version, it.EvidenceDigest, merged, newRisk, string(evBytes), store.SHA256Hex(evBytes), now)
		if err != nil {
			return err
		}
		if ok {
			trig := &anomalyTrigger{reasons: missing, risk: newRisk, severity: sev, evidence: evidence}
			return e.enqueueReviewAlert(ctx, host, it.TargetType, it.Target, it.L4Proto, it.DstPort, trig, it.ID, evBytes, now)
		}
		d, err := e.store.GetReviewDetail(ctx, []string{it.NetworkID}, it.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err != nil || !store.IsActiveReviewStatus(d.Item.Status) {
			// Resolved meanwhile: raise a fresh review as before.
			evidence := map[string]any{}
			_ = json.Unmarshal([]byte(it.EvidenceJSON), &evidence)
			evidence, _ = mergeEnrichmentEvidence(evidence, summary, tiCurrent)
			evidence["host_id"] = host.ID
			return e.raiseReviewAndAlert(ctx, host, it.TargetType, it.Target, it.L4Proto, it.DstPort, &anomalyTrigger{
				reasons: missing, risk: max(it.RiskScore, risk), severity: sev, evidence: evidence,
			}, now)
		}
		it = d.Item
	}
	return fmt.Errorf("apply enrichment: review %s kept changing concurrently", it.ID)
}

type reviewKey struct {
	networkID, hostID, proto string
	port                     int
}

// enrichmentPageSize is the keyset page size for enrichment fan-out.
const enrichmentPageSize = 200

// ApplyEnrichment folds an enrichment result for target into reviews.
//
//   - Every active review on target gets the current enrichment summary (ASN,
//     org, domain age, registrar, TI matches) attached to its evidence; TI
//     matches no longer present move to ti_matches_historical.
//   - A threat-intel match raises ti_hit; a domain younger than nrd_days
//     raises newly_registered_domain. Both apply to active reviews on target
//     and, for domains, to every host that has an eligible (non-DNS-only,
//     non-exempt-only) baseline for target, so observe hosts (which never get
//     first_seen reviews) still surface them.
//
// Both fan-outs page through every exact-target row with keyset pagination
// on the immutable id (no truncation). Evidence is host-scoped (host_id is
// part of it), so each host's review carries its own evidence digest.
// Enrichment never writes policy rules.
func (e *Engine) ApplyEnrichment(ctx context.Context, target string, rec *store.EnrichmentRecord) error {
	if rec == nil || len(e.networkIDs) == 0 || target == "" {
		return nil
	}
	targetType := rec.TargetType
	if targetType != "domain" && targetType != "raw_ip" {
		return nil
	}
	// Reviews raised here must not re-enqueue the target they came from.
	ctx = context.WithValue(ctx, noEnrichEnqueueKey{}, true)
	ctx = withBatchTriage(ctx)
	summary := enrichmentSummary(rec)
	tiCurrent := tiEvaluated(rec)

	nrdDays := e.cfg.Enrichment.NRDDays
	if nrdDays <= 0 {
		nrdDays = 30
	}
	var reasons []string
	risk, sev := 0, "high"
	if len(decodeTIMatches(rec.TIMatchesJSON)) > 0 {
		reasons = append(reasons, "ti_hit")
		risk = tiHitRisk
	}
	if targetType == "domain" && rec.Status == "fresh" && rec.DomainAgeDays != nil && *rec.DomainAgeDays < nrdDays {
		reasons = append(reasons, "newly_registered_domain")
		risk = max(risk, nrdRisk)
	}
	if summary == nil && len(reasons) == 0 && !tiCurrent {
		return nil
	}
	now := time.Now().UTC()

	covered := map[reviewKey]bool{}
	for after := ""; ; {
		items, err := e.store.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: e.networkIDs, Target: target, TargetType: targetType,
			ActiveOnly: true, ByID: true, AfterID: after, Limit: enrichmentPageSize})
		if err != nil {
			return err
		}
		for _, it := range items {
			if !store.IsActiveReviewStatus(it.Status) || it.TargetType != targetType || it.Target != target {
				continue
			}
			covered[reviewKey{it.NetworkID, it.HostID, it.L4Proto, it.DstPort}] = true
			var missing []string
			for _, r := range reasons {
				if !slices.Contains(it.TriggerReasons, r) {
					missing = append(missing, r)
				}
			}
			if len(missing) == 0 {
				// No new reason: refresh the context only when it changed.
				if err := e.refreshReviewEvidence(ctx, it, summary, tiCurrent, now); err != nil {
					return err
				}
				continue
			}
			host, err := e.store.CurrentHost(ctx, it.NetworkID, it.HostID)
			if err != nil {
				continue
			}
			if err := e.addReviewReasons(ctx, host, it, reasons, risk, sev, summary, tiCurrent, now); err != nil {
				return err
			}
		}
		if len(items) < enrichmentPageSize {
			break
		}
		after = items[len(items)-1].ID
	}
	if len(reasons) == 0 || targetType != "domain" {
		return nil
	}

	// Hosts that baselined target without an active review (observe mode,
	// or a resolved first_seen) still surface NRD / TI hits. Only baselines
	// with at least one eligible (non-exempt) connection qualify: a
	// source-port-scoped baseline-only exemption is not representable in the
	// aggregate baseline, so exempt sightings mark it exempt_only instead.
	for after := ""; ; {
		bs, err := e.store.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: e.networkIDs, TargetType: "domain", ExactTarget: target,
			FanoutOnly: true, ByID: true, AfterID: after, Limit: enrichmentPageSize})
		if err != nil {
			return err
		}
		for _, b := range bs {
			if b.Target != target || b.SignalSources == "dns" || b.ExemptOnly {
				continue
			}
			k := reviewKey{b.NetworkID, b.HostID, b.L4Proto, b.DstPort}
			if covered[k] {
				continue
			}
			covered[k] = true
			host, err := e.store.CurrentHost(ctx, b.NetworkID, b.HostID)
			if err != nil {
				continue
			}
			// Re-check current exemptions (created after the sighting). The
			// aggregate domain baseline has no destination IP, so a
			// dst_cidrs-scoped exemption cannot be proven to apply here.
			exempt, _, err := e.matchExemptFlow(ctx, b.NetworkID, host, b.L4Proto, netip.Addr{}, 0, b.DstPort)
			if err != nil {
				return err
			}
			if exempt {
				continue // operator-exempted flows never raise reviews
			}
			evidence := map[string]any{
				"host_id":       host.ID,
				"signal":        "enrichment",
				"etld_plus_one": b.ETLDPlusOne,
				"first_seen":    b.FirstSeen.UTC().Format(time.RFC3339),
			}
			if summary != nil {
				evidence["enrichment"] = summary
			}
			if err := e.raiseReviewAndAlert(ctx, host, "domain", target, b.L4Proto, b.DstPort, &anomalyTrigger{
				reasons: reasons, risk: risk, severity: sev, evidence: evidence,
			}, now); err != nil {
				return err
			}
		}
		if len(bs) < enrichmentPageSize {
			break
		}
		after = bs[len(bs)-1].ID
	}
	return nil
}

// RegistrableDomain is exposed for the enricher cache key.
func RegistrableDomain(target string) string {
	if _, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		return "" // IP literals have no registrable domain
	}
	if reg := domain.ETLDPlusOne(target); reg != "" {
		return reg
	}
	return target
}
