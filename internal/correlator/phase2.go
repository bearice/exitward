package correlator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
func (e *Engine) scoreBeacon(ctx context.Context, host *store.HostRecord, targetType, target, proto string, port int, flowStart time.Time, durSec int, inserted bool) error {
	if !inserted || host == nil {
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
	longTunnel := targetType == "raw_ip" && durSec >= bc.LongTunnelSec
	prevScore := 0.0
	st, err := e.store.UpdateBeaconStats(ctx, store.BaselineKey{
		NetworkID: host.NetworkID, HostID: host.ID, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port,
	}, flowStart, bc.MinIntervalSec, func(st store.BeaconStats) float64 {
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
		_ = e.exporter.ExportAnomaly(ctx, ExportedAnomaly{
			NetworkID: host.NetworkID, HostID: host.ID, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port,
			Reasons: trig.reasons, Severity: trig.severity, Risk: trig.risk, ReviewID: item.ID, ObservedAt: obsAt, Evidence: trig.evidence,
		})
	}
}

type pendingEnrichKey struct{}
type noEnrichEnqueueKey struct{}

// pendingEnrichments collects enrichment requests raised inside an ingest
// transaction; they are enqueued only after the transaction commits.
type pendingEnrichments struct {
	mu    sync.Mutex
	seen  map[string]bool
	items [][2]string
}

func (p *pendingEnrichments) reset() {
	p.mu.Lock()
	p.seen, p.items = nil, nil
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

func (e *Engine) flushEnrichments(p *pendingEnrichments) {
	if e.enricher == nil || p == nil {
		return
	}
	p.mu.Lock()
	items := p.items
	p.seen, p.items = nil, nil
	p.mu.Unlock()
	for _, it := range items {
		e.enricher.Enqueue(it[0], it[1], false)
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

// sameJSON reports whether a and b marshal identically.
func sameJSON(a, b any) bool {
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

type reviewKey struct {
	networkID, hostID, proto string
	port                     int
}

// ApplyEnrichment folds an enrichment result for target into reviews.
//
//   - Every active review on target gets the enrichment summary (ASN, org,
//     domain age, registrar, TI matches) attached to its evidence.
//   - A threat-intel match raises ti_hit; a domain younger than nrd_days
//     raises newly_registered_domain. Both apply to active reviews on target
//     and, for domains, to every host that has baselined target, so observe
//     hosts (which never get first_seen reviews) still surface them.
//
// Evidence is host-scoped (host_id is part of it), so each host's review
// carries its own evidence digest. Enrichment never writes policy rules.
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
	if summary == nil && len(reasons) == 0 {
		return nil
	}
	now := time.Now().UTC()

	items, err := e.store.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: e.networkIDs, Target: target, Limit: 200})
	if err != nil {
		return err
	}
	covered := map[reviewKey]bool{}
	for _, it := range items {
		if !store.IsActiveReviewStatus(it.Status) || it.TargetType != targetType {
			continue
		}
		covered[reviewKey{it.NetworkID, it.HostID, it.L4Proto, it.DstPort}] = true
		evidence := map[string]any{}
		_ = json.Unmarshal([]byte(it.EvidenceJSON), &evidence)
		var missing []string
		for _, r := range reasons {
			if !slices.Contains(it.TriggerReasons, r) {
				missing = append(missing, r)
			}
		}
		if len(missing) == 0 {
			// No new reason: attach (or refresh) the enrichment context only
			// when it actually changed, so digests stay stable.
			if summary == nil || sameJSON(evidence["enrichment"], summary) {
				continue
			}
			evidence["enrichment"] = summary
			evBytes, _ := json.Marshal(evidence)
			if _, err := e.store.UpdateReviewEvidence(ctx, it.NetworkID, it.ID, it.EvidenceDigest, string(evBytes), store.SHA256Hex(evBytes), now); err != nil {
				return err
			}
			continue
		}
		host, err := e.store.CurrentHost(ctx, it.NetworkID, it.HostID)
		if err != nil {
			continue
		}
		evidence["host_id"] = host.ID
		if summary != nil {
			evidence["enrichment"] = summary
		}
		if err := e.raiseReviewAndAlert(ctx, host, it.TargetType, it.Target, it.L4Proto, it.DstPort, &anomalyTrigger{
			reasons: missing, risk: max(it.RiskScore, risk), severity: sev, evidence: evidence,
		}, now); err != nil {
			return err
		}
	}
	if len(reasons) == 0 || targetType != "domain" {
		return nil
	}

	// Hosts that baselined target without an active review (observe mode,
	// or a resolved first_seen) still surface NRD / TI hits.
	baselines, err := e.domainBaselines(ctx, target)
	if err != nil {
		return err
	}
	for _, b := range baselines {
		k := reviewKey{b.NetworkID, b.HostID, b.L4Proto, b.DstPort}
		if covered[k] {
			continue
		}
		covered[k] = true
		host, err := e.store.CurrentHost(ctx, b.NetworkID, b.HostID)
		if err != nil {
			continue
		}
		exempt, _, err := e.matchExemptFlow(ctx, b.NetworkID, host, b.L4Proto, 0, b.DstPort)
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
	return nil
}

// maxEnrichmentBaselines bounds how many baselines one enrichment result may
// escalate.
const maxEnrichmentBaselines = 1000

// domainBaselines lists baselines whose target is exactly target, skipping
// DNS-only sightings (lookups without a connection never raise reviews).
func (e *Engine) domainBaselines(ctx context.Context, target string) ([]store.BaselineRecord, error) {
	var out []store.BaselineRecord
	const page = 200
	for off := 0; off < maxEnrichmentBaselines; off += page {
		bs, err := e.store.ListBaselines(ctx, store.BaselineQuery{NetworkIDs: e.networkIDs, TargetType: "domain", Search: target, Limit: page, Offset: off})
		if err != nil {
			return nil, err
		}
		for _, b := range bs {
			if b.Target != target || b.SignalSources == "dns" {
				continue
			}
			out = append(out, b)
		}
		if len(bs) < page {
			break
		}
	}
	return out, nil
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
