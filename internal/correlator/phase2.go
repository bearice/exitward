package correlator

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strings"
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
	if e.enricher != nil && targetType == "domain" {
		e.enricher.Enqueue(targetType, target, false)
	}
	if e.exporter != nil {
		_ = e.exporter.ExportAnomaly(ctx, ExportedAnomaly{
			NetworkID: host.NetworkID, HostID: host.ID, TargetType: targetType, Target: target, L4Proto: proto, DstPort: port,
			Reasons: trig.reasons, Severity: trig.severity, Risk: trig.risk, ReviewID: item.ID, ObservedAt: obsAt, Evidence: trig.evidence,
		})
	}
}

// ApplyEnrichment escalates open reviews for target when enrichment reveals a
// newly registered domain. Enrichment never writes policy rules.
func (e *Engine) ApplyEnrichment(ctx context.Context, target string, rec *store.EnrichmentRecord) error {
	if rec == nil || rec.Status != "fresh" || rec.DomainAgeDays == nil {
		return nil
	}
	nrdDays := e.cfg.Enrichment.NRDDays
	if nrdDays <= 0 {
		nrdDays = 30
	}
	if *rec.DomainAgeDays >= nrdDays || len(e.networkIDs) == 0 {
		return nil
	}
	items, err := e.store.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: e.networkIDs, Target: target, Limit: 50})
	if err != nil {
		return err
	}
	for _, it := range items {
		if !store.IsActiveReviewStatus(it.Status) || it.TargetType != "domain" {
			continue
		}
		already := false
		for _, r := range it.TriggerReasons {
			if r == "newly_registered_domain" {
				already = true
			}
		}
		if already {
			continue
		}
		host, err := e.store.GetHost(ctx, it.NetworkID, it.HostID)
		if err != nil {
			continue
		}
		evidence := map[string]any{}
		_ = json.Unmarshal([]byte(it.EvidenceJSON), &evidence)
		enr := map[string]any{"domain_age_days": *rec.DomainAgeDays, "rdap_server": rec.RDAPServer, "registrable_domain": rec.Target}
		if rec.RegisteredAt != nil {
			enr["registered_at"] = rec.RegisteredAt.UTC().Format(time.RFC3339)
		}
		evidence["enrichment"] = enr
		risk := max(it.RiskScore, 80)
		if err := e.raiseReviewAndAlert(ctx, host, it.TargetType, it.Target, it.L4Proto, it.DstPort, &anomalyTrigger{
			reasons: []string{"newly_registered_domain"}, risk: risk, severity: "high", evidence: evidence,
		}, time.Now().UTC()); err != nil {
			return err
		}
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
