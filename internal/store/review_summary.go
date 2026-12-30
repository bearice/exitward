package store

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ReviewSIDAttributionNote explains what by_ids_sid counts.
const ReviewSIDAttributionNote = "by_ids_sid groups ids_alert review items by the SID in each review's current (winning, highest-risk) evidence snapshot " +
	"(evidence.sid, else a 'SID:<n>' signature prefix). count is review items, not raw IDS signals; total_occurrences is each review's " +
	"occurrence_count, which covers every trigger and SID the review absorbed, so a review that merged several SIDs is attributed only " +
	"to its winning one. sid 0 means the snapshot names no SID (see unattributed_ids_reviews); use list_review_items / get_review_detail for per-signal detail."

// NewReviewSummary starts an exact review aggregate for q (dialect-neutral:
// both stores stream every matching row into Add and then call Finish).
func NewReviewSummary(q ReviewSummaryQuery) *ReviewSummary {
	return &ReviewSummary{
		NetworkID:   q.NetworkID,
		Statuses:    append([]string{}, q.Statuses...),
		ByStatus:    map[string]int{},
		ByHost:      []ReviewHostCount{},
		ByIDSSID:    []ReviewSIDCount{},
		TopN:        NormalizeLimit(q.TopN, 20, 100),
		byHostAll:   map[string]*ReviewHostCount{},
		bySIDAll:    map[string]*sidAcc{},
		byReasonAll: map[string]*ReviewReasonCount{},

		SIDAttributionNote: ReviewSIDAttributionNote,
	}
}

// ReviewSummaryRow is one streamed review row. EvidenceJSON is only needed
// for ids_alert reviews (the SID/signature source).
type ReviewSummaryRow struct {
	HostID          string
	Status          string
	RiskScore       int
	TriggerReasons  []string
	OccurrenceCount int64
	EvidenceJSON    string
}

// Add folds one review row into the aggregate.
func (s *ReviewSummary) Add(r ReviewSummaryRow) {
	s.Total++
	s.ByStatus[r.Status]++
	h := s.byHostAll[r.HostID]
	if h == nil {
		h = &ReviewHostCount{HostID: r.HostID}
		s.byHostAll[r.HostID] = h
	}
	h.Count++
	h.TotalOccurrences += r.OccurrenceCount
	h.MaxRisk = max(h.MaxRisk, r.RiskScore)
	ids := false
	seen := map[string]struct{}{}
	for _, reason := range r.TriggerReasons {
		if _, dup := seen[reason]; dup {
			continue
		}
		seen[reason] = struct{}{}
		rc := s.byReasonAll[reason]
		if rc == nil {
			rc = &ReviewReasonCount{TriggerReason: reason}
			s.byReasonAll[reason] = rc
		}
		rc.Count++
		rc.MaxRisk = max(rc.MaxRisk, r.RiskScore)
		if reason == "ids_alert" {
			ids = true
		}
	}
	if !ids {
		return
	}
	s.IDSReviewCount++
	sid, sig := ReviewEvidenceSID(r.EvidenceJSON)
	if sid == 0 {
		s.UnattributedIDSReviews++
	}
	key := "sig:" + sig
	if sid > 0 {
		key = "sid:" + strconv.Itoa(sid)
	}
	a := s.bySIDAll[key]
	if a == nil {
		a = &sidAcc{ReviewSIDCount: ReviewSIDCount{SID: sid, Signature: sig}, hosts: map[string]struct{}{}}
		s.bySIDAll[key] = a
	}
	if a.Signature == "" {
		a.Signature = sig
	}
	a.Count++
	a.TotalOccurrences += r.OccurrenceCount
	a.MaxRisk = max(a.MaxRisk, r.RiskScore)
	a.hosts[r.HostID] = struct{}{}
}

// Finish sorts and truncates the groupings; lookup (optional) supplies
// display_name/role for the returned top hosts.
func (s *ReviewSummary) Finish(lookup func(hostID string) (displayName, role string)) *ReviewSummary {
	s.HostCount = len(s.byHostAll)
	hosts := make([]ReviewHostCount, 0, len(s.byHostAll))
	for _, h := range s.byHostAll {
		hosts = append(hosts, *h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Count != hosts[j].Count {
			return hosts[i].Count > hosts[j].Count
		}
		if hosts[i].MaxRisk != hosts[j].MaxRisk {
			return hosts[i].MaxRisk > hosts[j].MaxRisk
		}
		return hosts[i].HostID < hosts[j].HostID
	})
	if len(hosts) > s.TopN {
		hosts = hosts[:s.TopN]
	}
	if lookup != nil {
		for i := range hosts {
			hosts[i].DisplayName, hosts[i].Role = lookup(hosts[i].HostID)
		}
	}
	s.ByHost = hosts

	reasons := make([]ReviewReasonCount, 0, len(s.byReasonAll))
	for _, r := range s.byReasonAll {
		reasons = append(reasons, *r)
	}
	sort.Slice(reasons, func(i, j int) bool {
		if reasons[i].Count != reasons[j].Count {
			return reasons[i].Count > reasons[j].Count
		}
		return reasons[i].TriggerReason < reasons[j].TriggerReason
	})
	s.ByTriggerReason = reasons

	sids := make([]ReviewSIDCount, 0, len(s.bySIDAll))
	for _, a := range s.bySIDAll {
		a.HostCount = len(a.hosts)
		sids = append(sids, a.ReviewSIDCount)
	}
	sort.Slice(sids, func(i, j int) bool {
		if sids[i].Count != sids[j].Count {
			return sids[i].Count > sids[j].Count
		}
		if sids[i].TotalOccurrences != sids[j].TotalOccurrences {
			return sids[i].TotalOccurrences > sids[j].TotalOccurrences
		}
		if sids[i].SID != sids[j].SID {
			return sids[i].SID < sids[j].SID
		}
		return sids[i].Signature < sids[j].Signature
	})
	if len(sids) > s.TopN {
		sids = sids[:s.TopN]
	}
	s.ByIDSSID = sids
	return s
}

// ReviewEvidenceSID extracts the IDS SID and signature from an ids_alert
// review's evidence: the explicit "sid" field (recorded since v0.3.x), else
// a "SID:<n> ..." signature prefix. sid is 0 when unknown.
func ReviewEvidenceSID(evidenceJSON string) (int, string) {
	var ev map[string]any
	if json.Unmarshal([]byte(evidenceJSON), &ev) != nil {
		return 0, ""
	}
	sig, _ := ev["signature"].(string)
	sig = strings.TrimSpace(sig)
	sid := 0
	switch v := ev["sid"].(type) {
	case float64:
		sid = int(v)
	case string:
		sid, _ = strconv.Atoi(strings.TrimSpace(v))
	}
	if sid <= 0 && strings.HasPrefix(sig, "SID:") {
		if f := strings.Fields(strings.TrimPrefix(sig, "SID:")); len(f) > 0 {
			sid, _ = strconv.Atoi(f[0])
		}
	}
	if sid < 0 {
		sid = 0
	}
	if len(sig) > 256 {
		sig = sig[:256]
	}
	return sid, sig
}

// ---------------------------------------------------------------- signal correlation

// ReviewSignalWindowPad widens a review's [created_at, last activity]
// interval when correlating external signals.
const ReviewSignalWindowPad = 15 * time.Minute

// ReviewSignalWindow returns the time window used to correlate external
// signals with r.
func ReviewSignalWindow(r ReviewItemRecord) (time.Time, time.Time) {
	end := r.UpdatedAt
	if r.ResolvedAt != nil && r.ResolvedAt.After(end) {
		end = *r.ResolvedAt
	}
	if end.Before(r.CreatedAt) {
		end = r.CreatedAt
	}
	return r.CreatedAt.Add(-ReviewSignalWindowPad), end.Add(ReviewSignalWindowPad)
}

// ReviewSignalLimit bounds the correlated signals returned with one review.
const ReviewSignalLimit = 20

// Signal correlation tiers reported as ReviewDetail.ExternalSignalsMatch.
// There is deliberately no protocol/port-only tier: same-port alerts for
// other targets of the host are unrelated noise, not review evidence.
const (
	SignalMatchTarget       = "target"
	SignalMatchSensorFlowID = "sensor_flow_id"
	SignalMatchNone         = "none"
)

// ReviewSignalTarget is the canonical (trimmed, lowercased) review target
// compared against signal indicator / domain / raw dst_ip / raw domain.
func ReviewSignalTarget(r ReviewItemRecord) string {
	return strings.ToLower(strings.TrimSpace(r.Target))
}

// ReviewSensorFlowID returns the sensor_flow_id recorded in r's evidence
// (the connection that last raised or updated the review), or "".
func ReviewSensorFlowID(r ReviewItemRecord) string {
	var ev struct {
		SensorFlowID any `json:"sensor_flow_id"`
	}
	if json.Unmarshal([]byte(r.EvidenceJSON), &ev) != nil {
		return ""
	}
	if s, ok := ev.SensorFlowID.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

type rawSignalSummary struct {
	DstIP  string `json:"dst_ip"`
	Domain string `json:"domain"`
}

// SignalMatchesTarget reports whether sg's indicator, domain, raw dst_ip or
// raw domain equals r's target. Both stores apply the same predicate in SQL
// (before the result limit); this is the dialect-neutral definition.
func SignalMatchesTarget(r ReviewItemRecord, sg ExternalSignalRecord) bool {
	target := ReviewSignalTarget(r)
	if target == "" {
		return false
	}
	var raw rawSignalSummary
	_ = json.Unmarshal([]byte(sg.RawSummaryJSON), &raw)
	for _, v := range []string{sg.Indicator, sg.Domain, raw.DstIP, raw.Domain} {
		if strings.ToLower(strings.TrimSpace(v)) == target {
			return true
		}
	}
	return false
}

// SignalMatchesSensorFlowID reports whether sg was raised on the exact
// sensor flow recorded in r's evidence.
func SignalMatchesSensorFlowID(r ReviewItemRecord, sg ExternalSignalRecord) bool {
	id := ReviewSensorFlowID(r)
	return id != "" && sg.SensorFlowID == id
}

// SignalMatchesReview is the full correlation predicate (exact target or
// exact sensor_flow_id).
func SignalMatchesReview(r ReviewItemRecord, sg ExternalSignalRecord) bool {
	return SignalMatchesTarget(r, sg) || SignalMatchesSensorFlowID(r, sg)
}

// SignalMatchTier labels correlated signals: "target" when any matches the
// review target, else "sensor_flow_id", else "none".
func SignalMatchTier(r ReviewItemRecord, signals []ExternalSignalRecord) string {
	if len(signals) == 0 {
		return SignalMatchNone
	}
	for _, sg := range signals {
		if SignalMatchesTarget(r, sg) {
			return SignalMatchTarget
		}
	}
	return SignalMatchSensorFlowID
}

// FilterSignals keeps the signals satisfying match (defensive re-check of the
// SQL predicate), preserving order.
func FilterSignals(r ReviewItemRecord, signals []ExternalSignalRecord, match func(ReviewItemRecord, ExternalSignalRecord) bool) []ExternalSignalRecord {
	out := make([]ExternalSignalRecord, 0, len(signals))
	for _, sg := range signals {
		if match(r, sg) {
			out = append(out, sg)
		}
	}
	return out
}
