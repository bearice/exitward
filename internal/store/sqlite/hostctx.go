package sqlite

import (
	"context"
	"strings"

	"github.com/bearice/exitward/internal/store"
)

// SummarizeReviews streams every matching review row once (exact counts).
func (s *Store) SummarizeReviews(ctx context.Context, q store.ReviewSummaryQuery) (*store.ReviewSummary, error) {
	sum := store.NewReviewSummary(q)
	where := []string{"network_id = ?"}
	args := []any{q.NetworkID}
	if len(q.Statuses) > 0 {
		ph, sargs := inClause(q.Statuses)
		where = append(where, "status IN ("+ph+")")
		args = append(args, sargs...)
	}
	if q.HostID != "" {
		where = append(where, "host_id = ?")
		args = append(args, q.HostID)
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT host_id, status, risk_score, trigger_reasons_json, occurrence_count,
		       CASE WHEN EXISTS (SELECT 1 FROM json_each(review_items.trigger_reasons_json) WHERE value = 'ids_alert') THEN evidence_json ELSE '' END
		FROM review_items WHERE `+strings.Join(where, " AND "), args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r store.ReviewSummaryRow
		var reasons string
		if err := rows.Scan(&r.HostID, &r.Status, &r.RiskScore, &reasons, &r.OccurrenceCount, &r.EvidenceJSON); err != nil {
			rows.Close()
			return nil, err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasons)
		sum.Add(r)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sum.Finish(func(hostID string) (string, string) {
		var name, role string
		_ = s.readExec(ctx).QueryRowContext(ctx, `SELECT display_name, role FROM hosts WHERE network_id = ? AND id = ?`, q.NetworkID, hostID).Scan(&name, &role)
		return name, role
	}), nil
}

// maxCorrelationScan bounds how many in-window host signals are examined
// when correlating external signals with one review item.
const maxCorrelationScan = 500

// correlatedSignals returns the external signals relevant to r (see
// store.CorrelateSignals), scanning only the review's time window.
func (s *Store) correlatedSignals(ctx context.Context, r store.ReviewItemRecord, limit int) ([]store.ExternalSignalRecord, string, error) {
	from, to := store.ReviewSignalWindow(r)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at, suppressed_by
		FROM external_signals
		WHERE network_id = ? AND host_id = ? AND suppressed_by = '' AND observed_at >= ? AND observed_at <= ?
		ORDER BY observed_at DESC
		LIMIT ?`, r.NetworkID, r.HostID, store.FormatTime(from), store.FormatTime(to), maxCorrelationScan)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	all := make([]store.ExternalSignalRecord, 0)
	for rows.Next() {
		var sg store.ExternalSignalRecord
		var oAt string
		if err := rows.Scan(&sg.ID, &sg.AgentID, &sg.SensorInstanceID, &sg.SensorRunID, &sg.SourceEventID, &sg.NetworkID, &sg.HostID,
			&sg.Source, &sg.SignalType, &sg.SensorFlowID, &sg.Indicator, &sg.Domain, &sg.DomainSource, &sg.Severity, &sg.SignatureOrScenario,
			&sg.RawSummaryJSON, &oAt, &sg.SuppressedBy); err != nil {
			return nil, "", err
		}
		sg.ObservedAt = store.ParseTime(oAt)
		all = append(all, sg)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	out, match := store.CorrelateSignals(r, all, limit)
	return out, match, nil
}
