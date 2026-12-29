package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/bearice/exitward/internal/store"
)

// SummarizeReviews streams every matching review row once (exact counts).
func (s *Store) SummarizeReviews(ctx context.Context, q store.ReviewSummaryQuery) (*store.ReviewSummary, error) {
	sum := store.NewReviewSummary(q)
	where := []string{"network_id = $1"}
	args := []any{q.NetworkID}
	if len(q.Statuses) > 0 {
		args = append(args, q.Statuses)
		where = append(where, fmt.Sprintf("status = ANY($%d)", len(args)))
	}
	if q.HostID != "" {
		args = append(args, q.HostID)
		where = append(where, fmt.Sprintf("host_id = $%d", len(args)))
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT host_id, status, risk_score, trigger_reasons_json::text, occurrence_count,
		       CASE WHEN trigger_reasons_json ? 'ids_alert' THEN evidence_json::text ELSE '' END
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
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sum.Finish(func(hostID string) (string, string) {
		var name, role string
		_ = s.db(ctx).QueryRow(ctx, `SELECT display_name, role FROM hosts WHERE network_id = $1 AND id = $2`, q.NetworkID, hostID).Scan(&name, &role)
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
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json::text, observed_at, suppressed_by
		FROM external_signals
		WHERE network_id = $1 AND host_id = $2 AND suppressed_by = '' AND observed_at >= $3 AND observed_at <= $4
		ORDER BY observed_at DESC LIMIT $5`, r.NetworkID, r.HostID, from.UTC(), to.UTC(), maxCorrelationScan)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	all := make([]store.ExternalSignalRecord, 0)
	for rows.Next() {
		var sg store.ExternalSignalRecord
		if err := rows.Scan(&sg.ID, &sg.AgentID, &sg.SensorInstanceID, &sg.SensorRunID, &sg.SourceEventID, &sg.NetworkID, &sg.HostID,
			&sg.Source, &sg.SignalType, &sg.SensorFlowID, &sg.Indicator, &sg.Domain, &sg.DomainSource, &sg.Severity, &sg.SignatureOrScenario,
			&sg.RawSummaryJSON, &sg.ObservedAt, &sg.SuppressedBy); err != nil {
			return nil, "", err
		}
		all = append(all, sg)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	out, match := store.CorrelateSignals(r, all, limit)
	return out, match, nil
}
