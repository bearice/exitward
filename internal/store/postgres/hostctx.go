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

const pgSignalCols = `id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json::text, observed_at, suppressed_by`

// correlatedSignals returns the external signals relevant to r: target
// matches (filtered in SQL before the limit, so any number of newer
// unrelated signals cannot hide them), else (l4_proto, dst_port) matches
// with both protocols known and equal, inside the review window. Ordering is
// deterministic (observed_at DESC, id DESC).
func (s *Store) correlatedSignals(ctx context.Context, r store.ReviewItemRecord, limit int) ([]store.ExternalSignalRecord, string, error) {
	from, to := store.ReviewSignalWindow(r)
	base := `SELECT ` + pgSignalCols + ` FROM external_signals
		WHERE network_id = $1 AND host_id = $2 AND suppressed_by = '' AND observed_at >= $3 AND observed_at <= $4 AND `
	if target := store.ReviewSignalTarget(r); target != "" {
		sigs, err := s.querySignals(ctx, base+`(LOWER(BTRIM(indicator)) = $5 OR LOWER(BTRIM(domain)) = $5
			OR LOWER(BTRIM(COALESCE(raw_summary_json->>'dst_ip', ''))) = $5
			OR LOWER(BTRIM(COALESCE(raw_summary_json->>'domain', ''))) = $5)
			ORDER BY observed_at DESC, id DESC LIMIT $6`, r.NetworkID, r.HostID, from.UTC(), to.UTC(), target, limit)
		if err != nil {
			return nil, "", err
		}
		if sigs = store.FilterSignals(r, sigs, store.SignalMatchesTarget); len(sigs) > 0 {
			return sigs, store.SignalMatchTarget, nil
		}
	}
	if proto := store.ReviewSignalProto(r); proto != "" && r.DstPort > 0 {
		sigs, err := s.querySignals(ctx, base+`(CASE WHEN jsonb_typeof(raw_summary_json->'dst_port') = 'number' THEN (raw_summary_json->>'dst_port')::numeric END) = $5
			AND LOWER(BTRIM(COALESCE(raw_summary_json->>'l4_proto', ''))) = $6
			ORDER BY observed_at DESC, id DESC LIMIT $7`, r.NetworkID, r.HostID, from.UTC(), to.UTC(), r.DstPort, proto, limit)
		if err != nil {
			return nil, "", err
		}
		if sigs = store.FilterSignals(r, sigs, store.SignalMatchesPort); len(sigs) > 0 {
			return sigs, store.SignalMatchPort, nil
		}
	}
	return []store.ExternalSignalRecord{}, store.SignalMatchNone, nil
}

func (s *Store) querySignals(ctx context.Context, q string, args ...any) ([]store.ExternalSignalRecord, error) {
	rows, err := s.db(ctx).Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ExternalSignalRecord, 0)
	for rows.Next() {
		var sg store.ExternalSignalRecord
		if err := rows.Scan(&sg.ID, &sg.AgentID, &sg.SensorInstanceID, &sg.SensorRunID, &sg.SourceEventID, &sg.NetworkID, &sg.HostID,
			&sg.Source, &sg.SignalType, &sg.SensorFlowID, &sg.Indicator, &sg.Domain, &sg.DomainSource, &sg.Severity, &sg.SignatureOrScenario,
			&sg.RawSummaryJSON, &sg.ObservedAt, &sg.SuppressedBy); err != nil {
			return nil, err
		}
		out = append(out, sg)
	}
	return out, rows.Err()
}
