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

const sqliteSignalCols = `id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at, suppressed_by`

// correlatedSignals returns the external signals relevant to r: target
// matches (filtered in SQL before the limit, so any number of newer
// unrelated signals cannot hide them), else (l4_proto, dst_port) matches
// with both protocols known and equal, inside the review window. Ordering is
// deterministic (observed_at DESC, id DESC).
func (s *Store) correlatedSignals(ctx context.Context, r store.ReviewItemRecord, limit int) ([]store.ExternalSignalRecord, string, error) {
	from, to := store.ReviewSignalWindow(r)
	base := `SELECT ` + sqliteSignalCols + ` FROM external_signals
		WHERE network_id = ? AND host_id = ? AND suppressed_by = '' AND observed_at >= ? AND observed_at <= ? AND `
	args := []any{r.NetworkID, r.HostID, store.FormatTime(from), store.FormatTime(to)}
	if target := store.ReviewSignalTarget(r); target != "" {
		sigs, err := s.querySignals(ctx, base+`(LOWER(TRIM(indicator)) = ? OR LOWER(TRIM(domain)) = ?
			OR LOWER(TRIM(COALESCE(CASE WHEN json_valid(raw_summary_json) THEN json_extract(raw_summary_json, '$.dst_ip') END, ''))) = ?
			OR LOWER(TRIM(COALESCE(CASE WHEN json_valid(raw_summary_json) THEN json_extract(raw_summary_json, '$.domain') END, ''))) = ?)
			ORDER BY observed_at DESC, id DESC LIMIT ?`, append(args, target, target, target, target, limit)...)
		if err != nil {
			return nil, "", err
		}
		if sigs = store.FilterSignals(r, sigs, store.SignalMatchesTarget); len(sigs) > 0 {
			return sigs, store.SignalMatchTarget, nil
		}
	}
	if proto := store.ReviewSignalProto(r); proto != "" && r.DstPort > 0 {
		sigs, err := s.querySignals(ctx, base+`(CASE WHEN json_valid(raw_summary_json) THEN CASE WHEN json_type(raw_summary_json, '$.dst_port') = 'integer' THEN json_extract(raw_summary_json, '$.dst_port') END END) = ?
			AND LOWER(TRIM(COALESCE(CASE WHEN json_valid(raw_summary_json) THEN json_extract(raw_summary_json, '$.l4_proto') END, ''))) = ?
			ORDER BY observed_at DESC, id DESC LIMIT ?`, append(args, r.DstPort, proto, limit)...)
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
	rows, err := s.readExec(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ExternalSignalRecord, 0)
	for rows.Next() {
		var sg store.ExternalSignalRecord
		var oAt string
		if err := rows.Scan(&sg.ID, &sg.AgentID, &sg.SensorInstanceID, &sg.SensorRunID, &sg.SourceEventID, &sg.NetworkID, &sg.HostID,
			&sg.Source, &sg.SignalType, &sg.SensorFlowID, &sg.Indicator, &sg.Domain, &sg.DomainSource, &sg.Severity, &sg.SignatureOrScenario,
			&sg.RawSummaryJSON, &oAt, &sg.SuppressedBy); err != nil {
			return nil, err
		}
		sg.ObservedAt = store.ParseTime(oAt)
		out = append(out, sg)
	}
	return out, rows.Err()
}
