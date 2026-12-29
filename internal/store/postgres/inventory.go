package postgres

import (
	"context"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// EnsureObservedHost inserts an auto-created inventory host if absent.
func (s *Store) EnsureObservedHost(ctx context.Context, h store.HostRecord) (bool, error) {
	h = store.NormalizeObservedHost(h)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO network_state (network_id, state_version) VALUES ($1, 0) ON CONFLICT DO NOTHING`, h.NetworkID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (network_id, id) DO NOTHING`,
		h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, h.Protected, h.AgentAutonomy, h.Notes, h.NameSource,
		h.CreatedAt.UTC(), h.UpdatedAt.UTC())
	if err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// SetObservedHostName applies a DHCP hostname to an auto-named, unlocked host.
func (s *Store) SetObservedHostName(ctx context.Context, networkID, hostID, name string, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE hosts SET display_name = $1, name_source = 'dhcp', updated_at = $2
		WHERE network_id = $3 AND id = $4 AND NOT mode_locked
		  AND name_source IN ('auto', 'dhcp') AND display_name <> $1`,
		name, at.UTC(), networkID, hostID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *policyTx) SetHostProfile(ctx context.Context, networkID, hostID, displayName, role, notes string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `
		UPDATE hosts SET display_name = $1, role = $2, notes = $3, name_source = 'operator', updated_at = $4
		WHERE network_id = $5 AND id = $6`, displayName, role, notes, at.UTC(), networkID, hostID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) MergeHost(ctx context.Context, networkID, sourceID, targetID string, at time.Time) (store.MergeHostStats, error) {
	var st store.MergeHostStats
	if sourceID == targetID {
		return st, store.ErrNotFound
	}
	// Lock both host rows (stable order) so concurrent merges/renames serialize.
	rows, err := p.tx.Query(ctx, `SELECT id FROM hosts WHERE network_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE`, networkID, []string{sourceID, targetID})
	if err != nil {
		return st, err
	}
	found := 0
	for rows.Next() {
		found++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return st, err
	}
	if found != 2 {
		return st, store.ErrNotFound
	}
	now := at.UTC()
	exec := func(dst *int64, q string, args ...any) error {
		tag, err := p.tx.Exec(ctx, q, args...)
		if err != nil {
			return err
		}
		if dst != nil {
			*dst += tag.RowsAffected()
		}
		return nil
	}

	// 1. Address bindings: per-IP intervals never overlap across hosts.
	if err := exec(&st.BindingsMoved, `UPDATE host_address_bindings SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 2. Baselines: aggregate key collisions into the target row first.
	type pair struct{ sid, tid, sSrc, tSrc string }
	collect := func(q string, args ...any) ([]pair, error) {
		rs, err := p.tx.Query(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		defer rs.Close()
		var out []pair
		for rs.Next() {
			var pr pair
			if err := rs.Scan(&pr.sid, &pr.tid, &pr.sSrc, &pr.tSrc); err != nil {
				return nil, err
			}
			out = append(out, pr)
		}
		return out, rs.Err()
	}
	pairs, err := collect(`
		SELECT s.id, t.id, s.signal_sources, t.signal_sources
		FROM egress_baselines s
		JOIN egress_baselines t
		  ON t.network_id = s.network_id AND t.host_id = $1 AND t.target_type = s.target_type
		 AND t.target = s.target AND t.l4_proto = s.l4_proto AND t.dst_port = s.dst_port
		WHERE s.network_id = $2 AND s.host_id = $3`, targetID, networkID, sourceID)
	if err != nil {
		return st, err
	}
	for _, pr := range pairs {
		if err := exec(nil, `
			UPDATE egress_baselines t SET
				signal_sources = $1,
				first_seen = LEAST(t.first_seen, s.first_seen),
				last_seen = GREATEST(t.last_seen, s.last_seen),
				hit_count = t.hit_count + s.hit_count,
				bytes_out_total = t.bytes_out_total + s.bytes_out_total,
				bytes_in_total = t.bytes_in_total + s.bytes_in_total,
				max_flow_duration_sec = GREATEST(t.max_flow_duration_sec, s.max_flow_duration_sec),
				beacon_score = GREATEST(t.beacon_score, s.beacon_score),
				beacon_last_start = CASE WHEN s.beacon_samples > t.beacon_samples THEN s.beacon_last_start ELSE t.beacon_last_start END,
				beacon_mean_sec = CASE WHEN s.beacon_samples > t.beacon_samples THEN s.beacon_mean_sec ELSE t.beacon_mean_sec END,
				beacon_m2 = CASE WHEN s.beacon_samples > t.beacon_samples THEN s.beacon_m2 ELSE t.beacon_m2 END,
				beacon_samples = GREATEST(t.beacon_samples, s.beacon_samples)
			FROM egress_baselines s
			WHERE t.id = $2 AND s.id = $3`,
			store.MergeCSV(pr.tSrc, pr.sSrc), pr.tid, pr.sid); err != nil {
			return st, err
		}
		if err := exec(&st.BaselinesMerged, `DELETE FROM egress_baselines WHERE id = $1`, pr.sid); err != nil {
			return st, err
		}
	}
	if err := exec(&st.BaselinesMoved, `UPDATE egress_baselines SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 3. Reviews: fold colliding active reviews into the target's active review.
	rpairs, err := collect(`
		SELECT s.id, t.id, s.trigger_reasons_json::text, t.trigger_reasons_json::text
		FROM review_items s
		JOIN review_items t
		  ON t.network_id = s.network_id AND t.host_id = $1 AND t.target_type = s.target_type
		 AND t.target = s.target AND t.l4_proto = s.l4_proto AND t.dst_port = s.dst_port
		 AND t.status IN ('new', 'enriching', 'agent_triaged', 'needs_human')
		WHERE s.network_id = $2 AND s.host_id = $3 AND s.status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
		targetID, networkID, sourceID)
	if err != nil {
		return st, err
	}
	for _, pr := range rpairs {
		reasons := store.MarshalStringSlice(store.MergeStringSlices(store.UnmarshalStringSlice(pr.tSrc), store.UnmarshalStringSlice(pr.sSrc)))
		if err := exec(nil, `
			UPDATE review_items t SET
				trigger_reasons_json = $1::jsonb,
				occurrence_count = t.occurrence_count + s.occurrence_count,
				risk_score = GREATEST(t.risk_score, s.risk_score),
				created_at = LEAST(t.created_at, s.created_at),
				version = t.version + 1,
				updated_at = $2
			FROM review_items s
			WHERE t.id = $3 AND s.id = $4`, reasons, now, pr.tid, pr.sid); err != nil {
			return st, err
		}
		if err := exec(&st.ReviewsMerged, `
			UPDATE review_items SET status = 'suppressed', resolution = 'merged', resolution_note = $1,
				resolved_at = $2, resolved_by = 'merge_host', version = version + 1, updated_at = $2
			WHERE id = $3`, "merged into review "+pr.tid, now, pr.sid); err != nil {
			return st, err
		}
	}
	if err := exec(&st.ReviewsMoved, `UPDATE review_items SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 4. Evidence tables and host-scoped rules.
	if err := exec(&st.FlowsMoved, `UPDATE flow_summaries SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.DNSMoved, `UPDATE dns_observations SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.SignalsMoved, `UPDATE external_signals SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.RulesReassigned, `UPDATE policy_rules SET scope_id = $1 WHERE network_id = $2 AND scope_type = 'host' AND scope_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 5. Drop the now-empty source and touch the target.
	var del int64
	if err := exec(&del, `DELETE FROM hosts WHERE network_id = $1 AND id = $2`, networkID, sourceID); err != nil {
		return st, err
	}
	st.SourceHostDelete = del == 1
	if err := exec(nil, `UPDATE hosts SET updated_at = $1 WHERE network_id = $2 AND id = $3`, now, networkID, targetID); err != nil {
		return st, err
	}
	return st, nil
}
