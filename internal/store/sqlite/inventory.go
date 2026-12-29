package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// EnsureObservedHost inserts an auto-created inventory host if absent.
func (s *Store) EnsureObservedHost(ctx context.Context, h store.HostRecord) (bool, error) {
	h = store.NormalizeObservedHost(h)
	prot := 0
	if h.Protected {
		prot = 1
	}
	var created bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO network_state (network_id, state_version) VALUES (?, 0) ON CONFLICT(network_id) DO NOTHING`, h.NetworkID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(network_id, id) DO NOTHING`,
			h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, prot, h.AgentAutonomy, h.Notes, h.NameSource,
			store.FormatTime(h.CreatedAt), store.FormatTime(h.UpdatedAt))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		created = n == 1
		return nil
	})
	return created, err
}

// SetObservedHostName applies a DHCP hostname to an auto-named, unlocked host.
func (s *Store) SetObservedHostName(ctx context.Context, networkID, hostID, name string, at time.Time) (bool, error) {
	var changed bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE hosts SET display_name = ?, name_source = 'dhcp', updated_at = ?
			WHERE network_id = ? AND id = ? AND mode_locked = 0
			  AND name_source IN ('auto', 'dhcp') AND display_name <> ?`,
			name, store.FormatTime(at), networkID, hostID, name)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		changed = n == 1
		return nil
	})
	return changed, err
}

func (p *policyTx) SetHostProfile(ctx context.Context, networkID, hostID, displayName, role, notes string, at time.Time) error {
	res, err := p.tx.ExecContext(ctx, `
		UPDATE hosts SET display_name = ?, role = ?, notes = ?, name_source = 'operator', updated_at = ?
		WHERE network_id = ? AND id = ?`, displayName, role, notes, store.FormatTime(at), networkID, hostID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) MergeHost(ctx context.Context, networkID, sourceID, targetID string, at time.Time) (store.MergeHostStats, error) {
	var st store.MergeHostStats
	if sourceID == targetID {
		return st, store.ErrNotFound
	}
	for _, id := range []string{sourceID, targetID} {
		var one int
		if err := p.tx.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE network_id = ? AND id = ?`, networkID, id).Scan(&one); err != nil {
			if err == sql.ErrNoRows {
				return st, store.ErrNotFound
			}
			return st, err
		}
	}
	nowS := store.FormatTime(at)
	exec := func(dst *int64, q string, args ...any) error {
		res, err := p.tx.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		if dst != nil {
			n, _ := res.RowsAffected()
			*dst += n
		}
		return nil
	}

	// 1. Address bindings: per-IP intervals never overlap across hosts, so a
	// plain reassignment preserves the non-overlap invariant.
	if err := exec(&st.BindingsMoved, `UPDATE host_address_bindings SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 2. Baselines: aggregate key collisions into the target row first.
	rows, err := p.tx.QueryContext(ctx, `
		SELECT s.id, t.id, s.signal_sources, t.signal_sources
		FROM egress_baselines s
		JOIN egress_baselines t
		  ON t.network_id = s.network_id AND t.host_id = ? AND t.target_type = s.target_type
		 AND t.target = s.target AND t.l4_proto = s.l4_proto AND t.dst_port = s.dst_port
		WHERE s.network_id = ? AND s.host_id = ?`, targetID, networkID, sourceID)
	if err != nil {
		return st, err
	}
	type pair struct{ sid, tid, sSrc, tSrc string }
	var pairs []pair
	for rows.Next() {
		var pr pair
		if err := rows.Scan(&pr.sid, &pr.tid, &pr.sSrc, &pr.tSrc); err != nil {
			rows.Close()
			return st, err
		}
		pairs = append(pairs, pr)
	}
	if err := rows.Close(); err != nil {
		return st, err
	}
	for _, pr := range pairs {
		if err := exec(nil, `
			UPDATE egress_baselines SET
				signal_sources = ?,
				first_seen = MIN(first_seen, (SELECT first_seen FROM egress_baselines WHERE id = ?)),
				last_seen = MAX(last_seen, (SELECT last_seen FROM egress_baselines WHERE id = ?)),
				hit_count = hit_count + (SELECT hit_count FROM egress_baselines WHERE id = ?),
				bytes_out_total = bytes_out_total + (SELECT bytes_out_total FROM egress_baselines WHERE id = ?),
				bytes_in_total = bytes_in_total + (SELECT bytes_in_total FROM egress_baselines WHERE id = ?),
				max_flow_duration_sec = MAX(max_flow_duration_sec, (SELECT max_flow_duration_sec FROM egress_baselines WHERE id = ?)),
				beacon_score = MAX(beacon_score, (SELECT beacon_score FROM egress_baselines WHERE id = ?))
			WHERE id = ?`,
			store.MergeCSV(pr.tSrc, pr.sSrc), pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.tid); err != nil {
			return st, err
		}
		// Keep whichever beacon interval model has more samples.
		if err := exec(nil, `
			UPDATE egress_baselines SET
				beacon_last_start = (SELECT beacon_last_start FROM egress_baselines WHERE id = ?),
				beacon_samples = (SELECT beacon_samples FROM egress_baselines WHERE id = ?),
				beacon_mean_sec = (SELECT beacon_mean_sec FROM egress_baselines WHERE id = ?),
				beacon_m2 = (SELECT beacon_m2 FROM egress_baselines WHERE id = ?)
			WHERE id = ? AND beacon_samples < (SELECT beacon_samples FROM egress_baselines WHERE id = ?)`,
			pr.sid, pr.sid, pr.sid, pr.sid, pr.tid, pr.sid); err != nil {
			return st, err
		}
		if err := exec(&st.BaselinesMerged, `DELETE FROM egress_baselines WHERE id = ?`, pr.sid); err != nil {
			return st, err
		}
	}
	if err := exec(&st.BaselinesMoved, `UPDATE egress_baselines SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 3. Reviews: fold colliding active reviews into the target's active review
	// and close the source duplicate (keeps its assessments for history) so the
	// partial unique index on active reviews can never be violated.
	rrows, err := p.tx.QueryContext(ctx, `
		SELECT s.id, t.id, s.trigger_reasons_json, t.trigger_reasons_json
		FROM review_items s
		JOIN review_items t
		  ON t.network_id = s.network_id AND t.host_id = ? AND t.target_type = s.target_type
		 AND t.target = s.target AND t.l4_proto = s.l4_proto AND t.dst_port = s.dst_port
		 AND t.status IN ('new', 'enriching', 'agent_triaged', 'needs_human')
		WHERE s.network_id = ? AND s.host_id = ? AND s.status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
		targetID, networkID, sourceID)
	if err != nil {
		return st, err
	}
	var rpairs []pair
	for rrows.Next() {
		var pr pair
		if err := rrows.Scan(&pr.sid, &pr.tid, &pr.sSrc, &pr.tSrc); err != nil {
			rrows.Close()
			return st, err
		}
		rpairs = append(rpairs, pr)
	}
	if err := rrows.Close(); err != nil {
		return st, err
	}
	for _, pr := range rpairs {
		reasons := store.MarshalStringSlice(store.MergeStringSlices(store.UnmarshalStringSlice(pr.tSrc), store.UnmarshalStringSlice(pr.sSrc)))
		if err := exec(nil, `
			UPDATE review_items SET
				trigger_reasons_json = ?,
				occurrence_count = occurrence_count + (SELECT occurrence_count FROM review_items WHERE id = ?),
				risk_score = MAX(risk_score, (SELECT risk_score FROM review_items WHERE id = ?)),
				created_at = MIN(created_at, (SELECT created_at FROM review_items WHERE id = ?)),
				version = version + 1,
				updated_at = ?
			WHERE id = ?`, reasons, pr.sid, pr.sid, pr.sid, nowS, pr.tid); err != nil {
			return st, err
		}
		if err := exec(&st.ReviewsMerged, `
			UPDATE review_items SET status = 'suppressed', resolution = 'merged', resolution_note = ?,
				resolved_at = ?, resolved_by = 'merge_host', version = version + 1, updated_at = ?
			WHERE id = ?`, "merged into review "+pr.tid, nowS, nowS, pr.sid); err != nil {
			return st, err
		}
	}
	if err := exec(&st.ReviewsMoved, `UPDATE review_items SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 4. Evidence tables and host-scoped rules.
	if err := exec(&st.FlowsMoved, `UPDATE flow_summaries SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.DNSMoved, `UPDATE dns_observations SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.SignalsMoved, `UPDATE external_signals SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.RulesReassigned, `UPDATE policy_rules SET scope_id = ? WHERE network_id = ? AND scope_type = 'host' AND scope_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 5. Drop the now-empty source and touch the target.
	var del int64
	if err := exec(&del, `DELETE FROM hosts WHERE network_id = ? AND id = ?`, networkID, sourceID); err != nil {
		return st, err
	}
	st.SourceHostDelete = del == 1
	if err := exec(nil, `UPDATE hosts SET updated_at = ? WHERE network_id = ? AND id = ?`, nowS, networkID, targetID); err != nil {
		return st, err
	}
	return st, nil
}
