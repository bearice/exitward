package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/store"
)

// EnsureObservedHost inserts an auto-created inventory host if absent.
func (s *Store) EnsureObservedHost(ctx context.Context, h store.HostRecord) (bool, error) {
	h = store.NormalizeObservedHost(h)
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO network_state (network_id, state_version) VALUES ($1, 0) ON CONFLICT DO NOTHING`, h.NetworkID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at, context_json)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (network_id, id) DO NOTHING`,
		h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, h.Protected, h.AgentAutonomy, h.Notes, h.NameSource,
		h.CreatedAt.UTC(), h.UpdatedAt.UTC(), store.HostContextText(h.Context))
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
	tag, err := s.db(ctx).Exec(ctx, `
		UPDATE hosts SET display_name = $1, name_source = 'dhcp', updated_at = $2
		WHERE network_id = $3 AND id = $4 AND NOT mode_locked
		  AND name_source IN ('auto', 'dhcp') AND display_name <> $1`,
		name, at.UTC(), networkID, hostID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *policyTx) SetHostProfile(ctx context.Context, networkID, hostID, displayName, role, notes string, protected bool, by string, at time.Time) error {
	// SET expressions read the pre-update row, so "notes <> $3" compares the old notes.
	tag, err := p.tx.Exec(ctx, `
		UPDATE hosts SET display_name = $1, role = $2, notes = $3, protected = $8, name_source = 'operator', updated_at = $4,
			context_version = CASE WHEN notes <> $3 THEN context_version + 1 ELSE context_version END,
			context_updated_at = CASE WHEN notes <> $3 THEN $4 ELSE context_updated_at END,
			context_updated_by = CASE WHEN notes <> $3 THEN $7 ELSE context_updated_by END
		WHERE network_id = $5 AND id = $6`, displayName, role, notes, at.UTC(), networkID, hostID, by, protected)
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

	// 0. Tombstone + MAC aliases (see sqlite.MergeHost).
	if err := exec(nil, `UPDATE host_merges SET target_host_id = $1 WHERE network_id = $2 AND target_host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(nil, `
		INSERT INTO host_merges (network_id, source_host_id, target_host_id, merged_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (network_id, source_host_id) DO UPDATE SET target_host_id = EXCLUDED.target_host_id, merged_at = EXCLUDED.merged_at`,
		networkID, sourceID, targetID, now); err != nil {
		return st, err
	}
	macs := map[string]struct{}{}
	if m, ok := store.MACFromHostID(sourceID); ok {
		macs[m] = struct{}{}
	}
	mrows, err := p.tx.Query(ctx, `SELECT DISTINCT mac FROM host_address_bindings WHERE network_id = $1 AND host_id = $2 AND mac <> ''`, networkID, sourceID)
	if err != nil {
		return st, err
	}
	for mrows.Next() {
		var m string
		if err := mrows.Scan(&m); err != nil {
			mrows.Close()
			return st, err
		}
		macs[m] = struct{}{}
	}
	mrows.Close()
	if err := mrows.Err(); err != nil {
		return st, err
	}
	if err := exec(nil, `UPDATE host_mac_aliases SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	for m := range macs {
		if err := exec(&st.AliasesRecorded, `
			INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (network_id, mac) DO UPDATE SET host_id = EXCLUDED.host_id`, networkID, m, targetID, now); err != nil {
			return st, err
		}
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
				exempt_only = t.exempt_only AND s.exempt_only,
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
	type rpair struct{ sid, tid, sSrc, tSrc, sEv, tEv string }
	var rpairs []rpair
	rrs, err := p.tx.Query(ctx, `
		SELECT s.id, t.id, s.trigger_reasons_json::text, t.trigger_reasons_json::text, s.evidence_json::text, t.evidence_json::text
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
	for rrs.Next() {
		var pr rpair
		if err := rrs.Scan(&pr.sid, &pr.tid, &pr.sSrc, &pr.tSrc, &pr.sEv, &pr.tEv); err != nil {
			rrs.Close()
			return st, err
		}
		rpairs = append(rpairs, pr)
	}
	rrs.Close()
	if err := rrs.Err(); err != nil {
		return st, err
	}
	for _, pr := range rpairs {
		merged := store.MergeStringSlices(store.UnmarshalStringSlice(pr.tSrc), store.UnmarshalStringSlice(pr.sSrc))
		reasons := store.MarshalStringSlice(merged)
		ev := store.MergeReviewEvidence(pr.tEv, pr.sEv, pr.sid, sourceID)
		if err := exec(nil, `
			UPDATE review_items t SET
				evidence_json = $5::jsonb,
				evidence_digest = $6,
				trigger_reasons_json = $1::jsonb,
				occurrence_count = t.occurrence_count + s.occurrence_count,
				risk_score = GREATEST(t.risk_score, s.risk_score),
				created_at = LEAST(t.created_at, s.created_at),
				last_occurrence_at = GREATEST(t.last_occurrence_at, s.last_occurrence_at),
				version = t.version + 1,
				updated_at = $2
			FROM review_items s
			WHERE t.id = $3 AND s.id = $4`, reasons, now, pr.tid, pr.sid, ev, store.ReviewDigest(targetID, ev, merged)); err != nil {
			return st, err
		}
		if err := exec(&st.ReviewsMerged, `
			UPDATE review_items SET status = 'suppressed', resolution = 'merged', resolution_note = $1,
				resolved_at = $2, resolved_by = 'merge_host', version = version + 1, updated_at = $2
			WHERE id = $3`, "merged into review "+pr.tid, now, pr.sid); err != nil {
			return st, err
		}
	}
	// Remaining active source reviews change owner: bump version and re-bind
	// the evidence digest to the target so stale approvals are refused.
	type activeRev struct{ id, ev, reasons string }
	var actives []activeRev
	ars, err := p.tx.Query(ctx, `
		SELECT id, evidence_json::text, trigger_reasons_json::text FROM review_items
		WHERE network_id = $1 AND host_id = $2 AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`, networkID, sourceID)
	if err != nil {
		return st, err
	}
	for ars.Next() {
		var a activeRev
		if err := ars.Scan(&a.id, &a.ev, &a.reasons); err != nil {
			ars.Close()
			return st, err
		}
		actives = append(actives, a)
	}
	ars.Close()
	if err := ars.Err(); err != nil {
		return st, err
	}
	for _, a := range actives {
		ev := store.RebindReviewEvidence(a.ev, sourceID)
		if err := exec(&st.ReviewsRebound, `
			UPDATE review_items SET host_id = $1, evidence_json = $2::jsonb, evidence_digest = $3, version = version + 1, updated_at = $4
			WHERE id = $5`, targetID, ev, store.ReviewDigest(targetID, ev, store.UnmarshalStringSlice(a.reasons)), now, a.id); err != nil {
			return st, err
		}
	}
	st.ReviewsMoved += st.ReviewsRebound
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
	if err := exec(nil, `UPDATE signal_suppressions SET scope_id = $1 WHERE network_id = $2 AND scope_type = 'host' AND scope_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.ExemptionsMoved, `UPDATE flow_exemptions SET scope_id = $1 WHERE network_id = $2 AND scope_type = 'host' AND scope_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.CIDRsMoved, `UPDATE host_cidr_bindings SET host_id = $1 WHERE network_id = $2 AND host_id = $3`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 4b. Advisory host context: keep the target's runtime-edited context;
	// a target without one (context_version 0) inherits the source's.
	var inherited int64
	if err := exec(&inherited, `
		UPDATE hosts SET context_json = src.context_json, context_version = src.context_version,
			context_updated_at = src.context_updated_at, context_updated_by = src.context_updated_by,
			notes = CASE WHEN hosts.notes = '' THEN src.notes ELSE hosts.notes END
		FROM (SELECT context_json, context_version, context_updated_at, context_updated_by, notes FROM hosts WHERE network_id = $1 AND id = $2) AS src
		WHERE hosts.network_id = $1 AND hosts.id = $3 AND hosts.context_version = 0 AND src.context_version > 0`,
		networkID, sourceID, targetID); err != nil {
		return st, err
	}
	st.ContextInherited = inherited == 1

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

// lockWriteHost redirects a (possibly stale) host id through host_merges and
// key-share locks the live host row, so a concurrent MergeHost (FOR UPDATE)
// serializes against the writer and orphan GC (SKIP LOCKED) passes it over.
func lockWriteHost(ctx context.Context, tx pgx.Tx, networkID, hostID string) (string, error) {
	if hostID == "" {
		return hostID, nil
	}
	for hop := 0; hop < 4; hop++ {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM hosts WHERE network_id = $1 AND id = $2 FOR KEY SHARE`, networkID, hostID).Scan(&one)
		if err == nil {
			return hostID, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
		var tgt string
		err = tx.QueryRow(ctx, `SELECT target_host_id FROM host_merges WHERE network_id = $1 AND source_host_id = $2`, networkID, hostID).Scan(&tgt)
		if errors.Is(err, pgx.ErrNoRows) {
			return hostID, nil
		}
		if err != nil {
			return "", err
		}
		hostID = tgt
	}
	return hostID, nil
}

func pgHostRank(ctx context.Context, tx pgx.Tx, networkID, hostID, source string) (int, error) {
	var prot, locked bool
	ns := "config"
	err := tx.QueryRow(ctx, `SELECT protected, mode_locked, name_source FROM hosts WHERE network_id = $1 AND id = $2`, networkID, hostID).Scan(&prot, &locked, &ns)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}
	return store.BindingRank(hostID, source, prot, locked, ns), nil
}

func (s *Store) LookupMACAlias(ctx context.Context, networkID, mac string) (string, error) {
	var id string
	err := s.db(ctx).QueryRow(ctx, `SELECT host_id FROM host_mac_aliases WHERE network_id = $1 AND mac = $2`, networkID, mac).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return id, err
}

func (s *Store) CurrentHost(ctx context.Context, networkID, hostID string) (*store.HostRecord, error) {
	for hop := 0; hop < 4; hop++ {
		h, err := s.GetHost(ctx, networkID, hostID)
		if !errors.Is(err, store.ErrNotFound) {
			return h, err
		}
		var tgt string
		err = s.db(ctx).QueryRow(ctx, `SELECT target_host_id FROM host_merges WHERE network_id = $1 AND source_host_id = $2`, networkID, hostID).Scan(&tgt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		hostID = tgt
	}
	return nil, store.ErrNotFound
}

func (s *Store) GetHostSummary(ctx context.Context, networkID, hostID string) (*store.HostSummary, error) {
	h, err := s.GetHost(ctx, networkID, hostID)
	if err != nil {
		return nil, err
	}
	hs := &store.HostSummary{HostRecord: *h}
	if err := s.db(ctx).QueryRow(ctx, `SELECT COUNT(*) FROM egress_baselines WHERE network_id = $1 AND host_id = $2`, networkID, hostID).Scan(&hs.BaselineCount); err != nil {
		return nil, err
	}
	if err := s.db(ctx).QueryRow(ctx, `SELECT COUNT(*) FROM review_items WHERE network_id = $1 AND host_id = $2 AND status IN ('new','enriching','agent_triaged','needs_human')`, networkID, hostID).Scan(&hs.PendingReviews); err != nil {
		return nil, err
	}
	rows, err := s.db(ctx).Query(ctx, `SELECT ip, mac FROM host_address_bindings WHERE network_id = $1 AND host_id = $2 AND valid_to IS NULL ORDER BY ip ASC`, networkID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	macs := map[string]struct{}{}
	for rows.Next() {
		var ip, mac string
		if err := rows.Scan(&ip, &mac); err != nil {
			return nil, err
		}
		hs.ActiveIPs = append(hs.ActiveIPs, ip)
		if _, dup := macs[mac]; mac != "" && !dup {
			macs[mac] = struct{}{}
			hs.ActiveMACs = append(hs.ActiveMACs, mac)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	db := s.db(ctx)
	if hs.StaticIPs, err = pgStrings(ctx, db, `SELECT ip FROM host_address_bindings WHERE network_id = $1 AND host_id = $2 AND valid_to IS NULL AND source = 'static_inventory' ORDER BY ip`, networkID, hostID); err != nil {
		return nil, err
	}
	if hs.MACs, err = pgStrings(ctx, db, `SELECT mac FROM host_mac_aliases WHERE network_id = $1 AND host_id = $2 AND source <> 'merge' ORDER BY mac`, networkID, hostID); err != nil {
		return nil, err
	}
	if hs.CIDRs, err = pgStrings(ctx, db, `SELECT cidr FROM host_cidr_bindings WHERE network_id = $1 AND host_id = $2`, networkID, hostID); err != nil {
		return nil, err
	}
	store.SortCIDRs(hs.CIDRs)
	return hs, nil
}

func (s *Store) CloseHostAddress(ctx context.Context, networkID, ip, hostID string, at time.Time) (bool, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, networkID, ip); err != nil {
		return false, err
	}
	if hostID, err = lockWriteHost(ctx, tx, networkID, hostID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE host_address_bindings SET valid_to = $1
		WHERE network_id = $2 AND ip = $3 AND host_id = $4 AND valid_to IS NULL AND valid_from < $1`,
		at.UTC(), networkID, ip, hostID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, tx.Commit(ctx)
}

// CloseSourceBinding ends hostID's open binding for ip when its source
// matches (under the same per-address advisory lock as BindHostAddress).
func (s *Store) CloseSourceBinding(ctx context.Context, networkID, ip, hostID, source string, at time.Time) (bool, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, networkID, ip); err != nil {
		return false, err
	}
	if hostID, err = lockWriteHost(ctx, tx, networkID, hostID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE host_address_bindings SET valid_to = $1
		WHERE network_id = $2 AND ip = $3 AND host_id = $4 AND source = $5 AND valid_to IS NULL AND valid_from < $1`,
		at.UTC(), networkID, ip, hostID, source)
	if err != nil {
		return false, err
	}
	n := tag.RowsAffected()
	if n == 0 {
		if tag, err = tx.Exec(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = $1 AND ip = $2 AND host_id = $3 AND source = $4 AND valid_to IS NULL AND valid_from >= $5`,
			networkID, ip, hostID, source, at.UTC()); err != nil {
			return false, err
		}
		n = tag.RowsAffected()
	}
	return n > 0, tx.Commit(ctx)
}

// ListActiveBindingsBySource lists networkID's open bindings of one source.
func (s *Store) ListActiveBindingsBySource(ctx context.Context, networkID, source string) ([]store.AddressBinding, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, ip, host_id, COALESCE(mac, ''), source, valid_from FROM host_address_bindings
		WHERE network_id = $1 AND source = $2 AND valid_to IS NULL
		ORDER BY ip, host_id`, networkID, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AddressBinding, 0)
	for rows.Next() {
		b := store.AddressBinding{NetworkID: networkID}
		if err := rows.Scan(&b.ID, &b.IP, &b.HostID, &b.MAC, &b.Source, &b.ValidFrom); err != nil {
			return nil, err
		}
		b.ValidFrom = b.ValidFrom.UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}

// pruneOrphanHosts pages unknown-* GC candidates oldest-first from a resumable
// cursor. Each page runs in its own transaction: candidates are locked with
// FOR UPDATE SKIP LOCKED (a host key-shared by an in-flight evidence writer or
// locked by a merge is skipped), then each locked row is deleted only if it is
// still an unreferenced, unclaimed, unprotected candidate.
func (s *Store) pruneOrphanHosts(ctx context.Context, cutoff time.Time) (int64, error) {
	const candidates = `id LIKE 'unknown-%' AND updated_at < $1 AND NOT protected AND NOT mode_locked AND name_source <> 'operator' AND context_version = 0`
	deadline := time.Now().Add(store.OrphanGCBudget)
	var total int64
	for page := 0; page < store.OrphanGCMaxPages && time.Now().Before(deadline); page++ {
		cAt, cNet, cID := s.gc.Load()
		n, scanned, last, err := s.pruneOrphanPage(ctx, candidates, cutoff.UTC(), cAt.UTC(), cNet, cID)
		if err != nil {
			return total, err
		}
		total += n
		if scanned < store.OrphanGCPageSize {
			s.gc.Store(time.Time{}, "", "")
			break
		}
		s.gc.Store(last.at, last.net, last.id)
	}
	return total, nil
}

type gcKey struct {
	at      time.Time
	net, id string
}

func (s *Store) pruneOrphanPage(ctx context.Context, candidates string, cutoff, cAt time.Time, cNet, cID string) (int64, int, gcKey, error) {
	var last gcKey
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return 0, 0, last, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
		SELECT network_id, id, updated_at FROM hosts
		WHERE `+candidates+` AND (updated_at, network_id, id) > ($2, $3, $4)
		ORDER BY updated_at ASC, network_id ASC, id ASC
		LIMIT $5
		FOR UPDATE SKIP LOCKED`, cutoff, cAt, cNet, cID, store.OrphanGCPageSize)
	if err != nil {
		return 0, 0, last, err
	}
	var keys []gcKey
	for rows.Next() {
		var k gcKey
		if err := rows.Scan(&k.net, &k.id, &k.at); err != nil {
			rows.Close()
			return 0, 0, last, err
		}
		keys = append(keys, k)
		last = k
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, last, err
	}
	var deleted int64
	for _, k := range keys {
		tag, err := tx.Exec(ctx, `DELETE FROM hosts WHERE network_id = $2 AND id = $3 AND `+candidates+` AND `+
			store.OrphanHostRefsClause("hosts.network_id", "hosts.id"), cutoff, k.net, k.id)
		if err != nil {
			return 0, 0, last, err
		}
		deleted += tag.RowsAffected()
	}
	return deleted, len(keys), last, tx.Commit(ctx)
}
