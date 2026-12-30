package sqlite

import (
	"context"
	"database/sql"
	"errors"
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
			INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at, context_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(network_id, id) DO NOTHING`,
			h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, prot, h.AgentAutonomy, h.Notes, h.NameSource,
			store.FormatTime(h.CreatedAt), store.FormatTime(h.UpdatedAt), store.HostContextText(h.Context))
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

func (p *policyTx) SetHostProfile(ctx context.Context, networkID, hostID, displayName, role, notes string, protected bool, by string, at time.Time) error {
	atS := store.FormatTime(at)
	prot := 0
	if protected {
		prot = 1
	}
	// SET expressions read the pre-update row, so "notes <> ?" compares the old notes.
	res, err := p.tx.ExecContext(ctx, `
		UPDATE hosts SET display_name = ?, role = ?, notes = ?, protected = ?, name_source = 'operator', updated_at = ?,
			context_version = CASE WHEN notes <> ? THEN context_version + 1 ELSE context_version END,
			context_updated_at = CASE WHEN notes <> ? THEN ? ELSE context_updated_at END,
			context_updated_by = CASE WHEN notes <> ? THEN ? ELSE context_updated_by END
		WHERE network_id = ? AND id = ?`, displayName, role, notes, prot, atS, notes, notes, atS, notes, by, networkID, hostID)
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

	// 0. Tombstone + MAC aliases (before bindings move): later writers holding
	// the source id are redirected, and re-observing a merged device's MAC
	// resolves to the target instead of resurrecting a mac-* host.
	if err := exec(nil, `UPDATE host_merges SET target_host_id = ? WHERE network_id = ? AND target_host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(nil, `
		INSERT INTO host_merges (network_id, source_host_id, target_host_id, merged_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (network_id, source_host_id) DO UPDATE SET target_host_id = excluded.target_host_id, merged_at = excluded.merged_at`,
		networkID, sourceID, targetID, nowS); err != nil {
		return st, err
	}
	macs := map[string]struct{}{}
	if m, ok := store.MACFromHostID(sourceID); ok {
		macs[m] = struct{}{}
	}
	mrows, err := p.tx.QueryContext(ctx, `SELECT DISTINCT mac FROM host_address_bindings WHERE network_id = ? AND host_id = ? AND mac <> ''`, networkID, sourceID)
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
	if err := mrows.Close(); err != nil {
		return st, err
	}
	if err := exec(nil, `UPDATE host_mac_aliases SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	for m := range macs {
		if err := exec(&st.AliasesRecorded, `
			INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (network_id, mac) DO UPDATE SET host_id = excluded.host_id`, networkID, m, targetID, nowS); err != nil {
			return st, err
		}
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
				beacon_score = MAX(beacon_score, (SELECT beacon_score FROM egress_baselines WHERE id = ?)),
				exempt_only = exempt_only AND (SELECT exempt_only FROM egress_baselines WHERE id = ?)
			WHERE id = ?`,
			store.MergeCSV(pr.tSrc, pr.sSrc), pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.sid, pr.tid); err != nil {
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
		SELECT s.id, t.id, s.trigger_reasons_json, t.trigger_reasons_json, s.evidence_json, t.evidence_json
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
	type rpair struct {
		pair
		sEv, tEv string
	}
	var rpairs []rpair
	for rrows.Next() {
		var pr rpair
		if err := rrows.Scan(&pr.sid, &pr.tid, &pr.sSrc, &pr.tSrc, &pr.sEv, &pr.tEv); err != nil {
			rrows.Close()
			return st, err
		}
		rpairs = append(rpairs, pr)
	}
	if err := rrows.Close(); err != nil {
		return st, err
	}
	for _, pr := range rpairs {
		merged := store.MergeStringSlices(store.UnmarshalStringSlice(pr.tSrc), store.UnmarshalStringSlice(pr.sSrc))
		reasons := store.MarshalStringSlice(merged)
		ev := store.MergeReviewEvidence(pr.tEv, pr.sEv, pr.sid, sourceID)
		if err := exec(nil, `
			UPDATE review_items SET
				evidence_json = ?,
				evidence_digest = ?,
				trigger_reasons_json = ?,
				occurrence_count = occurrence_count + (SELECT occurrence_count FROM review_items WHERE id = ?),
				risk_score = MAX(risk_score, (SELECT risk_score FROM review_items WHERE id = ?)),
				created_at = MIN(created_at, (SELECT created_at FROM review_items WHERE id = ?)),
				last_occurrence_at = NULLIF(MAX(COALESCE(last_occurrence_at, ''), COALESCE((SELECT last_occurrence_at FROM review_items WHERE id = ?), '')), ''),
				version = version + 1,
				updated_at = ?
			WHERE id = ?`, ev, store.ReviewDigest(targetID, ev, merged), reasons, pr.sid, pr.sid, pr.sid, pr.sid, nowS, pr.tid); err != nil {
			return st, err
		}
		if err := exec(&st.ReviewsMerged, `
			UPDATE review_items SET status = 'suppressed', resolution = 'merged', resolution_note = ?,
				resolved_at = ?, resolved_by = 'merge_host', version = version + 1, updated_at = ?
			WHERE id = ?`, "merged into review "+pr.tid, nowS, nowS, pr.sid); err != nil {
			return st, err
		}
	}
	// Remaining active source reviews change owner: bump version and re-bind the
	// evidence digest to the target so stale approvals/assessments are refused.
	arows, err := p.tx.QueryContext(ctx, `
		SELECT id, evidence_json, trigger_reasons_json FROM review_items
		WHERE network_id = ? AND host_id = ? AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`, networkID, sourceID)
	if err != nil {
		return st, err
	}
	type activeRev struct{ id, ev, reasons string }
	var actives []activeRev
	for arows.Next() {
		var a activeRev
		if err := arows.Scan(&a.id, &a.ev, &a.reasons); err != nil {
			arows.Close()
			return st, err
		}
		actives = append(actives, a)
	}
	if err := arows.Close(); err != nil {
		return st, err
	}
	for _, a := range actives {
		ev := store.RebindReviewEvidence(a.ev, sourceID)
		if err := exec(&st.ReviewsRebound, `
			UPDATE review_items SET host_id = ?, evidence_json = ?, evidence_digest = ?, version = version + 1, updated_at = ?
			WHERE id = ?`, targetID, ev, store.ReviewDigest(targetID, ev, store.UnmarshalStringSlice(a.reasons)), nowS, a.id); err != nil {
			return st, err
		}
	}
	st.ReviewsMoved += st.ReviewsRebound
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
	if err := exec(nil, `UPDATE signal_suppressions SET scope_id = ? WHERE network_id = ? AND scope_type = 'host' AND scope_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.ExemptionsMoved, `UPDATE flow_exemptions SET scope_id = ? WHERE network_id = ? AND scope_type = 'host' AND scope_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}
	if err := exec(&st.CIDRsMoved, `UPDATE host_cidr_bindings SET host_id = ? WHERE network_id = ? AND host_id = ?`, targetID, networkID, sourceID); err != nil {
		return st, err
	}

	// 4b. Advisory host context: keep the target's runtime-edited context;
	// a target without one (context_version 0) inherits the source's.
	var inherited int64
	if err := exec(&inherited, `
		UPDATE hosts SET context_json = src.context_json, context_version = src.context_version,
			context_updated_at = src.context_updated_at, context_updated_by = src.context_updated_by,
			notes = CASE WHEN hosts.notes = '' THEN src.notes ELSE hosts.notes END
		FROM (SELECT context_json, context_version, context_updated_at, context_updated_by, notes FROM hosts WHERE network_id = ? AND id = ?) AS src
		WHERE hosts.network_id = ? AND hosts.id = ? AND hosts.context_version = 0 AND src.context_version > 0`,
		networkID, sourceID, networkID, targetID); err != nil {
		return st, err
	}
	st.ContextInherited = inherited == 1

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

// resolveWriteHost redirects a (possibly stale) host id through host_merges
// so late writers never create rows owned by a merged-away host.
func resolveWriteHost(ctx context.Context, tx *sql.Tx, networkID, hostID string) (string, error) {
	if hostID == "" {
		return hostID, nil
	}
	for hop := 0; hop < 4; hop++ {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE network_id = ? AND id = ?`, networkID, hostID).Scan(&one)
		if err == nil {
			return hostID, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		var tgt string
		err = tx.QueryRowContext(ctx, `SELECT target_host_id FROM host_merges WHERE network_id = ? AND source_host_id = ?`, networkID, hostID).Scan(&tgt)
		if errors.Is(err, sql.ErrNoRows) {
			return hostID, nil
		}
		if err != nil {
			return "", err
		}
		hostID = tgt
	}
	return hostID, nil
}

func sqliteHostRank(ctx context.Context, tx *sql.Tx, networkID, hostID, source string) (int, error) {
	var prot, locked int
	ns := "config"
	err := tx.QueryRowContext(ctx, `SELECT protected, mode_locked, name_source FROM hosts WHERE network_id = ? AND id = ?`, networkID, hostID).Scan(&prot, &locked, &ns)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	return store.BindingRank(hostID, source, prot == 1, locked == 1, ns), nil
}

func (s *Store) LookupMACAlias(ctx context.Context, networkID, mac string) (string, error) {
	var id string
	err := s.readExec(ctx).QueryRowContext(ctx, `SELECT host_id FROM host_mac_aliases WHERE network_id = ? AND mac = ?`, networkID, mac).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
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
		err = s.readExec(ctx).QueryRowContext(ctx, `SELECT target_host_id FROM host_merges WHERE network_id = ? AND source_host_id = ?`, networkID, hostID).Scan(&tgt)
		if errors.Is(err, sql.ErrNoRows) {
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
	q := s.readExec(ctx)
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM egress_baselines WHERE network_id = ? AND host_id = ?`, networkID, hostID).Scan(&hs.BaselineCount); err != nil {
		return nil, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM review_items WHERE network_id = ? AND host_id = ? AND status IN ('new','enriching','agent_triaged','needs_human')`, networkID, hostID).Scan(&hs.PendingReviews); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT ip, mac FROM host_address_bindings WHERE network_id = ? AND host_id = ? AND valid_to IS NULL ORDER BY ip ASC`, networkID, hostID)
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
	if hs.StaticIPs, err = sqliteStrings(ctx, q, `SELECT ip FROM host_address_bindings WHERE network_id = ? AND host_id = ? AND valid_to IS NULL AND source = 'static_inventory' ORDER BY ip`, networkID, hostID); err != nil {
		return nil, err
	}
	if hs.MACs, err = sqliteStrings(ctx, q, `SELECT mac FROM host_mac_aliases WHERE network_id = ? AND host_id = ? AND source <> 'merge' ORDER BY mac`, networkID, hostID); err != nil {
		return nil, err
	}
	if hs.CIDRs, err = sqliteStrings(ctx, q, `SELECT cidr FROM host_cidr_bindings WHERE network_id = ? AND host_id = ?`, networkID, hostID); err != nil {
		return nil, err
	}
	store.SortCIDRs(hs.CIDRs)
	return hs, nil
}

func (s *Store) CloseHostAddress(ctx context.Context, networkID, ip, hostID string, at time.Time) (bool, error) {
	var closed bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		hid, err := resolveWriteHost(ctx, tx, networkID, hostID)
		if err != nil {
			return err
		}
		ts := store.FormatTime(at)
		res, err := tx.ExecContext(ctx, `
			UPDATE host_address_bindings SET valid_to = ?
			WHERE network_id = ? AND ip = ? AND host_id = ? AND valid_to IS NULL AND valid_from < ?`,
			ts, networkID, ip, hid, ts)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		closed = n > 0
		return nil
	})
	return closed, err
}

// CloseSourceBinding ends hostID's open binding for ip when its source matches.
func (s *Store) CloseSourceBinding(ctx context.Context, networkID, ip, hostID, source string, at time.Time) (bool, error) {
	var changed bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		hid, err := resolveWriteHost(ctx, tx, networkID, hostID)
		if err != nil {
			return err
		}
		ts := store.FormatTime(at)
		res, err := tx.ExecContext(ctx, `
			UPDATE host_address_bindings SET valid_to = ?
			WHERE network_id = ? AND ip = ? AND host_id = ? AND source = ? AND valid_to IS NULL AND valid_from < ?`,
			ts, networkID, ip, hid, source, ts)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			if res, err = tx.ExecContext(ctx, `
				DELETE FROM host_address_bindings
				WHERE network_id = ? AND ip = ? AND host_id = ? AND source = ? AND valid_to IS NULL AND valid_from >= ?`,
				networkID, ip, hid, source, ts); err != nil {
				return err
			}
			n, _ = res.RowsAffected()
		}
		changed = n > 0
		return nil
	})
	return changed, err
}

// ListActiveBindingsBySource lists networkID's open bindings of one source.
func (s *Store) ListActiveBindingsBySource(ctx context.Context, networkID, source string) ([]store.AddressBinding, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, ip, host_id, COALESCE(mac, ''), source, valid_from FROM host_address_bindings
		WHERE network_id = ? AND source = ? AND valid_to IS NULL
		ORDER BY ip, host_id`, networkID, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AddressBinding, 0)
	for rows.Next() {
		b := store.AddressBinding{NetworkID: networkID}
		var from string
		if err := rows.Scan(&b.ID, &b.IP, &b.HostID, &b.MAC, &b.Source, &from); err != nil {
			return nil, err
		}
		b.ValidFrom = store.ParseTime(from)
		out = append(out, b)
	}
	return out, rows.Err()
}

// pruneOrphanHosts pages unknown-* GC candidates oldest-first from a resumable
// cursor (bounded pages + time budget). Protected, posture-locked and
// operator-claimed or context-annotated hosts are never candidates; each delete re-verifies that no
// active binding or evidence/rule reference exists.
func (s *Store) pruneOrphanHosts(ctx context.Context, cutoff time.Time) (int64, error) {
	const candidates = `id LIKE 'unknown-%' AND updated_at < ? AND protected = 0 AND mode_locked = 0 AND name_source <> 'operator' AND context_version = 0`
	deadline := time.Now().Add(store.OrphanGCBudget)
	var total int64
	cutoffS := store.FormatTime(cutoff)
	for page := 0; page < store.OrphanGCMaxPages && time.Now().Before(deadline); page++ {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		cAt, cNet, cID := s.gc.Load()
		cAtS := ""
		if !cAt.IsZero() {
			cAtS = store.FormatTime(cAt)
		}
		var scanned int
		var deleted int64
		var lastAt, lastNet, lastID string
		err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
			scanned, deleted = 0, 0
			rows, err := tx.QueryContext(ctx, `
				SELECT network_id, id, updated_at FROM hosts
				WHERE `+candidates+` AND (updated_at, network_id, id) > (?, ?, ?)
				ORDER BY updated_at, network_id, id LIMIT ?`, cutoffS, cAtS, cNet, cID, store.OrphanGCPageSize)
			if err != nil {
				return err
			}
			type key struct{ net, id string }
			var keys []key
			for rows.Next() {
				var k key
				if err := rows.Scan(&k.net, &k.id, &lastAt); err != nil {
					rows.Close()
					return err
				}
				keys = append(keys, k)
				lastNet, lastID = k.net, k.id
			}
			if err := rows.Close(); err != nil {
				return err
			}
			scanned = len(keys)
			for _, k := range keys {
				res, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE network_id = ? AND id = ? AND `+candidates+` AND `+
					store.OrphanHostRefsClause("hosts.network_id", "hosts.id"), k.net, k.id, cutoffS)
				if err != nil {
					return err
				}
				n, _ := res.RowsAffected()
				deleted += n
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		total += deleted
		if scanned < store.OrphanGCPageSize {
			s.gc.Store(time.Time{}, "", "") // reached the end: wrap around next run
			break
		}
		s.gc.Store(store.ParseTime(lastAt), lastNet, lastID)
	}
	return total, nil
}
