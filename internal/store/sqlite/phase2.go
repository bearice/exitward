package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- PolicyTx

type policyTx struct{ tx *sql.Tx }

func (s *Store) WithPolicyTx(ctx context.Context, fn func(tx store.PolicyTx) error) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error { return fn(&policyTx{tx: tx}) })
}

func (p *policyTx) LockNetwork(ctx context.Context, networkID string) (int64, error) {
	if _, err := p.tx.ExecContext(ctx, `INSERT INTO network_state (network_id, state_version) VALUES (?, 0) ON CONFLICT(network_id) DO NOTHING`, networkID); err != nil {
		return 0, err
	}
	var v int64
	err := p.tx.QueryRowContext(ctx, `SELECT state_version FROM network_state WHERE network_id = ?`, networkID).Scan(&v)
	return v, err
}

func (p *policyTx) BumpStateVersion(ctx context.Context, networkID string, expected int64) (int64, error) {
	res, err := p.tx.ExecContext(ctx, `UPDATE network_state SET state_version = state_version + 1 WHERE network_id = ? AND state_version = ?`, networkID, expected)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, store.ErrStateConflict
	}
	return expected + 1, nil
}

func (p *policyTx) GetIdempotency(ctx context.Context, principal, networkID, operation, key string) (*store.IdempotencyRecord, error) {
	var r store.IdempotencyRecord
	var cAt string
	err := p.tx.QueryRowContext(ctx, `
		SELECT principal, network_id, operation, idempotency_key, request_digest, response_json, created_at
		FROM idempotency_ledger WHERE principal = ? AND network_id = ? AND operation = ? AND idempotency_key = ?`,
		principal, networkID, operation, key).Scan(&r.Principal, &r.NetworkID, &r.Operation, &r.IdempotencyKey, &r.RequestDigest, &r.ResponseJSON, &cAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt = store.ParseTime(cAt)
	return &r, nil
}

func (p *policyTx) PutIdempotency(ctx context.Context, r store.IdempotencyRecord) error {
	if r.ResponseJSON == "" {
		r.ResponseJSON = "{}"
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO idempotency_ledger (principal, network_id, operation, idempotency_key, request_digest, response_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.Principal, r.NetworkID, r.Operation, r.IdempotencyKey, r.RequestDigest, r.ResponseJSON, store.FormatTime(r.CreatedAt))
	if err != nil && isUniqueErr(err) {
		return store.ErrIdempotencyConflict
	}
	return err
}

func (p *policyTx) ConsumeNonce(ctx context.Context, nonce, principal, networkID string, expiresAt, now time.Time) error {
	res, err := p.tx.ExecContext(ctx, `
		INSERT INTO confirmation_nonces (nonce, principal, network_id, consumed_at, expires_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(nonce) DO NOTHING`,
		nonce, principal, networkID, store.FormatTime(now), store.FormatTime(expiresAt))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNonceReused
	}
	return nil
}

const sqliteHostCols = "id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at, context_json, context_version, context_updated_at, context_updated_by, l7_inspect"

func scanSQLiteHost(sc interface{ Scan(...any) error }) (*store.HostRecord, error) {
	var h store.HostRecord
	var prot int
	var cAt, uAt, ctxJSON string
	var ctxAt sql.NullString
	if err := sc.Scan(&h.ID, &h.NetworkID, &h.DisplayName, &h.Role, &h.Mode, &prot, &h.AgentAutonomy, &h.Notes, &h.NameSource, &cAt, &uAt,
		&ctxJSON, &h.ContextVersion, &ctxAt, &h.ContextUpdatedBy, &h.L7Inspect); err != nil {
		return nil, err
	}
	h.Protected = prot == 1
	h.CreatedAt = store.ParseTime(cAt)
	h.UpdatedAt = store.ParseTime(uAt)
	h.Context = store.HostContextRaw(ctxJSON)
	if ctxAt.Valid && ctxAt.String != "" {
		t := store.ParseTime(ctxAt.String)
		h.ContextUpdatedAt = &t
	}
	return &h, nil
}

func (p *policyTx) SetHostContext(ctx context.Context, networkID, hostID, contextJSON string, setNotes bool, notes string, expectedVersion int64, by string, at time.Time) (bool, error) {
	q := `UPDATE hosts SET context_json = ?, context_version = context_version + 1, context_updated_at = ?, context_updated_by = ?, updated_at = ?`
	args := []any{contextJSON, store.FormatTime(at), by, store.FormatTime(at)}
	if setNotes {
		q += `, notes = ?`
		args = append(args, notes)
	}
	q += ` WHERE network_id = ? AND id = ? AND context_version = ?`
	args = append(args, networkID, hostID, expectedVersion)
	res, err := p.tx.ExecContext(ctx, q, args...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (p *policyTx) ListHosts(ctx context.Context, networkID string) ([]store.HostRecord, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT `+sqliteHostCols+` FROM hosts WHERE network_id = ? ORDER BY id ASC`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.HostRecord, 0)
	for rows.Next() {
		h, err := scanSQLiteHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

func (p *policyTx) GetHost(ctx context.Context, networkID, hostID string) (*store.HostRecord, error) {
	h, err := scanSQLiteHost(p.tx.QueryRowContext(ctx, `SELECT `+sqliteHostCols+` FROM hosts WHERE network_id = ? AND id = ?`, networkID, hostID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return h, err
}

func (p *policyTx) SetHostPosture(ctx context.Context, networkID, hostID, mode string, protected bool, autonomy, l7Inspect string, at time.Time) error {
	prot := 0
	if protected {
		prot = 1
	}
	res, err := p.tx.ExecContext(ctx, `
		UPDATE hosts SET mode = ?, protected = ?, agent_autonomy = ?, l7_inspect = ?, mode_locked = 1, updated_at = ?
		WHERE network_id = ? AND id = ?`, mode, prot, autonomy, l7Inspect, store.FormatTime(at), networkID, hostID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) ListActiveRules(ctx context.Context, networkID string, now time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := p.tx.QueryContext(ctx, `
		SELECT `+sqliteRuleCols+` FROM policy_rules
		WHERE network_id = ? AND enabled = 1 AND revoked_at IS NULL AND expired_at IS NULL
		  AND (expires_at IS NULL OR expires_at > ?)
		ORDER BY id ASC`, networkID, store.FormatTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSQLiteRules(rows)
}

func (p *policyTx) ListTempGrantsForKey(ctx context.Context, networkID, hostID, pattern, l4Proto string, dstPort int, since time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := p.tx.QueryContext(ctx, `
		SELECT `+sqliteRuleCols+` FROM policy_rules
		WHERE network_id = ? AND kind = 'temp_grant' AND scope_type = 'host' AND scope_id = ?
		  AND pattern = ? AND l4_proto = ? AND dst_port = ? AND revoked_at IS NULL AND created_at >= ?
		ORDER BY created_at ASC`, networkID, hostID, pattern, l4Proto, dstPort, store.FormatTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSQLiteRules(rows)
}

func (p *policyTx) GetRule(ctx context.Context, networkID, id string) (*store.PolicyRuleRecord, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT `+sqliteRuleCols+` FROM policy_rules WHERE network_id = ? AND id = ?`, networkID, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rs, err := scanSQLiteRules(rows)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return &rs[0], nil
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return store.FormatTime(*t)
}

func (p *policyTx) InsertRule(ctx context.Context, r store.PolicyRuleRecord) error {
	en := 0
	if r.Enabled {
		en = 1
	}
	if r.Kind == "" {
		r.Kind = "permanent"
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO policy_rules (id, network_id, scope_type, scope_id, action, match_type, pattern, l4_proto, dst_port, expires_at, created_by, reason, enabled, created_at, revoked_at, kind, expired_at, review_item_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?)`,
		r.ID, r.NetworkID, r.ScopeType, r.ScopeID, r.Action, r.MatchType, r.Pattern, r.L4Proto, r.DstPort,
		nullTime(r.ExpiresAt), r.CreatedBy, r.Reason, en, store.FormatTime(r.CreatedAt), r.Kind, r.ReviewItemID)
	return err
}

func (p *policyTx) RevokeRule(ctx context.Context, networkID, id string, at time.Time) error {
	res, err := p.tx.ExecContext(ctx, `UPDATE policy_rules SET revoked_at = ? WHERE network_id = ? AND id = ? AND revoked_at IS NULL`,
		store.FormatTime(at), networkID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) MarkExpiredRules(ctx context.Context, networkID string, now time.Time) ([]store.PolicyRuleRecord, error) {
	nowS := store.FormatTime(now)
	rows, err := p.tx.QueryContext(ctx, `
		SELECT `+sqliteRuleCols+` FROM policy_rules
		WHERE network_id = ? AND expires_at IS NOT NULL AND expires_at <= ? AND expired_at IS NULL AND revoked_at IS NULL
		ORDER BY id ASC`, networkID, nowS)
	if err != nil {
		return nil, err
	}
	expired, err := scanSQLiteRules(rows)
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	for i := range expired {
		if _, err := p.tx.ExecContext(ctx, `UPDATE policy_rules SET expired_at = ? WHERE id = ? AND expired_at IS NULL`, nowS, expired[i].ID); err != nil {
			return nil, err
		}
		t := now
		expired[i].ExpiredAt = &t
	}
	return expired, nil
}

func (p *policyTx) GetReview(ctx context.Context, networkID, id string) (*store.ReviewItemRecord, error) {
	var r store.ReviewItemRecord
	var reasonsRaw, cAt, uAt string
	var resAt, lastOcc sql.NullString
	err := p.tx.QueryRowContext(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at
		FROM review_items WHERE network_id = ? AND id = ?`, networkID, id).
		Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &cAt, &uAt, &resAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &lastOcc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
	r.CreatedAt = store.ParseTime(cAt)
	r.UpdatedAt = store.ParseTime(uAt)
	if resAt.Valid {
		t := store.ParseTime(resAt.String)
		r.ResolvedAt = &t
	}
	r.LastOccurrenceAt = parseNullTime(lastOcc)
	return &r, nil
}

func (p *policyTx) ResolveReview(ctx context.Context, networkID, id string, expectedVersion int64, expectedDigest, status, resolution, note, by string, at time.Time) error {
	res, err := p.tx.ExecContext(ctx, `
		UPDATE review_items SET status = ?, resolution = ?, resolution_note = ?, resolved_by = ?, resolved_at = ?, updated_at = ?, version = version + 1
		WHERE network_id = ? AND id = ? AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')
		  AND (? = '' OR evidence_digest = ?) AND (? <= 0 OR version = ?)`,
		status, resolution, note, by, store.FormatTime(at), store.FormatTime(at),
		networkID, id, expectedDigest, expectedDigest, expectedVersion, expectedVersion)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrStaleReview
	}
	return nil
}

func (p *policyTx) InsertAudit(ctx context.Context, a store.PolicyAuditRecord) error {
	if a.ID == "" {
		a.ID = store.NewID()
	}
	if a.OldValueJSON == "" {
		a.OldValueJSON = "{}"
	}
	if a.NewValueJSON == "" {
		a.NewValueJSON = "{}"
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO policy_audit_log (id, network_id, revision, actor_type, actor_id, token_id, request_id, idempotency_key, action, target_ref, old_value_json, new_value_json, reason, created_at, assessment_id, proposal_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.NetworkID, a.Revision, a.ActorType, a.ActorID, a.TokenID, a.RequestID, a.IdempotencyKey, a.Action,
		a.TargetRef, a.OldValueJSON, a.NewValueJSON, a.Reason, store.FormatTime(a.CreatedAt), a.AssessmentID, a.ProposalHash)
	return err
}

const sqliteRevisionCols = "network_id, revision, state_version, content_sha256, sha256, signature_ed25519, key_id, payload_json, issued_at, valid_until, signature_mldsa65, mldsa65_key_id"

func scanSQLiteRevision(sc interface{ Scan(...any) error }) (*store.PolicyRevisionRecord, error) {
	var r store.PolicyRevisionRecord
	var iAt, vAt string
	if err := sc.Scan(&r.NetworkID, &r.Revision, &r.StateVersion, &r.ContentSHA256, &r.SHA256, &r.SignatureEd25519, &r.KeyID, &r.PayloadJSON, &iAt, &vAt, &r.SignatureMLDSA65, &r.MLDSA65KeyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	r.IssuedAt = store.ParseTime(iAt)
	r.ValidUntil = store.ParseTime(vAt)
	return &r, nil
}

func (p *policyTx) LatestRevision(ctx context.Context, networkID string) (*store.PolicyRevisionRecord, error) {
	return scanSQLiteRevision(p.tx.QueryRowContext(ctx, `SELECT `+sqliteRevisionCols+` FROM policy_revisions WHERE network_id = ? ORDER BY revision DESC LIMIT 1`, networkID))
}

func (p *policyTx) InsertRevision(ctx context.Context, r store.PolicyRevisionRecord) error {
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO policy_revisions (`+sqliteRevisionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.NetworkID, r.Revision, r.StateVersion, r.ContentSHA256, r.SHA256, r.SignatureEd25519, r.KeyID, r.PayloadJSON,
		store.FormatTime(r.IssuedAt), store.FormatTime(r.ValidUntil), r.SignatureMLDSA65, r.MLDSA65KeyID)
	return err
}

func (p *policyTx) InsertOutbox(ctx context.Context, o store.PolicyOutboxRecord) error {
	if o.ID == "" {
		o.ID = store.NewID()
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO policy_outbox (id, network_id, revision, sha256, status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)`,
		o.ID, o.NetworkID, o.Revision, o.SHA256, store.FormatTime(o.CreatedAt))
	return err
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "constraint failed: UNIQUE")
}

// ---------------------------------------------------------------- non-tx Phase 2

func (s *Store) GetNetworkStateVersion(ctx context.Context, networkID string) (int64, error) {
	var v int64
	err := s.readExec(ctx).QueryRowContext(ctx, `SELECT state_version FROM network_state WHERE network_id = ?`, networkID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func (s *Store) ListNetworksWithElapsedRules(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT DISTINCT network_id FROM policy_rules
		WHERE expires_at IS NOT NULL AND expires_at <= ? AND expired_at IS NULL AND revoked_at IS NULL
		ORDER BY network_id`, store.FormatTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) GetLatestRevision(ctx context.Context, networkID string) (*store.PolicyRevisionRecord, error) {
	return scanSQLiteRevision(s.readExec(ctx).QueryRowContext(ctx, `SELECT `+sqliteRevisionCols+` FROM policy_revisions WHERE network_id = ? ORDER BY revision DESC LIMIT 1`, networkID))
}

func (s *Store) GetRevision(ctx context.Context, networkID string, revision int64) (*store.PolicyRevisionRecord, error) {
	return scanSQLiteRevision(s.readExec(ctx).QueryRowContext(ctx, `SELECT `+sqliteRevisionCols+` FROM policy_revisions WHERE network_id = ? AND revision = ?`, networkID, revision))
}

func (s *Store) ListPendingPolicyOutbox(ctx context.Context, limit int) ([]store.PolicyOutboxRecord, error) {
	limit = store.NormalizeLimit(limit, 50, 200)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, network_id, revision, sha256, status, created_at FROM policy_outbox
		WHERE status = 'pending' ORDER BY network_id, revision LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.PolicyOutboxRecord, 0)
	for rows.Next() {
		var o store.PolicyOutboxRecord
		var cAt string
		if err := rows.Scan(&o.ID, &o.NetworkID, &o.Revision, &o.SHA256, &o.Status, &cAt); err != nil {
			return nil, err
		}
		o.CreatedAt = store.ParseTime(cAt)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) MarkPolicyOutboxPublished(ctx context.Context, id string, at time.Time) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE policy_outbox SET status = 'published', published_at = ? WHERE id = ? AND status = 'pending'`, store.FormatTime(at), id)
		return err
	})
}

func (s *Store) UpdateBeaconStats(ctx context.Context, key store.BaselineKey, flowStart time.Time, minIntervalSec int, resetAtOrBefore time.Time, score func(store.BeaconStats) float64) (store.BeaconStats, error) {
	var out store.BeaconStats
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var id string
		var last sql.NullString
		var st store.BeaconStats
		var err error
		if key.HostID, err = resolveWriteHost(ctx, tx, key.NetworkID, key.HostID); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT id, beacon_last_start, beacon_samples, beacon_mean_sec, beacon_m2, beacon_score FROM egress_baselines
			WHERE network_id = ? AND host_id = ? AND target_type = ? AND target = ? AND l4_proto = ? AND dst_port = ?`,
			key.NetworkID, key.HostID, key.TargetType, key.Target, key.L4Proto, key.DstPort).
			Scan(&id, &last, &st.Samples, &st.MeanSec, &st.M2, &st.BeaconScore)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if last.Valid {
			t := store.ParseTime(last.String)
			st.LastStart = &t
		}
		st = store.AccumulateBeacon(store.ResetBeaconAfterDismissal(st, flowStart, resetAtOrBefore), flowStart, minIntervalSec)
		if score != nil {
			st.BeaconScore = score(st)
		}
		if math.IsNaN(st.BeaconScore) || math.IsInf(st.BeaconScore, 0) {
			st.BeaconScore = 0
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE egress_baselines SET beacon_last_start = ?, beacon_samples = ?, beacon_mean_sec = ?, beacon_m2 = ?, beacon_score = ?
			WHERE id = ?`, nullTime(st.LastStart), st.Samples, st.MeanSec, st.M2, st.BeaconScore, id)
		out = st
		return err
	})
	return out, err
}

const sqliteEnrichCols = "target_type, target, status, rdap_server, registered_at, domain_age_days, registrar, asn, org, ti_matches_json, last_error, fetched_at, expires_at"

func scanSQLiteEnrichment(sc interface{ Scan(...any) error }) (*store.EnrichmentRecord, error) {
	var r store.EnrichmentRecord
	var regAt sql.NullString
	var age sql.NullInt64
	var fAt, eAt string
	if err := sc.Scan(&r.TargetType, &r.Target, &r.Status, &r.RDAPServer, &regAt, &age, &r.Registrar, &r.ASN, &r.Org, &r.TIMatchesJSON, &r.LastError, &fAt, &eAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	if regAt.Valid {
		t := store.ParseTime(regAt.String)
		r.RegisteredAt = &t
	}
	if age.Valid {
		v := int(age.Int64)
		r.DomainAgeDays = &v
	}
	r.FetchedAt = store.ParseTime(fAt)
	r.ExpiresAt = store.ParseTime(eAt)
	return &r, nil
}

func (s *Store) GetEnrichment(ctx context.Context, targetType, target string) (*store.EnrichmentRecord, error) {
	return scanSQLiteEnrichment(s.readExec(ctx).QueryRowContext(ctx, `SELECT `+sqliteEnrichCols+` FROM enrichment_cache WHERE target_type = ? AND target = ?`, targetType, target))
}

func (s *Store) lookupEnrichmentForTarget(ctx context.Context, targetType, target string) *store.EnrichmentRecord {
	if rec, err := s.GetEnrichment(ctx, targetType, target); err == nil {
		return rec
	}
	if targetType == "domain" {
		if reg := domain.ETLDPlusOne(target); reg != "" && reg != target {
			if rec, err := s.GetEnrichment(ctx, targetType, reg); err == nil {
				return rec
			}
		}
	}
	return nil
}

func (s *Store) UpsertEnrichment(ctx context.Context, r store.EnrichmentRecord) error {
	if r.TIMatchesJSON == "" {
		r.TIMatchesJSON = "[]"
	}
	var age any
	if r.DomainAgeDays != nil {
		age = *r.DomainAgeDays
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO enrichment_cache (`+sqliteEnrichCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(target_type, target) DO UPDATE SET
				status = excluded.status, rdap_server = excluded.rdap_server, registered_at = excluded.registered_at,
				domain_age_days = excluded.domain_age_days, registrar = excluded.registrar, asn = excluded.asn, org = excluded.org,
				ti_matches_json = excluded.ti_matches_json, last_error = excluded.last_error,
				fetched_at = excluded.fetched_at, expires_at = excluded.expires_at`,
			r.TargetType, r.Target, r.Status, r.RDAPServer, nullTime(r.RegisteredAt), age, r.Registrar, r.ASN, r.Org,
			r.TIMatchesJSON, r.LastError, store.FormatTime(r.FetchedAt), store.FormatTime(r.ExpiresAt))
		return err
	})
}

func (s *Store) UpdateReviewEvidence(ctx context.Context, networkID, id, expectedDigest, evidenceJSON, newDigest string, at time.Time) (bool, error) {
	var ok bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE review_items SET evidence_json = ?, evidence_digest = ?, version = version + 1, updated_at = ?
			WHERE network_id = ? AND id = ? AND evidence_digest = ?
			  AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
			evidenceJSON, newDigest, store.FormatTime(at), networkID, id, expectedDigest)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

func (s *Store) UpdateReviewReasonsEvidence(ctx context.Context, networkID, id string, expectedVersion int64, expectedDigest string, reasons []string, risk int, evidenceJSON, newDigest string, at time.Time) (bool, error) {
	var ok bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE review_items SET trigger_reasons_json = ?, risk_score = ?, evidence_json = ?, evidence_digest = ?, version = version + 1, updated_at = ?
			WHERE network_id = ? AND id = ? AND version = ? AND evidence_digest = ?
			  AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
			store.MarshalStringSlice(reasons), risk, evidenceJSON, newDigest, store.FormatTime(at), networkID, id, expectedVersion, expectedDigest)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

func (s *Store) ConsumeLLMBudget(ctx context.Context, day string, limit int) (bool, error) {
	var ok bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO llm_budget (day, used) VALUES (?, 0) ON CONFLICT(day) DO NOTHING`, day); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE llm_budget SET used = used + 1 WHERE day = ? AND used < ?`, day, limit)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

func (s *Store) ListReviewsPendingTriage(ctx context.Context, limit int) ([]store.ReviewItemRecord, error) {
	limit = store.NormalizeLimit(limit, 5, 50)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at
		FROM review_items r
		WHERE r.status IN ('new', 'needs_human') AND r.target != '__cardinality_overflow__'
		  AND NOT EXISTS (SELECT 1 FROM agent_assessments a WHERE a.review_item_id = r.id AND a.actor_type = 'llm_triage' AND a.evidence_digest = r.evidence_digest)
		ORDER BY r.risk_score DESC, r.updated_at DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ReviewItemRecord, 0)
	for rows.Next() {
		var r store.ReviewItemRecord
		var reasonsRaw, cAt, uAt string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &cAt, &uAt); err != nil {
			return nil, err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
		r.CreatedAt = store.ParseTime(cAt)
		r.UpdatedAt = store.ParseTime(uAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertAssessmentBound(ctx context.Context, a store.AssessmentRecord) (bool, error) {
	if a.ID == "" {
		a.ID = store.NewID()
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	if a.EvidenceRefsJSON == "" {
		a.EvidenceRefsJSON = "[]"
	}
	var ok bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO agent_assessments (id, review_item_id, actor_type, actor_id, provider, model_name, prompt_version, evidence_digest, recommended_action, risk_score, confidence, reasoning, evidence_refs_json, created_at)
			SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
			WHERE EXISTS (SELECT 1 FROM review_items WHERE id = ? AND evidence_digest = ?)`,
			a.ID, a.ReviewItemID, a.ActorType, a.ActorID, a.Provider, a.ModelName, a.PromptVersion,
			a.EvidenceDigest, a.RecommendedAction, a.RiskScore, a.Confidence, a.Reasoning,
			a.EvidenceRefsJSON, store.FormatTime(a.CreatedAt), a.ReviewItemID, a.EvidenceDigest)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

func (p *policyTx) SelectActiveReviews(ctx context.Context, f store.ActiveReviewFilter) ([]store.ReviewItemRecord, int, error) {
	where := []string{"network_id = ?", "status IN ('new', 'enriching', 'agent_triaged', 'needs_human')"}
	args := []any{f.NetworkID}
	if len(f.IDs) > 0 {
		ph, idArgs := inClause(f.IDs)
		where = append(where, "id IN ("+ph+")")
		args = append(args, idArgs...)
	}
	if f.HostID != "" {
		where = append(where, "host_id = ?")
		args = append(args, f.HostID)
	}
	if f.Status != "" {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	}
	if f.TargetType != "" {
		where = append(where, "target_type = ?")
		args = append(args, f.TargetType)
	}
	if f.MaxRisk != nil {
		where = append(where, "risk_score <= ?")
		args = append(args, *f.MaxRisk)
	}
	if f.UpdatedBefore != nil {
		where = append(where, "updated_at < ?")
		args = append(args, store.FormatTime(*f.UpdatedBefore))
	}
	if f.TriggerReason != "" {
		where = append(where, "EXISTS (SELECT 1 FROM json_each(review_items.trigger_reasons_json) WHERE value = ?)")
		args = append(args, f.TriggerReason)
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := p.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM review_items WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 {
		return []store.ReviewItemRecord{}, total, nil
	}
	rows, err := p.tx.QueryContext(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at
		FROM review_items WHERE `+cond+` ORDER BY updated_at ASC, id ASC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]store.ReviewItemRecord, 0)
	for rows.Next() {
		var r store.ReviewItemRecord
		var reasonsRaw, cAt, uAt string
		var resAt, lastOcc sql.NullString
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &cAt, &uAt, &resAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &lastOcc); err != nil {
			return nil, 0, err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
		r.CreatedAt = store.ParseTime(cAt)
		r.UpdatedAt = store.ParseTime(uAt)
		if resAt.Valid {
			t := store.ParseTime(resAt.String)
			r.ResolvedAt = &t
		}
		r.LastOccurrenceAt = parseNullTime(lastOcc)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *Store) LatestRevisionKeyIDs(ctx context.Context) (string, string, error) {
	var ed, ml string
	err := s.readExec(ctx).QueryRowContext(ctx, `SELECT key_id, mldsa65_key_id FROM policy_revisions ORDER BY issued_at DESC, revision DESC LIMIT 1`).Scan(&ed, &ml)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return ed, ml, err
}

func (s *Store) ListSigningKeys(ctx context.Context) ([]store.SigningKeyRecord, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `SELECT algorithm, key_id, public_key_b64, first_used_at, retired_at FROM policy_signing_keys ORDER BY algorithm, first_used_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SigningKeyRecord
	for rows.Next() {
		var r store.SigningKeyRecord
		var first string
		var retired sql.NullString
		if err := rows.Scan(&r.Algorithm, &r.KeyID, &r.PublicKeyB64, &first, &retired); err != nil {
			return nil, err
		}
		r.FirstUsedAt = store.ParseTime(first)
		if retired.Valid && retired.String != "" {
			t := store.ParseTime(retired.String)
			r.RetiredAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RecordSigningKey(ctx context.Context, rec store.SigningKeyRecord, retireKeyID string) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if retireKeyID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE policy_signing_keys SET retired_at = ? WHERE algorithm = ? AND key_id = ? AND retired_at IS NULL`,
			store.FormatTime(rec.FirstUsedAt), rec.Algorithm, retireKeyID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_signing_keys (algorithm, key_id, public_key_b64, first_used_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (algorithm, key_id) DO UPDATE SET retired_at = NULL`,
		rec.Algorithm, rec.KeyID, rec.PublicKeyB64, store.FormatTime(rec.FirstUsedAt)); err != nil {
		return err
	}
	return tx.Commit()
}
