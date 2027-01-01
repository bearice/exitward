package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- PolicyTx

type policyTx struct{ tx pgx.Tx }

func (s *Store) WithPolicyTx(ctx context.Context, fn func(tx store.PolicyTx) error) error {
	// Host merges lock host rows that concurrent evidence writers key-share;
	// retry the whole unit on deadlock/serialization failure.
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = s.policyTxOnce(ctx, fn); !isPGRetryable(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 20 * time.Millisecond):
		}
	}
	return err
}

func (s *Store) policyTxOnce(ctx context.Context, fn func(tx store.PolicyTx) error) error {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(&policyTx{tx: tx}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func isPGRetryable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01")
}

func (p *policyTx) LockNetwork(ctx context.Context, networkID string) (int64, error) {
	if _, err := p.tx.Exec(ctx, `INSERT INTO network_state (network_id, state_version) VALUES ($1, 0) ON CONFLICT DO NOTHING`, networkID); err != nil {
		return 0, err
	}
	var v int64
	// Row lock serializes all policy writers for this network until commit.
	err := p.tx.QueryRow(ctx, `SELECT state_version FROM network_state WHERE network_id = $1 FOR UPDATE`, networkID).Scan(&v)
	return v, err
}

func (p *policyTx) BumpStateVersion(ctx context.Context, networkID string, expected int64) (int64, error) {
	tag, err := p.tx.Exec(ctx, `UPDATE network_state SET state_version = state_version + 1 WHERE network_id = $1 AND state_version = $2`, networkID, expected)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() != 1 {
		return 0, store.ErrStateConflict
	}
	return expected + 1, nil
}

func (p *policyTx) GetIdempotency(ctx context.Context, principal, networkID, operation, key string) (*store.IdempotencyRecord, error) {
	var r store.IdempotencyRecord
	err := p.tx.QueryRow(ctx, `
		SELECT principal, network_id, operation, idempotency_key, request_digest, response_json::text, created_at
		FROM idempotency_ledger WHERE principal = $1 AND network_id = $2 AND operation = $3 AND idempotency_key = $4`,
		principal, networkID, operation, key).Scan(&r.Principal, &r.NetworkID, &r.Operation, &r.IdempotencyKey, &r.RequestDigest, &r.ResponseJSON, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func isPGUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (p *policyTx) PutIdempotency(ctx context.Context, r store.IdempotencyRecord) error {
	if r.ResponseJSON == "" {
		r.ResponseJSON = "{}"
	}
	_, err := p.tx.Exec(ctx, `
		INSERT INTO idempotency_ledger (principal, network_id, operation, idempotency_key, request_digest, response_json, created_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)`,
		r.Principal, r.NetworkID, r.Operation, r.IdempotencyKey, r.RequestDigest, r.ResponseJSON, r.CreatedAt.UTC())
	if isPGUnique(err) {
		return store.ErrIdempotencyConflict
	}
	return err
}

func (p *policyTx) ConsumeNonce(ctx context.Context, nonce, principal, networkID string, expiresAt, now time.Time) error {
	tag, err := p.tx.Exec(ctx, `
		INSERT INTO confirmation_nonces (nonce, principal, network_id, consumed_at, expires_at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (nonce) DO NOTHING`,
		nonce, principal, networkID, now.UTC(), expiresAt.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNonceReused
	}
	return nil
}

const pgHostCols = "id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at, context_json, context_version, context_updated_at, context_updated_by, l7_inspect"

func scanPGHost(sc interface{ Scan(...any) error }) (*store.HostRecord, error) {
	var h store.HostRecord
	var ctxJSON string
	var ctxAt *time.Time
	if err := sc.Scan(&h.ID, &h.NetworkID, &h.DisplayName, &h.Role, &h.Mode, &h.Protected, &h.AgentAutonomy, &h.Notes, &h.NameSource, &h.CreatedAt, &h.UpdatedAt,
		&ctxJSON, &h.ContextVersion, &ctxAt, &h.ContextUpdatedBy, &h.L7Inspect); err != nil {
		return nil, err
	}
	h.Context = store.HostContextRaw(ctxJSON)
	if ctxAt != nil {
		t := ctxAt.UTC()
		h.ContextUpdatedAt = &t
	}
	return &h, nil
}

func (p *policyTx) SetHostContext(ctx context.Context, networkID, hostID, contextJSON string, setNotes bool, notes string, expectedVersion int64, by string, at time.Time) (bool, error) {
	tag, err := p.tx.Exec(ctx, `
		UPDATE hosts SET context_json = $1, context_version = context_version + 1, context_updated_at = $2, context_updated_by = $3, updated_at = $2,
			notes = CASE WHEN $4::boolean THEN $5 ELSE notes END
		WHERE network_id = $6 AND id = $7 AND context_version = $8`,
		contextJSON, at.UTC(), by, setNotes, notes, networkID, hostID, expectedVersion)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *policyTx) ListHosts(ctx context.Context, networkID string) ([]store.HostRecord, error) {
	rows, err := p.tx.Query(ctx, `SELECT `+pgHostCols+` FROM hosts WHERE network_id = $1 ORDER BY id ASC FOR KEY SHARE`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.HostRecord, 0)
	for rows.Next() {
		h, err := scanPGHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}

func (p *policyTx) GetHost(ctx context.Context, networkID, hostID string) (*store.HostRecord, error) {
	h, err := scanPGHost(p.tx.QueryRow(ctx, `SELECT `+pgHostCols+` FROM hosts WHERE network_id = $1 AND id = $2`, networkID, hostID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return h, err
}

func (p *policyTx) SetHostPosture(ctx context.Context, networkID, hostID, mode string, protected bool, autonomy, l7Inspect string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `
		UPDATE hosts SET mode = $1, protected = $2, agent_autonomy = $3, l7_inspect = $4, mode_locked = TRUE, updated_at = $5
		WHERE network_id = $6 AND id = $7`, mode, protected, autonomy, l7Inspect, at.UTC(), networkID, hostID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) ListActiveRules(ctx context.Context, networkID string, now time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := p.tx.Query(ctx, `
		SELECT `+pgRuleCols+` FROM policy_rules
		WHERE network_id = $1 AND enabled = TRUE AND revoked_at IS NULL AND expired_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $2)
		ORDER BY id ASC`, networkID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGRules(rows)
}

func (p *policyTx) ListTempGrantsForKey(ctx context.Context, networkID, hostID, pattern, l4Proto string, dstPort int, since time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := p.tx.Query(ctx, `
		SELECT `+pgRuleCols+` FROM policy_rules
		WHERE network_id = $1 AND kind = 'temp_grant' AND scope_type = 'host' AND scope_id = $2
		  AND pattern = $3 AND l4_proto = $4 AND dst_port = $5 AND revoked_at IS NULL AND created_at >= $6
		ORDER BY created_at ASC`, networkID, hostID, pattern, l4Proto, dstPort, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGRules(rows)
}

func (p *policyTx) GetRule(ctx context.Context, networkID, id string) (*store.PolicyRuleRecord, error) {
	rows, err := p.tx.Query(ctx, `SELECT `+pgRuleCols+` FROM policy_rules WHERE network_id = $1 AND id = $2`, networkID, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rs, err := scanPGRules(rows)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, store.ErrNotFound
	}
	return &rs[0], nil
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func (p *policyTx) InsertRule(ctx context.Context, r store.PolicyRuleRecord) error {
	if r.Kind == "" {
		r.Kind = "permanent"
	}
	_, err := p.tx.Exec(ctx, `
		INSERT INTO policy_rules (id, network_id, scope_type, scope_id, action, match_type, pattern, l4_proto, dst_port, expires_at, created_by, reason, enabled, created_at, revoked_at, kind, expired_at, review_item_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NULL, $15, NULL, $16)`,
		r.ID, r.NetworkID, r.ScopeType, r.ScopeID, r.Action, r.MatchType, r.Pattern, r.L4Proto, r.DstPort,
		utcPtr(r.ExpiresAt), r.CreatedBy, r.Reason, r.Enabled, r.CreatedAt.UTC(), r.Kind, r.ReviewItemID)
	return err
}

func (p *policyTx) RevokeRule(ctx context.Context, networkID, id string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `UPDATE policy_rules SET revoked_at = $1 WHERE network_id = $2 AND id = $3 AND revoked_at IS NULL`, at.UTC(), networkID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) MarkExpiredRules(ctx context.Context, networkID string, now time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := p.tx.Query(ctx, `
		UPDATE policy_rules SET expired_at = $2
		WHERE network_id = $1 AND expires_at IS NOT NULL AND expires_at <= $2 AND expired_at IS NULL AND revoked_at IS NULL
		RETURNING `+pgRuleCols, networkID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGRules(rows)
}

func (p *policyTx) GetReview(ctx context.Context, networkID, id string) (*store.ReviewItemRecord, error) {
	var r store.ReviewItemRecord
	var reasonsRaw string
	err := p.tx.QueryRow(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json::text, status, risk_score, version, evidence_digest, evidence_json::text, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at
		FROM review_items WHERE network_id = $1 AND id = $2`, networkID, id).
		Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &r.CreatedAt, &r.UpdatedAt, &r.ResolvedAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &r.LastOccurrenceAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
	return &r, nil
}

func (p *policyTx) ResolveReview(ctx context.Context, networkID, id string, expectedVersion int64, expectedDigest, status, resolution, note, by string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `
		UPDATE review_items SET status = $1, resolution = $2, resolution_note = $3, resolved_by = $4, resolved_at = $5, updated_at = $5, version = version + 1
		WHERE network_id = $6 AND id = $7 AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')
		  AND ($8::text = '' OR evidence_digest = $8::text) AND ($9::bigint <= 0 OR version = $9::bigint)`,
		status, resolution, note, by, at.UTC(), networkID, id, expectedDigest, expectedVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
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
	_, err := p.tx.Exec(ctx, `
		INSERT INTO policy_audit_log (id, network_id, revision, actor_type, actor_id, token_id, request_id, idempotency_key, action, target_ref, old_value_json, new_value_json, reason, created_at, assessment_id, proposal_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13, $14, $15, $16)`,
		a.ID, a.NetworkID, a.Revision, a.ActorType, a.ActorID, a.TokenID, a.RequestID, a.IdempotencyKey, a.Action,
		a.TargetRef, a.OldValueJSON, a.NewValueJSON, a.Reason, a.CreatedAt.UTC(), a.AssessmentID, a.ProposalHash)
	return err
}

const pgRevisionCols = "network_id, revision, state_version, content_sha256, sha256, signature_ed25519, key_id, payload_json, issued_at, valid_until, signature_mldsa65, mldsa65_key_id"

func scanPGRevision(sc interface{ Scan(...any) error }) (*store.PolicyRevisionRecord, error) {
	var r store.PolicyRevisionRecord
	if err := sc.Scan(&r.NetworkID, &r.Revision, &r.StateVersion, &r.ContentSHA256, &r.SHA256, &r.SignatureEd25519, &r.KeyID, &r.PayloadJSON, &r.IssuedAt, &r.ValidUntil, &r.SignatureMLDSA65, &r.MLDSA65KeyID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	r.IssuedAt = r.IssuedAt.UTC()
	r.ValidUntil = r.ValidUntil.UTC()
	return &r, nil
}

func (p *policyTx) LatestRevision(ctx context.Context, networkID string) (*store.PolicyRevisionRecord, error) {
	return scanPGRevision(p.tx.QueryRow(ctx, `SELECT `+pgRevisionCols+` FROM policy_revisions WHERE network_id = $1 ORDER BY revision DESC LIMIT 1`, networkID))
}

func (p *policyTx) InsertRevision(ctx context.Context, r store.PolicyRevisionRecord) error {
	_, err := p.tx.Exec(ctx, `
		INSERT INTO policy_revisions (`+pgRevisionCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		r.NetworkID, r.Revision, r.StateVersion, r.ContentSHA256, r.SHA256, r.SignatureEd25519, r.KeyID, r.PayloadJSON,
		r.IssuedAt.UTC(), r.ValidUntil.UTC(), r.SignatureMLDSA65, r.MLDSA65KeyID)
	return err
}

func (p *policyTx) InsertOutbox(ctx context.Context, o store.PolicyOutboxRecord) error {
	if o.ID == "" {
		o.ID = store.NewID()
	}
	_, err := p.tx.Exec(ctx, `
		INSERT INTO policy_outbox (id, network_id, revision, sha256, status, created_at) VALUES ($1, $2, $3, $4, 'pending', $5)`,
		o.ID, o.NetworkID, o.Revision, o.SHA256, o.CreatedAt.UTC())
	return err
}

// ---------------------------------------------------------------- non-tx Phase 2

func (s *Store) GetNetworkStateVersion(ctx context.Context, networkID string) (int64, error) {
	var v int64
	err := s.db(ctx).QueryRow(ctx, `SELECT state_version FROM network_state WHERE network_id = $1`, networkID).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func (s *Store) ListNetworksWithElapsedRules(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT DISTINCT network_id FROM policy_rules
		WHERE expires_at IS NOT NULL AND expires_at <= $1 AND expired_at IS NULL AND revoked_at IS NULL
		ORDER BY network_id`, now.UTC())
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
	return scanPGRevision(s.db(ctx).QueryRow(ctx, `SELECT `+pgRevisionCols+` FROM policy_revisions WHERE network_id = $1 ORDER BY revision DESC LIMIT 1`, networkID))
}

func (s *Store) GetRevision(ctx context.Context, networkID string, revision int64) (*store.PolicyRevisionRecord, error) {
	return scanPGRevision(s.db(ctx).QueryRow(ctx, `SELECT `+pgRevisionCols+` FROM policy_revisions WHERE network_id = $1 AND revision = $2`, networkID, revision))
}

func (s *Store) ListPendingPolicyOutbox(ctx context.Context, limit int) ([]store.PolicyOutboxRecord, error) {
	limit = store.NormalizeLimit(limit, 50, 200)
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, network_id, revision, sha256, status, created_at FROM policy_outbox
		WHERE status = 'pending' ORDER BY network_id, revision LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.PolicyOutboxRecord, 0)
	for rows.Next() {
		var o store.PolicyOutboxRecord
		if err := rows.Scan(&o.ID, &o.NetworkID, &o.Revision, &o.SHA256, &o.Status, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) MarkPolicyOutboxPublished(ctx context.Context, id string, at time.Time) error {
	_, err := s.db(ctx).Exec(ctx, `UPDATE policy_outbox SET status = 'published', published_at = $1 WHERE id = $2 AND status = 'pending'`, at.UTC(), id)
	return err
}

func (s *Store) UpdateBeaconStats(ctx context.Context, key store.BaselineKey, flowStart time.Time, minIntervalSec int, resetAtOrBefore time.Time, score func(store.BeaconStats) float64) (store.BeaconStats, error) {
	var out store.BeaconStats
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if key.HostID, err = lockWriteHost(ctx, tx, key.NetworkID, key.HostID); err != nil {
		return out, err
	}
	var id string
	var st store.BeaconStats
	err = tx.QueryRow(ctx, `
		SELECT id, beacon_last_start, beacon_samples, beacon_mean_sec, beacon_m2, beacon_score FROM egress_baselines
		WHERE network_id = $1 AND host_id = $2 AND target_type = $3 AND target = $4 AND l4_proto = $5 AND dst_port = $6
		FOR UPDATE`,
		key.NetworkID, key.HostID, key.TargetType, key.Target, key.L4Proto, key.DstPort).
		Scan(&id, &st.LastStart, &st.Samples, &st.MeanSec, &st.M2, &st.BeaconScore)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, store.ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if st.LastStart != nil {
		u := st.LastStart.UTC()
		st.LastStart = &u
	}
	st = store.AccumulateBeacon(store.ResetBeaconAfterDismissal(st, flowStart, resetAtOrBefore), flowStart, minIntervalSec)
	if score != nil {
		st.BeaconScore = score(st)
	}
	if math.IsNaN(st.BeaconScore) || math.IsInf(st.BeaconScore, 0) {
		st.BeaconScore = 0
	}
	if _, err := tx.Exec(ctx, `
		UPDATE egress_baselines SET beacon_last_start = $1, beacon_samples = $2, beacon_mean_sec = $3, beacon_m2 = $4, beacon_score = $5
		WHERE id = $6`, utcPtr(st.LastStart), st.Samples, st.MeanSec, st.M2, st.BeaconScore, id); err != nil {
		return out, err
	}
	return st, tx.Commit(ctx)
}

const pgEnrichCols = "target_type, target, status, rdap_server, registered_at, domain_age_days, registrar, asn, org, ti_matches_json::text, last_error, fetched_at, expires_at"

func scanPGEnrichment(sc interface{ Scan(...any) error }) (*store.EnrichmentRecord, error) {
	var r store.EnrichmentRecord
	if err := sc.Scan(&r.TargetType, &r.Target, &r.Status, &r.RDAPServer, &r.RegisteredAt, &r.DomainAgeDays, &r.Registrar, &r.ASN, &r.Org, &r.TIMatchesJSON, &r.LastError, &r.FetchedAt, &r.ExpiresAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	return &r, nil
}

func (s *Store) GetEnrichment(ctx context.Context, targetType, target string) (*store.EnrichmentRecord, error) {
	return scanPGEnrichment(s.db(ctx).QueryRow(ctx, `SELECT `+pgEnrichCols+` FROM enrichment_cache WHERE target_type = $1 AND target = $2`, targetType, target))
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
	_, err := s.db(ctx).Exec(ctx, `
		INSERT INTO enrichment_cache (target_type, target, status, rdap_server, registered_at, domain_age_days, registrar, asn, org, ti_matches_json, last_error, fetched_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13)
		ON CONFLICT (target_type, target) DO UPDATE SET
			status = EXCLUDED.status, rdap_server = EXCLUDED.rdap_server, registered_at = EXCLUDED.registered_at,
			domain_age_days = EXCLUDED.domain_age_days, registrar = EXCLUDED.registrar, asn = EXCLUDED.asn, org = EXCLUDED.org,
			ti_matches_json = EXCLUDED.ti_matches_json, last_error = EXCLUDED.last_error,
			fetched_at = EXCLUDED.fetched_at, expires_at = EXCLUDED.expires_at`,
		r.TargetType, r.Target, r.Status, r.RDAPServer, utcPtr(r.RegisteredAt), r.DomainAgeDays, r.Registrar, r.ASN, r.Org,
		r.TIMatchesJSON, r.LastError, r.FetchedAt.UTC(), r.ExpiresAt.UTC())
	return err
}

func (s *Store) UpdateReviewEvidence(ctx context.Context, networkID, id, expectedDigest, evidenceJSON, newDigest string, at time.Time) (bool, error) {
	tag, err := s.db(ctx).Exec(ctx, `
		UPDATE review_items SET evidence_json = $1::jsonb, evidence_digest = $2, version = version + 1, updated_at = $3
		WHERE network_id = $4 AND id = $5 AND evidence_digest = $6
		  AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
		evidenceJSON, newDigest, at.UTC(), networkID, id, expectedDigest)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) UpdateReviewReasonsEvidence(ctx context.Context, networkID, id string, expectedVersion int64, expectedDigest string, reasons []string, risk int, evidenceJSON, newDigest string, at time.Time) (bool, error) {
	tag, err := s.db(ctx).Exec(ctx, `
		UPDATE review_items SET trigger_reasons_json = $1::jsonb, risk_score = $2, evidence_json = $3::jsonb, evidence_digest = $4, version = version + 1, updated_at = $5
		WHERE network_id = $6 AND id = $7 AND version = $8 AND evidence_digest = $9
		  AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
		store.MarshalStringSlice(reasons), risk, evidenceJSON, newDigest, at.UTC(), networkID, id, expectedVersion, expectedDigest)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) ConsumeLLMBudget(ctx context.Context, day string, limit int) (bool, error) {
	if _, err := s.db(ctx).Exec(ctx, `INSERT INTO llm_budget (day, used) VALUES ($1, 0) ON CONFLICT DO NOTHING`, day); err != nil {
		return false, err
	}
	tag, err := s.db(ctx).Exec(ctx, `UPDATE llm_budget SET used = used + 1 WHERE day = $1 AND used < $2`, day, limit)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) ListReviewsPendingTriage(ctx context.Context, limit int) ([]store.ReviewItemRecord, error) {
	limit = store.NormalizeLimit(limit, 5, 50)
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json::text, status, risk_score, version, evidence_digest, evidence_json::text, occurrence_count, created_at, updated_at
		FROM review_items r
		WHERE r.status IN ('new', 'needs_human') AND r.target <> '__cardinality_overflow__'
		  AND NOT EXISTS (SELECT 1 FROM agent_assessments a WHERE a.review_item_id = r.id AND a.actor_type = 'llm_triage' AND a.evidence_digest = r.evidence_digest)
		ORDER BY r.risk_score DESC, r.updated_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ReviewItemRecord, 0)
	for rows.Next() {
		var r store.ReviewItemRecord
		var reasonsRaw string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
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
	tag, err := s.db(ctx).Exec(ctx, `
		INSERT INTO agent_assessments (id, review_item_id, actor_type, actor_id, provider, model_name, prompt_version, evidence_digest, recommended_action, risk_score, confidence, reasoning, evidence_refs_json, created_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14
		WHERE EXISTS (SELECT 1 FROM review_items WHERE id = $2 AND evidence_digest = $8)`,
		a.ID, a.ReviewItemID, a.ActorType, a.ActorID, a.Provider, a.ModelName, a.PromptVersion,
		a.EvidenceDigest, a.RecommendedAction, a.RiskScore, a.Confidence, a.Reasoning,
		a.EvidenceRefsJSON, a.CreatedAt.UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *policyTx) SelectActiveReviews(ctx context.Context, f store.ActiveReviewFilter) ([]store.ReviewItemRecord, int, error) {
	where := []string{"network_id = $1", "status IN ('new', 'enriching', 'agent_triaged', 'needs_human')"}
	args := []any{f.NetworkID}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if len(f.IDs) > 0 {
		add("id = ANY($%d)", f.IDs)
	}
	if f.HostID != "" {
		add("host_id = $%d", f.HostID)
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if f.TargetType != "" {
		add("target_type = $%d", f.TargetType)
	}
	if f.MaxRisk != nil {
		add("risk_score <= $%d", *f.MaxRisk)
	}
	if f.UpdatedBefore != nil {
		add("updated_at < $%d", f.UpdatedBefore.UTC())
	}
	if f.TriggerReason != "" {
		add("trigger_reasons_json ? $%d", f.TriggerReason)
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := p.tx.QueryRow(ctx, `SELECT COUNT(*) FROM review_items WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		return []store.ReviewItemRecord{}, total, nil
	}
	args = append(args, f.Limit)
	rows, err := p.tx.Query(ctx, fmt.Sprintf(`
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json::text, status, risk_score, version, evidence_digest, evidence_json::text, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at
		FROM review_items WHERE %s ORDER BY updated_at ASC, id ASC LIMIT $%d FOR UPDATE`, cond, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]store.ReviewItemRecord, 0)
	for rows.Next() {
		var r store.ReviewItemRecord
		var reasonsRaw string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &r.CreatedAt, &r.UpdatedAt, &r.ResolvedAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &r.LastOccurrenceAt); err != nil {
			return nil, 0, err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *Store) LatestRevisionKeyIDs(ctx context.Context) (string, string, error) {
	var ed, ml string
	err := s.db(ctx).QueryRow(ctx, `SELECT key_id, mldsa65_key_id FROM policy_revisions ORDER BY issued_at DESC, revision DESC LIMIT 1`).Scan(&ed, &ml)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return ed, ml, err
}

func (s *Store) ListSigningKeys(ctx context.Context) ([]store.SigningKeyRecord, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT algorithm, key_id, public_key_b64, first_used_at, retired_at FROM policy_signing_keys ORDER BY algorithm, first_used_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SigningKeyRecord
	for rows.Next() {
		var r store.SigningKeyRecord
		if err := rows.Scan(&r.Algorithm, &r.KeyID, &r.PublicKeyB64, &r.FirstUsedAt, &r.RetiredAt); err != nil {
			return nil, err
		}
		r.FirstUsedAt = r.FirstUsedAt.UTC()
		if r.RetiredAt != nil {
			t := r.RetiredAt.UTC()
			r.RetiredAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RecordSigningKey(ctx context.Context, rec store.SigningKeyRecord, retireKeyID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if retireKeyID != "" {
		if _, err := tx.Exec(ctx, `UPDATE policy_signing_keys SET retired_at = $1 WHERE algorithm = $2 AND key_id = $3 AND retired_at IS NULL`,
			rec.FirstUsedAt.UTC(), rec.Algorithm, retireKeyID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO policy_signing_keys (algorithm, key_id, public_key_b64, first_used_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (algorithm, key_id) DO UPDATE SET retired_at = NULL`,
		rec.Algorithm, rec.KeyID, rec.PublicKeyB64, rec.FirstUsedAt.UTC()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
