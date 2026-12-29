package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- signal suppressions

type pgRunner interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const pgSuppressionCols = "id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, l4_proto, dst_port, reason, created_by, created_at, expires_at, revoked_at, revoked_by, hit_count, last_hit_at"

func scanPGSuppression(sc interface{ Scan(...any) error }) (*store.SignalSuppressionRecord, error) {
	var r store.SignalSuppressionRecord
	if err := sc.Scan(&r.ID, &r.NetworkID, &r.Source, &r.MatchKind, &r.MatchValue, &r.ScopeType, &r.ScopeID,
		&r.TargetType, &r.TargetValue, &r.L4Proto, &r.DstPort, &r.Reason, &r.CreatedBy, &r.CreatedAt, &r.ExpiresAt,
		&r.RevokedAt, &r.RevokedBy, &r.HitCount, &r.LastHitAt); err != nil {
		return nil, err
	}
	r.CreatedAt = r.CreatedAt.UTC()
	r.ExpiresAt, r.RevokedAt, r.LastHitAt = utcPtr(r.ExpiresAt), utcPtr(r.RevokedAt), utcPtr(r.LastHitAt)
	return &r, nil
}

func scanPGSuppressions(rows pgx.Rows) ([]store.SignalSuppressionRecord, error) {
	defer rows.Close()
	out := make([]store.SignalSuppressionRecord, 0)
	for rows.Next() {
		r, err := scanPGSuppression(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func pgInsertSuppression(ctx context.Context, db pgRunner, r store.SignalSuppressionRecord) error {
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	_, err := db.Exec(ctx, `
		INSERT INTO signal_suppressions (`+pgSuppressionCols+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NULL, '', 0, NULL)`,
		r.ID, r.NetworkID, r.Source, r.MatchKind, r.MatchValue, r.ScopeType, r.ScopeID, r.TargetType, r.TargetValue,
		r.L4Proto, r.DstPort, r.Reason, r.CreatedBy, r.CreatedAt.UTC(), utcPtr(r.ExpiresAt))
	return err
}

func pgGetSuppression(ctx context.Context, db pgRunner, networkID, id string) (*store.SignalSuppressionRecord, error) {
	r, err := scanPGSuppression(db.QueryRow(ctx,
		`SELECT `+pgSuppressionCols+` FROM signal_suppressions WHERE network_id = $1 AND id = $2`, networkID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func pgRevokeSuppression(ctx context.Context, db pgRunner, networkID, id, by string, at time.Time) error {
	tag, err := db.Exec(ctx, `
		UPDATE signal_suppressions SET revoked_at = $1, revoked_by = $2
		WHERE network_id = $3 AND id = $4 AND revoked_at IS NULL`, at.UTC(), by, networkID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) CreateSignalSuppression(ctx context.Context, rec store.SignalSuppressionRecord) error {
	return pgInsertSuppression(ctx, s.db(ctx), rec)
}

func (s *Store) GetSignalSuppression(ctx context.Context, networkID, id string) (*store.SignalSuppressionRecord, error) {
	return pgGetSuppression(ctx, s.db(ctx), networkID, id)
}

func (s *Store) ListSignalSuppressions(ctx context.Context, q store.SignalSuppressionQuery) ([]store.SignalSuppressionRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.SignalSuppressionRecord{}, nil
	}
	args := []any{q.NetworkIDs}
	where := []string{"network_id = ANY($1)"}
	if q.HostID != "" {
		args = append(args, q.HostID)
		where = append(where, "scope_type = 'host' AND scope_id = $"+strconv.Itoa(len(args)))
	}
	if !q.IncludeInactive {
		now := q.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		args = append(args, now.UTC())
		where = append(where, "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $"+strconv.Itoa(len(args))+")")
	}
	args = append(args, store.NormalizeLimit(q.Limit, 200, 500))
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgSuppressionCols+` FROM signal_suppressions
		WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	return scanPGSuppressions(rows)
}

func (s *Store) ListActiveSignalSuppressions(ctx context.Context, networkID string, now time.Time) ([]store.SignalSuppressionRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgSuppressionCols+` FROM signal_suppressions
		WHERE network_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)
		ORDER BY created_at ASC, id ASC`, networkID, now.UTC())
	if err != nil {
		return nil, err
	}
	return scanPGSuppressions(rows)
}

func (s *Store) RevokeSignalSuppression(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error {
	return pgRevokeSuppression(ctx, s.db(ctx), networkID, id, revokedBy, revokedAt)
}

func (s *Store) RecordSignalSuppressionHit(ctx context.Context, id string, hitAt time.Time) error {
	_, err := s.db(ctx).Exec(ctx, `
		UPDATE signal_suppressions
		SET hit_count = hit_count + 1,
		    last_hit_at = CASE WHEN last_hit_at IS NULL OR last_hit_at < $1 THEN $1 ELSE last_hit_at END
		WHERE id = $2`, hitAt.UTC(), id)
	return err
}

// ---------------------------------------------------------------- PolicyTx surface

func (p *policyTx) InsertSignalSuppression(ctx context.Context, rec store.SignalSuppressionRecord) error {
	return pgInsertSuppression(ctx, p.tx, rec)
}

func (p *policyTx) GetSignalSuppression(ctx context.Context, networkID, id string) (*store.SignalSuppressionRecord, error) {
	return pgGetSuppression(ctx, p.tx, networkID, id)
}

func (p *policyTx) RevokeSignalSuppression(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error {
	return pgRevokeSuppression(ctx, p.tx, networkID, id, revokedBy, revokedAt)
}

func (p *policyTx) ExpireSignalSuppressions(ctx context.Context, now time.Time) ([]store.SignalSuppressionRecord, error) {
	rows, err := p.tx.Query(ctx, `
		UPDATE signal_suppressions SET revoked_at = $1, revoked_by = 'expiry-reaper'
		WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= $1
		RETURNING `+pgSuppressionCols, now.UTC())
	if err != nil {
		return nil, err
	}
	return scanPGSuppressions(rows)
}
