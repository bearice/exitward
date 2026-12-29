package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- signal suppressions

type sqlRunner interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const sqliteSuppressionCols = "id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, l4_proto, dst_port, reason, created_by, created_at, expires_at, revoked_at, revoked_by, hit_count, last_hit_at"

func scanSQLiteSuppression(sc interface{ Scan(...any) error }) (*store.SignalSuppressionRecord, error) {
	var r store.SignalSuppressionRecord
	var cAt string
	var expAt, revAt, hitAt sql.NullString
	if err := sc.Scan(&r.ID, &r.NetworkID, &r.Source, &r.MatchKind, &r.MatchValue, &r.ScopeType, &r.ScopeID,
		&r.TargetType, &r.TargetValue, &r.L4Proto, &r.DstPort, &r.Reason, &r.CreatedBy, &cAt, &expAt, &revAt,
		&r.RevokedBy, &r.HitCount, &hitAt); err != nil {
		return nil, err
	}
	r.CreatedAt = store.ParseTime(cAt)
	r.ExpiresAt = parseNullTime(expAt)
	r.RevokedAt = parseNullTime(revAt)
	r.LastHitAt = parseNullTime(hitAt)
	return &r, nil
}

func parseNullTime(v sql.NullString) *time.Time {
	if !v.Valid || v.String == "" {
		return nil
	}
	t := store.ParseTime(v.String)
	return &t
}

func scanSQLiteSuppressions(rows *sql.Rows) ([]store.SignalSuppressionRecord, error) {
	defer rows.Close()
	out := make([]store.SignalSuppressionRecord, 0)
	for rows.Next() {
		r, err := scanSQLiteSuppression(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func insertSuppression(ctx context.Context, db sqlRunner, r store.SignalSuppressionRecord) error {
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO signal_suppressions (`+sqliteSuppressionCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', 0, NULL)`,
		r.ID, r.NetworkID, r.Source, r.MatchKind, r.MatchValue, r.ScopeType, r.ScopeID, r.TargetType, r.TargetValue,
		r.L4Proto, r.DstPort, r.Reason, r.CreatedBy, store.FormatTime(r.CreatedAt), nullTime(r.ExpiresAt))
	return err
}

func getSuppression(ctx context.Context, db sqlRunner, networkID, id string) (*store.SignalSuppressionRecord, error) {
	r, err := scanSQLiteSuppression(db.QueryRowContext(ctx,
		`SELECT `+sqliteSuppressionCols+` FROM signal_suppressions WHERE network_id = ? AND id = ?`, networkID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func revokeSuppression(ctx context.Context, db sqlRunner, networkID, id, by string, at time.Time) error {
	res, err := db.ExecContext(ctx, `
		UPDATE signal_suppressions SET revoked_at = ?, revoked_by = ?
		WHERE network_id = ? AND id = ? AND revoked_at IS NULL`, store.FormatTime(at), by, networkID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) CreateSignalSuppression(ctx context.Context, rec store.SignalSuppressionRecord) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error { return insertSuppression(ctx, tx, rec) })
}

func (s *Store) GetSignalSuppression(ctx context.Context, networkID, id string) (*store.SignalSuppressionRecord, error) {
	r, err := scanSQLiteSuppression(s.readExec(ctx).QueryRowContext(ctx,
		`SELECT `+sqliteSuppressionCols+` FROM signal_suppressions WHERE network_id = ? AND id = ?`, networkID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func (s *Store) ListSignalSuppressions(ctx context.Context, q store.SignalSuppressionQuery) ([]store.SignalSuppressionRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.SignalSuppressionRecord{}, nil
	}
	ph, args := inClause(q.NetworkIDs)
	where := []string{"network_id IN (" + ph + ")"}
	if q.HostID != "" {
		where = append(where, "scope_type = 'host' AND scope_id = ?")
		args = append(args, q.HostID)
	}
	if !q.IncludeInactive {
		now := q.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		where = append(where, "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)")
		args = append(args, store.FormatTime(now))
	}
	args = append(args, store.NormalizeLimit(q.Limit, 200, 500))
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteSuppressionCols+` FROM signal_suppressions
		WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	return scanSQLiteSuppressions(rows)
}

func (s *Store) ListActiveSignalSuppressions(ctx context.Context, networkID string, now time.Time) ([]store.SignalSuppressionRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteSuppressionCols+` FROM signal_suppressions
		WHERE network_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
		ORDER BY created_at ASC, id ASC`, networkID, store.FormatTime(now))
	if err != nil {
		return nil, err
	}
	return scanSQLiteSuppressions(rows)
}

func (s *Store) RevokeSignalSuppression(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error { return revokeSuppression(ctx, tx, networkID, id, revokedBy, revokedAt) })
}

func (s *Store) RecordSignalSuppressionHit(ctx context.Context, id string, hitAt time.Time) error {
	at := store.FormatTime(hitAt)
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE signal_suppressions
			SET hit_count = hit_count + 1,
			    last_hit_at = CASE WHEN last_hit_at IS NULL OR last_hit_at < ? THEN ? ELSE last_hit_at END
			WHERE id = ?`, at, at, id)
		return err
	})
}

// ---------------------------------------------------------------- PolicyTx surface

func (p *policyTx) InsertSignalSuppression(ctx context.Context, rec store.SignalSuppressionRecord) error {
	return insertSuppression(ctx, p.tx, rec)
}

func (p *policyTx) GetSignalSuppression(ctx context.Context, networkID, id string) (*store.SignalSuppressionRecord, error) {
	return getSuppression(ctx, p.tx, networkID, id)
}

func (p *policyTx) RevokeSignalSuppression(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error {
	return revokeSuppression(ctx, p.tx, networkID, id, revokedBy, revokedAt)
}

func (p *policyTx) ExpireSignalSuppressions(ctx context.Context, now time.Time) ([]store.SignalSuppressionRecord, error) {
	nowS := store.FormatTime(now)
	rows, err := p.tx.QueryContext(ctx, `
		SELECT `+sqliteSuppressionCols+` FROM signal_suppressions
		WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?
		ORDER BY network_id ASC, id ASC`, nowS)
	if err != nil {
		return nil, err
	}
	expired, err := scanSQLiteSuppressions(rows)
	if err != nil {
		return nil, err
	}
	for i := range expired {
		if _, err := p.tx.ExecContext(ctx, `UPDATE signal_suppressions SET revoked_at = ?, revoked_by = 'expiry-reaper' WHERE id = ? AND revoked_at IS NULL`,
			nowS, expired[i].ID); err != nil {
			return nil, err
		}
		t := now
		expired[i].RevokedAt, expired[i].RevokedBy = &t, "expiry-reaper"
	}
	return expired, nil
}
