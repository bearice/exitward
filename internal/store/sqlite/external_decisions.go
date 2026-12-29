package sqlite

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- external TI decisions

const sqliteExtDecisionCols = "source_instance, decision_id, network_id, origin, scope, value, decision_type, scenario, expires_at, sync_generation, updated_at"

// extDecisionDeleteChunk bounds the IN (...) list of one DELETE statement.
const extDecisionDeleteChunk = 500

func (s *Store) ApplyExternalDecisionDelta(ctx context.Context, sourceInstance, networkID string, upserts []store.ExternalDecisionRecord, deletedIDs []string, fullSync bool, generation int64, now time.Time) error {
	upserts = store.DedupeExternalDecisions(upserts)
	nowS := store.FormatTime(now)
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if len(upserts) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO external_decisions (`+sqliteExtDecisionCols+`)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (source_instance, decision_id) DO UPDATE SET
					network_id = excluded.network_id,
					origin = excluded.origin,
					scope = excluded.scope,
					value = excluded.value,
					decision_type = excluded.decision_type,
					scenario = excluded.scenario,
					expires_at = excluded.expires_at,
					sync_generation = excluded.sync_generation,
					updated_at = excluded.updated_at`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, r := range upserts {
				dtype := r.DecisionType
				if dtype == "" {
					dtype = "ban"
				}
				if _, err := stmt.ExecContext(ctx, sourceInstance, r.DecisionID, networkID, r.Origin, r.Scope, r.Value,
					dtype, r.Scenario, store.FormatTime(r.ExpiresAt), generation, nowS); err != nil {
					return err
				}
			}
		}
		for start := 0; start < len(deletedIDs); start += extDecisionDeleteChunk {
			end := min(start+extDecisionDeleteChunk, len(deletedIDs))
			ph, args := inClause(deletedIDs[start:end])
			if _, err := tx.ExecContext(ctx, `DELETE FROM external_decisions WHERE source_instance = ? AND decision_id IN (`+ph+`)`,
				append([]any{sourceInstance}, args...)...); err != nil {
				return err
			}
		}
		if fullSync {
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM external_decisions
				WHERE source_instance = ? AND network_id = ? AND sync_generation < ?`,
				sourceInstance, networkID, generation); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) MatchExternalDecisions(ctx context.Context, networkID, targetIP, targetDomain string, now time.Time) ([]store.ExternalDecisionRecord, error) {
	var conds []string
	args := []any{networkID, store.FormatTime(now)}
	if _, ip, ok := store.CanonicalDecisionTarget(store.ExternalScopeIP, targetIP); ok {
		conds = append(conds, "(scope = 'ip' AND value = ?)")
		args = append(args, ip)
		prefixes := store.ContainingPrefixes(ip)
		ph, pargs := inClause(prefixes)
		conds = append(conds, "(scope = 'range' AND value IN ("+ph+"))")
		args = append(args, pargs...)
	}
	if strings.TrimSpace(targetDomain) != "" {
		if _, d, ok := store.CanonicalDecisionTarget(store.ExternalScopeDomain, targetDomain); ok {
			conds = append(conds, "(scope = 'domain' AND value = ?)")
			args = append(args, d)
		}
	}
	if len(conds) == 0 {
		return []store.ExternalDecisionRecord{}, nil
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteExtDecisionCols+` FROM external_decisions
		WHERE network_id = ? AND expires_at > ? AND (`+strings.Join(conds, " OR ")+`)
		ORDER BY expires_at DESC, source_instance ASC, decision_id ASC
		LIMIT 50`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ExternalDecisionRecord, 0)
	for rows.Next() {
		var r store.ExternalDecisionRecord
		var expAt, updAt string
		if err := rows.Scan(&r.SourceInstance, &r.DecisionID, &r.NetworkID, &r.Origin, &r.Scope, &r.Value,
			&r.DecisionType, &r.Scenario, &expAt, &r.SyncGeneration, &updAt); err != nil {
			return nil, err
		}
		r.ExpiresAt, r.UpdatedAt = store.ParseTime(expAt), store.ParseTime(updAt)
		out = append(out, r)
	}
	return out, rows.Err()
}
