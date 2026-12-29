package postgres

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- external TI decisions

const pgExtDecisionCols = "source_instance, decision_id, network_id, origin, scope, value, decision_type, scenario, expires_at, sync_generation, updated_at"

// pgExtDecisionChunk bounds the array size of one multi-row upsert.
const pgExtDecisionChunk = 5000

func (s *Store) ApplyExternalDecisionDelta(ctx context.Context, sourceInstance, networkID string, upserts []store.ExternalDecisionRecord, deletedIDs []string, fullSync bool, generation int64, now time.Time) error {
	upserts = store.DedupeExternalDecisions(upserts)
	return pgx.BeginFunc(ctx, s.db(ctx), func(tx pgx.Tx) error {
		for start := 0; start < len(upserts); start += pgExtDecisionChunk {
			chunk := upserts[start:min(start+pgExtDecisionChunk, len(upserts))]
			ids := make([]string, len(chunk))
			origins := make([]string, len(chunk))
			scopes := make([]string, len(chunk))
			values := make([]string, len(chunk))
			types := make([]string, len(chunk))
			scenarios := make([]string, len(chunk))
			expires := make([]time.Time, len(chunk))
			for i, r := range chunk {
				ids[i], origins[i], scopes[i], values[i], scenarios[i] = r.DecisionID, r.Origin, r.Scope, r.Value, r.Scenario
				types[i] = r.DecisionType
				if types[i] == "" {
					types[i] = "ban"
				}
				expires[i] = r.ExpiresAt.UTC()
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO external_decisions (`+pgExtDecisionCols+`)
				SELECT $1, d.decision_id, $2, d.origin, d.scope, d.value, d.decision_type, d.scenario, d.expires_at, $3, $4
				FROM unnest($5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::timestamptz[])
				     AS d(decision_id, origin, scope, value, decision_type, scenario, expires_at)
				ON CONFLICT (source_instance, decision_id) DO UPDATE SET
					network_id = EXCLUDED.network_id,
					origin = EXCLUDED.origin,
					scope = EXCLUDED.scope,
					value = EXCLUDED.value,
					decision_type = EXCLUDED.decision_type,
					scenario = EXCLUDED.scenario,
					expires_at = EXCLUDED.expires_at,
					sync_generation = EXCLUDED.sync_generation,
					updated_at = EXCLUDED.updated_at`,
				sourceInstance, networkID, generation, now.UTC(),
				ids, origins, scopes, values, types, scenarios, expires); err != nil {
				return err
			}
		}
		if len(deletedIDs) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM external_decisions WHERE source_instance = $1 AND decision_id = ANY($2)`,
				sourceInstance, deletedIDs); err != nil {
				return err
			}
		}
		if fullSync {
			if _, err := tx.Exec(ctx, `
				DELETE FROM external_decisions
				WHERE source_instance = $1 AND network_id = $2 AND sync_generation < $3`,
				sourceInstance, networkID, generation); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) MatchExternalDecisions(ctx context.Context, networkID, targetIP, targetDomain string, now time.Time) ([]store.ExternalDecisionRecord, error) {
	var conds []string
	args := []any{networkID, now.UTC()}
	if _, ip, ok := store.CanonicalDecisionTarget(store.ExternalScopeIP, targetIP); ok {
		args = append(args, ip)
		conds = append(conds, "(scope = 'ip' AND value = $"+strconv.Itoa(len(args))+")")
		args = append(args, store.ContainingPrefixes(ip))
		conds = append(conds, "(scope = 'range' AND value = ANY($"+strconv.Itoa(len(args))+"))")
	}
	if strings.TrimSpace(targetDomain) != "" {
		if _, d, ok := store.CanonicalDecisionTarget(store.ExternalScopeDomain, targetDomain); ok {
			args = append(args, d)
			conds = append(conds, "(scope = 'domain' AND value = $"+strconv.Itoa(len(args))+")")
		}
	}
	if len(conds) == 0 {
		return []store.ExternalDecisionRecord{}, nil
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgExtDecisionCols+` FROM external_decisions
		WHERE network_id = $1 AND expires_at > $2 AND (`+strings.Join(conds, " OR ")+`)
		ORDER BY expires_at DESC, source_instance ASC, decision_id ASC
		LIMIT 50`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ExternalDecisionRecord, 0)
	for rows.Next() {
		var r store.ExternalDecisionRecord
		if err := rows.Scan(&r.SourceInstance, &r.DecisionID, &r.NetworkID, &r.Origin, &r.Scope, &r.Value,
			&r.DecisionType, &r.Scenario, &r.ExpiresAt, &r.SyncGeneration, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.ExpiresAt, r.UpdatedAt = r.ExpiresAt.UTC(), r.UpdatedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}
