package postgres

import (
	"context"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// DatabaseStats reports pg_database_size of the current database (no WAL
// figure: PostgreSQL WAL is cluster-wide) and network-scoped row counts.
func (s *Store) DatabaseStats(ctx context.Context, networkIDs []string) (store.DatabaseStats, error) {
	out := store.DatabaseStats{Driver: s.Driver()}
	if err := s.db(ctx).QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&out.SizeBytes); err != nil {
		return out, err
	}
	if len(networkIDs) == 0 {
		return out, nil
	}
	c := &out.Counts
	err := s.db(ctx).QueryRow(ctx, `
		SELECT (SELECT COUNT(*) FROM hosts WHERE network_id = ANY($1)),
		       (SELECT COUNT(*) FROM egress_baselines WHERE network_id = ANY($1)),
		       (SELECT COUNT(*) FROM review_items WHERE network_id = ANY($1) AND status = ANY($2)),
		       (SELECT COUNT(*) FROM review_items WHERE network_id = ANY($1)),
		       (SELECT COUNT(*) FROM flow_summaries WHERE network_id = ANY($1)),
		       (SELECT COUNT(*) FROM external_signals WHERE network_id = ANY($1))`,
		networkIDs, store.OpenReviewStatuses).Scan(&c.Hosts, &c.Baselines, &c.OpenReviews, &c.TotalReviews, &c.Flows, &c.ExternalSignals)
	return out, err
}

// EgressHourly groups flows by their UTC started_at hour.
func (s *Store) EgressHourly(ctx context.Context, networkIDs []string, since time.Time) ([]store.EgressHourBucket, error) {
	out := make([]store.EgressHourBucket, 0, 24)
	if len(networkIDs) == 0 {
		return out, nil
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24') AS hour_key,
		       COALESCE(SUM(bytes_out), 0)::BIGINT, COALESCE(SUM(bytes_in), 0)::BIGINT, COUNT(*)
		FROM flow_summaries
		WHERE network_id = ANY($1) AND started_at >= $2
		GROUP BY hour_key
		ORDER BY hour_key`, networkIDs, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var b store.EgressHourBucket
		if err := rows.Scan(&key, &b.BytesOut, &b.BytesIn, &b.FlowCount); err != nil {
			return nil, err
		}
		h, err := time.Parse(store.HourKeyLayout, key)
		if err != nil {
			continue
		}
		b.Hour = h.UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}
