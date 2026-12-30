package sqlite

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// DatabaseStats stats the main database file and its -wal companion (both
// 0 for in-memory databases) and counts network-scoped rows.
func (s *Store) DatabaseStats(ctx context.Context, networkIDs []string) (store.DatabaseStats, error) {
	out := store.DatabaseStats{Driver: s.Driver()}
	path, err := s.mainDBFile(ctx)
	if err != nil {
		return out, err
	}
	if path != "" {
		out.SizeBytes, err = fileSize(path)
		if err != nil {
			return out, err
		}
		out.WALBytes, err = fileSize(path + "-wal")
		if err != nil {
			return out, err
		}
	}
	if len(networkIDs) == 0 {
		return out, nil
	}
	ph, nargs := inClause(networkIDs)
	sph, sargs := inClause(store.OpenReviewStatuses)
	in := " WHERE network_id IN (" + ph + ")"
	var args []any
	sub := func(q string, extra ...any) string {
		args = append(args, nargs...)
		args = append(args, extra...)
		return "(" + q + ")"
	}
	q := "SELECT " + strings.Join([]string{
		sub("SELECT COUNT(*) FROM hosts" + in),
		sub("SELECT COUNT(*) FROM egress_baselines" + in),
		sub("SELECT COUNT(*) FROM review_items"+in+" AND status IN ("+sph+")", sargs...),
		sub("SELECT COUNT(*) FROM review_items" + in),
		sub("SELECT COUNT(*) FROM flow_summaries" + in),
		sub("SELECT COUNT(*) FROM external_signals" + in),
	}, ", ")
	c := &out.Counts
	err = s.readExec(ctx).QueryRowContext(ctx, q, args...).Scan(&c.Hosts, &c.Baselines, &c.OpenReviews, &c.TotalReviews, &c.Flows, &c.ExternalSignals)
	return out, err
}

// mainDBFile returns the on-disk path of the "main" schema ("" when the
// database lives in memory).
func (s *Store) mainDBFile(ctx context.Context) (string, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `PRAGMA database_list`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return "", err
		}
		if name == "main" {
			return file, rows.Err()
		}
	}
	return "", rows.Err()
}

func fileSize(path string) (int64, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// EgressHourly groups flows by the UTC hour prefix of their fixed-width
// started_at text ("YYYY-MM-DDTHH").
func (s *Store) EgressHourly(ctx context.Context, networkIDs []string, since time.Time) ([]store.EgressHourBucket, error) {
	out := make([]store.EgressHourBucket, 0, 24)
	if len(networkIDs) == 0 {
		return out, nil
	}
	ph, args := inClause(networkIDs)
	args = append(args, store.FormatTime(since))
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT substr(started_at, 1, 13) AS hour_key,
		       COALESCE(SUM(bytes_out), 0), COALESCE(SUM(bytes_in), 0), COUNT(*)
		FROM flow_summaries
		WHERE network_id IN (`+ph+`) AND started_at >= ?
		GROUP BY hour_key
		ORDER BY hour_key`, args...)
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
