package store

import "time"

// OpenReviewStatuses are the review_items statuses counted as open
// (pending operator or agent action).
var OpenReviewStatuses = []string{"new", "enriching", "agent_triaged", "needs_human"}

// TableCounts are network-scoped row counts of the main inventory tables.
type TableCounts struct {
	Hosts           int64 `json:"hosts"`
	Baselines       int64 `json:"baselines"`
	OpenReviews     int64 `json:"open_reviews"`
	TotalReviews    int64 `json:"total_reviews"`
	Flows           int64 `json:"flows"`
	ExternalSignals int64 `json:"external_signals"`
}

// DatabaseStats describes the backing database: its driver, on-disk size
// (SQLite main file / PostgreSQL pg_database_size), SQLite WAL size and
// network-scoped row counts.
type DatabaseStats struct {
	Driver    string      `json:"driver"`
	SizeBytes int64       `json:"size_bytes"`
	WALBytes  int64       `json:"wal_bytes"`
	Counts    TableCounts `json:"counts"`
}

// EgressHourBucket is one UTC hour of aggregated flow_summaries traffic.
type EgressHourBucket struct {
	Hour      time.Time `json:"hour"`
	BytesOut  int64     `json:"bytes_out"`
	BytesIn   int64     `json:"bytes_in"`
	FlowCount int64     `json:"flow_count"`
}

// HourKeyLayout is the UTC hour key both dialects group by
// (SQLite substr(started_at,1,13), PostgreSQL to_char(... 'YYYY-MM-DD"T"HH24')).
const HourKeyLayout = "2006-01-02T15"

// FillHourlyBuckets returns exactly n consecutive UTC hourly buckets ending
// with the hour containing now (oldest first), taking totals from sparse
// and zero-filling hours without traffic. Buckets outside the window are
// ignored.
func FillHourlyBuckets(sparse []EgressHourBucket, now time.Time, n int) []EgressHourBucket {
	if n <= 0 {
		return []EgressHourBucket{}
	}
	end := now.UTC().Truncate(time.Hour)
	start := end.Add(-time.Duration(n-1) * time.Hour)
	out := make([]EgressHourBucket, n)
	for i := range out {
		out[i].Hour = start.Add(time.Duration(i) * time.Hour)
	}
	for _, b := range sparse {
		h := b.Hour.UTC().Truncate(time.Hour)
		if h.Before(start) || h.After(end) {
			continue
		}
		i := int(h.Sub(start) / time.Hour)
		out[i].BytesOut += b.BytesOut
		out[i].BytesIn += b.BytesIn
		out[i].FlowCount += b.FlowCount
	}
	return out
}
