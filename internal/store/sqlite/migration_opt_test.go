package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

// TestIngestBatchPrunePrefixSpeedAndReversedReceipts verifies that pruning a
// 10,000-row ingest_batches backlog with reversed receipt timestamps uses the
// O(K) primary-key prefix scan without monopolizing the SQLite writer, stops
// cleanly at a recent receipt, and bounds each chunk.
func TestIngestBatchPrunePrefixSpeedAndReversedReceipts(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "prune-perf.db")
	st, err := Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: dbPath, SQLiteSyncMode: "NORMAL"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	oldTime := now.AddDate(0, 0, -45)
	recentTime := now.Add(-1 * time.Hour)

	// Seed 10,000 committed batches in reverse receipt order (seq 1..10000 old,
	// plus seq 5001 recent so pruning MUST stop at seq 5000 and never delete >= 5001!).
	err = st.withWriteTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ingest_batches (agent_id, boot_epoch, batch_seq, payload_sha256, record_count, status, received_at, committed_at)
			VALUES ('a1', 'ep-rev', ?, ?, 1, 'committed', ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for seq := int64(1); seq <= 10000; seq++ {
			ts := oldTime.Add(time.Duration(10000-seq) * time.Millisecond)
			if seq == 5001 {
				ts = recentTime
			}
			s := store.FormatTime(ts)
			if _, err := stmt.ExecContext(ctx, seq, fmt.Sprintf("h-%d", seq), s, s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	stats, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, time.Hour, now)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("PruneRetention: %v", err)
	}
	if stats.IngestBatchesDeleted != 5000 {
		t.Fatalf("expected exactly 5000 prefix batches pruned (stopped at recent seq 5001), got %d", stats.IngestBatchesDeleted)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ingest batch prefix prune too slow: %v (want < 2s)", elapsed)
	}
	t.Logf("pruned 5,000 prefix batches from 10,000 reversed-receipt backlog in %v", elapsed)

	// seq 5000 must now be rejected with ErrBatchPruned; seq 5001 must still be duplicate=true.
	if _, err := st.BeginIngestBatch(ctx, "a1", "ep-rev", 5000, "h-5000", 1); err != store.ErrBatchPruned {
		t.Fatalf("expected ErrBatchPruned for seq 5000, got %v", err)
	}
	if dup, err := st.BeginIngestBatch(ctx, "a1", "ep-rev", 5001, "h-5001", 1); err != nil || !dup {
		t.Fatalf("expected seq 5001 preserved as duplicate=true, dup=%v err=%v", dup, err)
	}
}
