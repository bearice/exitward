package sqlite

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

func TestWithBatchTxAtomicityAndReadYourWrites(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "batch.db")
	st, err := Open(ctx, config.DatabaseConfig{
		Driver:         "sqlite",
		DSN:            dbPath,
		SQLiteSyncMode: "FULL",
		MaxOpenConns:   4,
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	now := time.Now().UTC()
	// 1. Rollback atomicity: error inside WithBatchTx rolls back all earlier writes.
	sentinel := errors.New("simulated mid-batch failure")
	err = st.WithBatchTx(ctx, func(txCtx context.Context) error {
		if err := st.UpsertHost(txCtx, store.HostRecord{
			ID: "h-rollback", NetworkID: "net-1", DisplayName: "Rollback",
			Role: "server", Mode: "observe", AgentAutonomy: "suggest_only",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		// Read-your-own-writes inside the open batch transaction must see h-rollback.
		if _, err := st.GetHost(txCtx, "net-1", "h-rollback"); err != nil {
			t.Fatalf("expected read-your-writes inside WithBatchTx, got %v", err)
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if _, err := st.GetHost(ctx, "net-1", "h-rollback"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected h-rollback rolled back, got err=%v", err)
	}

	// 2. Single-transaction 500-event batch completes fast even with synchronous=FULL.
	start := time.Now()
	if err := st.WithBatchTx(ctx, func(txCtx context.Context) error {
		if err := st.UpsertHost(txCtx, store.HostRecord{
			ID: "h-fast", NetworkID: "net-1", DisplayName: "Fast Host",
			Role: "server", Mode: "observe", AgentAutonomy: "suggest_only",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		for i := 0; i < 500; i++ {
			if err := st.InsertDNSObservation(txCtx, store.DNSObservationRecord{
				AgentID: "gw-1", NetworkID: "net-1", HostID: "h-fast",
				ClientIP: "192.0.2.10", ResolverIP: "192.0.2.1", SensorSource: "s1",
				QName: fmt.Sprintf("host%03d.example.org", i), RRType: "A", RCode: "NOERROR",
				ResolvedIP: fmt.Sprintf("203.0.113.%d", (i%250)+1), DNSTTLSec: 300,
				ObservedAt: now, ExpiresAt: now.Add(5 * time.Minute),
			}); err != nil {
				return err
			}
		}
		// Verify DNS lookup inside the same uncommitted transaction sees row #499.
		recs, err := st.LookupRecentDNS(txCtx, "net-1", "h-fast", "203.0.113.250", now, time.Hour)
		if err != nil || len(recs) == 0 {
			return fmt.Errorf("expected read-your-writes DNS lookup inside batch tx, got %d err=%v", len(recs), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("500-event batch tx failed: %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("500 DNS inserts in single FULL-sync WAL batch tx completed in %v", elapsed)
	if elapsed > 2*time.Second {
		t.Fatalf("single-tx 500-event batch too slow: %v", elapsed)
	}
}
