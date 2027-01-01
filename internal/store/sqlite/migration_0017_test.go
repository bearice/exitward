package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// v016InsertAlert is the exact alert_outbox INSERT of a v0.16.0 binary.
const v016InsertAlert = `INSERT INTO alert_outbox (id, network_id, review_item_id, dedup_key, severity, title, body, status, attempts, last_error, next_attempt, created_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, '', ?, ?) ON CONFLICT(dedup_key) DO NOTHING`

// TestMigration0016To0017AlertDigest rebuilds alert_outbox with the held and
// digested statuses: existing rows, stock and operator indexes survive, a
// v0.16.0 INSERT still works, and unknown statuses are still rejected.
func TestMigration0016To0017AlertDigest(t *testing.T) {
	ctx := context.Background()
	st := openV0013(t)
	for _, m := range []string{"0014_host_l7_inspect.sql", "0015_agent_liveness.sql", "0016_revision_mldsa65.sql"} {
		applyMigrationFile(t, st, m)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for i, status := range []string{"pending", "sent", "failed"} {
		id := []string{"a-pending", "a-sent", "a-failed"}[i]
		if _, err := st.writer.Exec(v016InsertAlert, id, "net-m", "rev-1", "key-"+id, "high", "t", "b", store.FormatTime(now), store.FormatTime(now)); err != nil {
			t.Fatal(err)
		}
		if status != "pending" {
			if _, err := st.writer.Exec(`UPDATE alert_outbox SET status = ?, sent_at = ? WHERE id = ?`, status, store.FormatTime(now), id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := st.writer.Exec(`CREATE INDEX operator_alert_title ON alert_outbox (title)`); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0016 -> 0017: %v", err)
	}
	var n int
	if err := st.writer.QueryRow(`SELECT COUNT(*) FROM alert_outbox WHERE (id = 'a-pending' AND status = 'pending') OR (id = 'a-sent' AND status = 'sent' AND sent_at IS NOT NULL) OR (id = 'a-failed' AND status = 'failed')`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("rows after 0017: %d %v", n, err)
	}
	for _, idx := range []string{"idx_alert_outbox_pending", "idx_alert_outbox_sent", "idx_alert_outbox_failed", "idx_alert_outbox_digest", "operator_alert_title"} {
		if err := st.writer.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, idx).Scan(&n); err != nil || n != 1 {
			t.Fatalf("index %s after 0017: %d %v", idx, n, err)
		}
	}
	got, err := st.ClaimPendingAlerts(ctx, 10, now.Add(time.Minute), time.Minute)
	if err != nil || len(got) != 1 || got[0].ID != "a-pending" {
		t.Fatalf("claim after 0017: %+v %v", got, err)
	}
	if err := st.HoldAlert(ctx, "a-pending"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.writer.Exec(v016InsertAlert, "a-new", "net-m", "rev-2", "key-new", "high", "t", "b", store.FormatTime(now), store.FormatTime(now)); err != nil {
		t.Fatalf("v0.16.0 insert after 0017: %v", err)
	}
	if _, err := st.writer.Exec(`UPDATE alert_outbox SET status = 'bogus' WHERE id = 'a-new'`); err == nil {
		t.Fatal("status CHECK must still reject unknown values")
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
}
