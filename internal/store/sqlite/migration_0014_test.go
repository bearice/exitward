package sqlite

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// openV0013 is a populated database at 0013_triage_p2_dst_cidrs_and_last_occ
// (0014 not applied).
func openV0013(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openV0012(t)
	body, err := store.MigrationsFS.ReadFile("migrations/sqlite/0013_triage_p2_dst_cidrs_and_last_occ.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.writer.ExecContext(ctx, string(body)); err != nil {
		t.Fatalf("apply 0013: %v", err)
	}
	if _, err := st.writer.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
		"0013_triage_p2_dst_cidrs_and_last_occ.sql", store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestMigration0013To0014HostL7Inspect upgrades a populated 0013 database to
// 0014_host_l7_inspect: every existing host keeps its rows unchanged and
// reads back l7_inspect "" (inherit the gateway default), the column
// round-trips through SetHostPosture / CreateHost / ListHosts, and the
// upgrade is idempotent.
func TestMigration0013To0014HostL7Inspect(t *testing.T) {
	ctx := context.Background()
	st := openV0013(t)
	db := st.writer
	if _, err := db.Exec(`SELECT l7_inspect FROM hosts`); err == nil {
		t.Fatal("l7_inspect exists before 0014")
	}
	q := `SELECT id || '|' || network_id || '|' || mode || '|' || protected || '|' || agent_autonomy || '|' || updated_at FROM hosts ORDER BY network_id, id`
	before := dumpStrings(t, db, q)
	if len(before) == 0 {
		t.Fatal("fixture has no hosts")
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0013 -> 0014: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0014_host_l7_inspect.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0014 not recorded: n=%d err=%v", n, err)
	}
	if got := dumpStrings(t, db, q); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Fatalf("host rows changed:\n%v\n%v", before, got)
	}
	if got := dumpStrings(t, db, `SELECT DISTINCT '[' || l7_inspect || ']' FROM hosts`); strings.Join(got, ",") != "[]" {
		t.Fatalf("l7_inspect default: %v", got)
	}
	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}

	hosts, err := st.ListHosts(ctx, []string{"net-a"}, 50)
	if err != nil || len(hosts) == 0 {
		t.Fatalf("list after 0014: %v %v", hosts, err)
	}
	id := hosts[0].ID
	at := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.SetHostPosture(ctx, "net-a", id, "enforce_whitelist", false, "suggest_only", "tls_sni", at)
	}); err != nil {
		t.Fatal(err)
	}
	h, err := st.GetHost(ctx, "net-a", id)
	if err != nil || h.L7Inspect != "tls_sni" || h.Mode != "enforce_whitelist" {
		t.Fatalf("posture round-trip: %+v %v", h, err)
	}
	if hs, err := st.ListHosts(ctx, []string{"net-a"}, 50); err != nil || !hasL7(hs, id, "tls_sni") {
		t.Fatalf("list round-trip: %+v %v", hs, err)
	}
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		if err := tx.CreateHost(ctx, store.HostRecord{ID: "cam-1", NetworkID: "net-a", DisplayName: "cam-1", Role: "iot", Mode: "enforce_whitelist",
			AgentAutonomy: "suggest_only", L7Inspect: "none", Context: []byte("{}"), CreatedAt: at, UpdatedAt: at}, "test"); err != nil {
			return err
		}
		got, err := tx.GetHost(ctx, "net-a", "cam-1")
		if err != nil || got.L7Inspect != "none" {
			t.Fatalf("create round-trip: %+v %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
}

func hasL7(hs []store.HostSummary, id, want string) bool {
	for _, h := range hs {
		if h.ID == id {
			return h.L7Inspect == want
		}
	}
	return false
}
