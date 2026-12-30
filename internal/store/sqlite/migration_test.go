package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

func TestIncrementalMigration0001To0005(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade.db")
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

	// Manually apply 0001, 0002, and 0003 to simulate an existing v0.2.2 database.
	if _, err := st.writer.ExecContext(ctx, `
		CREATE TABLE schema_migrations (
			version TEXT PRIMARY KEY,
			sha256 TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql"} {
		body, err := store.MigrationsFS.ReadFile("migrations/sqlite/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.writer.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := st.writer.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
			name, store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
			t.Fatal(err)
		}
	}

	// Insert a pre-upgrade external_signals row (without domain/domain_source columns).
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := st.writer.ExecContext(ctx, `
		INSERT INTO external_signals (id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, severity, signature_or_scenario, raw_summary_json, observed_at)
		VALUES ('legacy-1', 'gw-1', 's1', 'r1', 'ev-legacy', 'net-1', 'h-1', 'suricata', 'ids_alert', '100', '203.0.113.10', 'high', 'SID:100 Legacy', '{}', ?)`,
		store.FormatTime(now)); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	// Run Migrate(): should apply 0004_signal_domain.sql and 0005_signal_suppressions.sql cleanly without drift.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0001..0003 -> 0004 -> 0005 failed: %v", err)
	}
	for _, v := range []string{"0004_signal_domain.sql", "0005_signal_suppressions.sql"} {
		var n int
		if err := st.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, v).Scan(&n); err != nil || n != 1 {
			t.Fatalf("migration %s not recorded: n=%d err=%v", v, n, err)
		}
	}

	// Re-run Migrate() to verify idempotency.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate failed: %v", err)
	}

	// Insert a new post-upgrade row with domain + domain_source.
	inserted, err := st.InsertExternalSignal(ctx, store.ExternalSignalRecord{
		AgentID:             "gw-1",
		SensorInstanceID:    "s1",
		SensorRunID:         "r1",
		SourceEventID:       "ev-new",
		NetworkID:           "net-1",
		HostID:              "h-1",
		Source:              "suricata",
		SignalType:          "ids_alert",
		SensorFlowID:        "101",
		Indicator:           "198.51.100.10",
		Domain:              "cdn.example.com",
		DomainSource:        "tls_sni",
		Severity:            "high",
		SignatureOrScenario: "SID:3301086 Modern",
		RawSummaryJSON:      `{"domain":"cdn.example.com"}`,
		ObservedAt:          now.Add(time.Second),
	})
	if err != nil || !inserted {
		t.Fatalf("InsertExternalSignal post-upgrade: inserted=%v err=%v", inserted, err)
	}

	sigs, err := st.ListExternalSignalsForHost(ctx, "net-1", "h-1", 10, true)
	if err != nil {
		t.Fatalf("ListExternalSignalsForHost: %v", err)
	}
	if len(sigs) != 2 {
		t.Fatalf("want 2 signals, got %d", len(sigs))
	}
	if sigs[0].SourceEventID != "ev-new" || sigs[0].Domain != "cdn.example.com" || sigs[0].DomainSource != "tls_sni" {
		t.Errorf("new row mismatch: %+v", sigs[0])
	}
	if sigs[1].SourceEventID != "ev-legacy" || sigs[1].Domain != "" || sigs[1].DomainSource != "" || sigs[1].SuppressedBy != "" {
		t.Errorf("legacy row mismatch: %+v", sigs[1])
	}

	// 0005: signal_suppressions is usable and active filtering works.
	rec := store.SignalSuppressionRecord{ID: store.NewID(), NetworkID: "net-1", Source: "suricata", MatchKind: "sid", MatchValue: "100",
		ScopeType: "host", ScopeID: "h-1", TargetType: "any", Reason: "upgrade", CreatedBy: "test", CreatedAt: now}
	if err := st.CreateSignalSuppression(ctx, rec); err != nil {
		t.Fatalf("CreateSignalSuppression post-upgrade: %v", err)
	}
	active, err := st.ListActiveSignalSuppressions(ctx, "net-1", time.Time{})
	if err != nil || len(active) != 1 || active[0].ID != rec.ID {
		t.Fatalf("ListActiveSignalSuppressions post-upgrade: %+v err=%v", active, err)
	}
}

// TestIncrementalMigrationTo0007 upgrades a v0.2.4 database (0001..0005 and
// the inventory migration applied, 0006 absent) and checks 0007 is additive.
func TestIncrementalMigrationTo0007(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "v024.db"), SQLiteSyncMode: "FULL", MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.writer.ExecContext(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql", "0004_inventory.sql", "0004_signal_domain.sql", "0005_signal_suppressions.sql"} {
		body, err := store.MigrationsFS.ReadFile("migrations/sqlite/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.writer.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := st.writer.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
			name, store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
			t.Fatal(err)
		}
	}
	// Raw pre-0007 insert: UpsertHost writes columns added by later migrations.
	if _, err := st.writer.ExecContext(ctx, `INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at)
		VALUES ('h-1', 'net-1', 'Legacy', 'workstation', 'warn', 0, 'suggest_only', '', ?, ?)`, store.FormatTime(time.Now().UTC()), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("Migrate -> 0007 (pass %d): %v", i, err)
		}
	}
	var n int
	if err := st.writer.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = '0007_dynamic_triage.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0007 not recorded: n=%d err=%v", n, err)
	}
	if h, err := st.GetHost(ctx, "net-1", "h-1"); err != nil || h.DisplayName != "Legacy" {
		t.Fatalf("legacy host after 0007: %+v %v", h, err)
	}
	now := time.Now().UTC()
	if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		if err := tx.InsertFlowExemption(ctx, store.FlowExemptionRecord{ID: "fx-1", NetworkID: "net-1", ScopeType: "host", ScopeID: "h-1", Proto: "udp",
			DstPorts: []int{3478}, SkipBaseline: true, Reason: "upgrade", CreatedBy: "test", CreatedAt: now}); err != nil {
			return err
		}
		if err := tx.PutNetworkTriageSettings(ctx, store.NetworkTriageSettingsRecord{NetworkID: "net-1", SettingsJSON: `{"suppress_quic_no_sni":true}`, UpdatedAt: now, UpdatedBy: "test"}); err != nil {
			return err
		}
		return tx.InsertAgentAlertFilter(ctx, store.AgentAlertFilterRecord{ID: "af-1", NetworkID: "net-1", Action: "drop", SID: 1, Reason: "upgrade", CreatedBy: "test", CreatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	if ex, err := st.ListActiveFlowExemptions(ctx, "net-1", now); err != nil || len(ex) != 1 || !ex[0].SkipBaseline || ex[0].DstPorts[0] != 3478 {
		t.Fatalf("flow exemption post-upgrade: %+v %v", ex, err)
	}
	if ts, err := st.GetNetworkTriageSettings(ctx, "net-1"); err != nil || ts.SettingsJSON != `{"suppress_quic_no_sni":true}` {
		t.Fatalf("triage settings post-upgrade: %+v %v", ts, err)
	}
	if af, err := st.ListActiveAgentAlertFilters(ctx, "net-1"); err != nil || len(af) != 1 || af[0].SID != 1 {
		t.Fatalf("agent filter post-upgrade: %+v %v", af, err)
	}
}

var preMobileMigrations = []string{
	"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql", "0004_inventory.sql", "0004_signal_domain.sql",
	"0005_signal_suppressions.sql", "0006_external_decisions.sql", "0007_dynamic_triage.sql", "0008_host_context.sql",
}

// openV031 opens a fresh SQLite file and applies exactly the v0.3.1 schema (0001..0008).
func openV031(t *testing.T) (*Store, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v031.db")
	st, err := Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: dbPath, SQLiteSyncMode: "FULL", MaxOpenConns: 4})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.writer.ExecContext(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range preMobileMigrations {
		body, err := store.MigrationsFS.ReadFile("migrations/sqlite/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.writer.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := st.writer.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
			name, store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
			t.Fatal(err)
		}
	}
	return st, dbPath
}

type hostRow struct {
	ID, NetworkID, DisplayName, Role, Mode, AgentAutonomy, Notes, CreatedAt, UpdatedAt string
	Protected, ModeLocked, ContextVersion                                              int64
	NameSource, ContextJSON, ContextUpdatedBy                                          string
	ContextUpdatedAt                                                                   sql.NullString
}

func dumpHosts(t *testing.T, db *sql.DB) map[string]hostRow {
	t.Helper()
	rows, err := db.Query(`SELECT id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at,
		mode_locked, name_source, context_json, context_version, context_updated_at, context_updated_by FROM hosts`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]hostRow{}
	for rows.Next() {
		var h hostRow
		if err := rows.Scan(&h.ID, &h.NetworkID, &h.DisplayName, &h.Role, &h.Mode, &h.Protected, &h.AgentAutonomy, &h.Notes, &h.CreatedAt, &h.UpdatedAt,
			&h.ModeLocked, &h.NameSource, &h.ContextJSON, &h.ContextVersion, &h.ContextUpdatedAt, &h.ContextUpdatedBy); err != nil {
			t.Fatal(err)
		}
		out[h.NetworkID+"/"+h.ID] = h
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func dumpStrings(t *testing.T, db *sql.DB, q string) []string {
	t.Helper()
	rows, err := db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func pragmaInt(t *testing.T, db *sql.DB, pragma string) int {
	t.Helper()
	var v int
	if err := db.QueryRow(`PRAGMA ` + pragma).Scan(&v); err != nil {
		t.Fatalf("PRAGMA %s: %v", pragma, err)
	}
	return v
}

const (
	bindingsDump = `SELECT id||'|'||network_id||'|'||ip||'|'||host_id||'|'||mac||'|'||source||'|'||valid_from||'|'||COALESCE(valid_to,'-') FROM host_address_bindings ORDER BY id`
	aliasesDump  = `SELECT network_id||'|'||mac||'|'||host_id||'|'||created_at FROM host_mac_aliases ORDER BY network_id, mac`
)

func seedV031Inventory(t *testing.T, db *sql.DB) {
	t.Helper()
	ts := "2026-12-01T00:00:00Z"
	stmts := []string{
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, mode_locked, name_source, context_json, context_version, context_updated_at, context_updated_by)
		 VALUES ('srv-1', 'net-a', 'Server One', 'server', 'enforce_whitelist', 1, 'none', 'rack 4', '` + ts + `', '2026-12-02T00:00:00Z', 1, 'config', '{"summary":"db"}', 3, '2026-12-03T00:00:00Z', 'api:alice')`,
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, mode_locked, name_source, context_json, context_version, context_updated_at, context_updated_by)
		 VALUES ('mac-02005e000001', 'net-a', 'pixel-phone', 'unknown', 'observe', 0, 'suggest_only', '', '` + ts + `', '` + ts + `', 0, 'dhcp', '{}', 0, NULL, '')`,
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, mode_locked, name_source, context_json, context_version, context_updated_at, context_updated_by)
		 VALUES ('unknown-192_0_2_9', 'net-b', 'unknown 192.0.2.9', 'iot', 'warn', 0, 'auto_low_risk', 'n', '` + ts + `', '` + ts + `', 0, 'operator', '{"tags":["x"]}', 1, '` + ts + `', 'mcp:bot')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('b1', 'net-a', '192.0.2.10', 'srv-1', '', 'static_inventory', '` + ts + `', NULL)`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('b2', 'net-a', '192.0.2.11', 'mac-02005e000001', '02:00:5e:00:00:01', 'observed', '` + ts + `', '2026-12-05T00:00:00Z')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('b3', 'net-b', '192.0.2.9', 'unknown-192_0_2_9', '', 'observed', '` + ts + `', NULL)`,
		`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ('net-a', '02:00:5e:00:00:02', 'mac-02005e000001', '` + ts + `')`,
		`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ('net-a', '02:00:5e:00:00:03', 'srv-1', '` + ts + `')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}
}

// TestMigrationV031To0009MobileRole upgrades a populated v0.3.1 (0008) database
// to 0009_host_role_mobile and proves the hosts rebuild preserves every column,
// index and child row (no ON DELETE CASCADE fallout) and that FK enforcement is
// back on when Migrate returns.
func TestMigrationV031To0009MobileRole(t *testing.T) {
	ctx := context.Background()
	st, _ := openV031(t)
	db := st.writer
	seedV031Inventory(t, db)

	// v0.3.1 rejects the new role.
	if _, err := db.Exec(`UPDATE hosts SET role = 'mobile' WHERE id = 'srv-1'`); err == nil {
		t.Fatal("v0.3.1 schema unexpectedly accepted role mobile")
	}
	beforeHosts := dumpHosts(t, db)
	beforeBindings := dumpStrings(t, db, bindingsDump)
	beforeAliases := dumpStrings(t, db, aliasesDump)
	if len(beforeHosts) != 3 || len(beforeBindings) != 3 || len(beforeAliases) != 2 {
		t.Fatalf("seed counts: hosts=%d bindings=%d aliases=%d", len(beforeHosts), len(beforeBindings), len(beforeAliases))
	}

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0008 -> 0009: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0009_host_role_mobile.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0009 not recorded: n=%d err=%v", n, err)
	}

	afterHosts := dumpHosts(t, db)
	if len(afterHosts) != len(beforeHosts) {
		t.Fatalf("hosts: %d before, %d after", len(beforeHosts), len(afterHosts))
	}
	for k, b := range beforeHosts {
		if a, ok := afterHosts[k]; !ok || a != b {
			t.Fatalf("host %s changed:\nbefore %+v\nafter  %+v", k, b, a)
		}
	}
	if got := dumpStrings(t, db, bindingsDump); strings.Join(got, "\n") != strings.Join(beforeBindings, "\n") {
		t.Fatalf("host_address_bindings changed:\nbefore %v\nafter  %v", beforeBindings, got)
	}
	if got := dumpStrings(t, db, aliasesDump); strings.Join(got, "\n") != strings.Join(beforeAliases, "\n") {
		t.Fatalf("host_mac_aliases changed:\nbefore %v\nafter  %v", beforeAliases, got)
	}

	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}
	rows, err := db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		rows.Close()
		t.Fatal("foreign_key_check reported violations after 0009")
	}
	rows.Close()
	if fk := pragmaInt(t, db, "foreign_keys"); fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d after Migrate, want 1", fk)
	}

	// Schema: no leftover hosts_new, index rebuilt, child FKs still point at hosts.
	if got := dumpStrings(t, db, `SELECT name FROM sqlite_master WHERE name = 'hosts_new'`); len(got) != 0 {
		t.Fatalf("leftover hosts_new: %v", got)
	}
	if got := dumpStrings(t, db, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'hosts' AND name = 'idx_hosts_unknown_gc'`); len(got) != 1 {
		t.Fatal("idx_hosts_unknown_gc missing after rebuild")
	}
	for _, child := range []string{"host_address_bindings", "host_mac_aliases"} {
		got := dumpStrings(t, db, `SELECT "table" || ':' || on_delete FROM pragma_foreign_key_list('`+child+`')`)
		if len(got) == 0 || got[0] != "hosts:CASCADE" {
			t.Fatalf("%s foreign keys after 0009: %v", child, got)
		}
	}

	// The new role is accepted, unknown roles are still rejected, other CHECKs survive.
	if _, err := db.Exec(`UPDATE hosts SET role = 'mobile' WHERE id = 'mac-02005e000001'`); err != nil {
		t.Fatalf("role mobile rejected after 0009: %v", err)
	}
	for _, bad := range []string{
		`UPDATE hosts SET role = 'phone' WHERE id = 'srv-1'`,
		`UPDATE hosts SET name_source = 'bogus' WHERE id = 'srv-1'`,
		`UPDATE hosts SET mode_locked = 2 WHERE id = 'srv-1'`,
		`UPDATE hosts SET context_version = -1 WHERE id = 'srv-1'`,
		`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ('net-a', '02:00:5e:00:00:09', 'nope', 'x')`,
	} {
		if _, err := db.Exec(bad); err == nil {
			t.Fatalf("constraint lost after 0009: %s", bad)
		}
	}
	// Cascade behaviour is intact for genuine deletes after the upgrade.
	if _, err := db.Exec(`DELETE FROM hosts WHERE network_id = 'net-a' AND id = 'mac-02005e000001'`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM host_address_bindings WHERE host_id = 'mac-02005e000001'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cascade after 0009: bindings left=%d err=%v", n, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM host_mac_aliases WHERE host_id = 'mac-02005e000001'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cascade after 0009: aliases left=%d err=%v", n, err)
	}

	// Idempotent re-run (no drift) and the store API reads a mobile host.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if fk := pragmaInt(t, db, "foreign_keys"); fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d after second Migrate", fk)
	}
	if _, err := db.Exec(`UPDATE hosts SET role = 'mobile' WHERE id = 'srv-1'`); err != nil {
		t.Fatal(err)
	}
	h, err := st.GetHost(ctx, "net-a", "srv-1")
	if err != nil || h.Role != "mobile" || h.NameSource != "config" || !h.Protected {
		t.Fatalf("GetHost after 0009: %+v err=%v", h, err)
	}
}

// TestMigrateForeignKeyViolationRollsBack proves Migrate refuses to commit when
// PRAGMA foreign_key_check reports a violation, rolls the whole batch back, and
// still restores foreign_keys = ON on the writer connection.
func TestMigrateForeignKeyViolationRollsBack(t *testing.T) {
	ctx := context.Background()
	st, _ := openV031(t)
	db := st.writer
	seedV031Inventory(t, db)
	// Plant an orphan child row the way a pre-existing corrupt DB would carry one.
	if _, err := db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ('net-a', '02:00:5e:00:00:99', 'ghost', 'x')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	err := st.Migrate(ctx)
	if err == nil || !strings.Contains(err.Error(), "foreign key violations") {
		t.Fatalf("Migrate with orphan child row: want foreign key violation error, got %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0009_host_role_mobile.sql'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("0009 recorded despite rollback: n=%d err=%v", n, err)
	}
	if _, err := db.Exec(`UPDATE hosts SET role = 'mobile' WHERE id = 'srv-1'`); err == nil {
		t.Fatal("rolled-back schema accepted role mobile")
	}
	if got := len(dumpHosts(t, db)); got != 3 {
		t.Fatalf("hosts after rollback: %d", got)
	}
	if fk := pragmaInt(t, db, "foreign_keys"); fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d after failed Migrate, want 1", fk)
	}
}

// openV0009 returns a populated database at schema 0009_host_role_mobile (the
// v0.3.1 seed plus the mobile-role rebuild), applied with foreign_keys off on
// the single writer connection exactly as Migrate does for table rebuilds.
func openV0009(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st, _ := openV031(t)
	db := st.writer
	seedV031Inventory(t, db)
	body, err := store.MigrationsFS.ReadFile("migrations/sqlite/0009_host_role_mobile.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, string(body), `PRAGMA foreign_keys = ON`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("apply 0009: %v", err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
		"0009_host_role_mobile.sql", store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestMigration0009To0010DynamicHosts upgrades a populated 0009 database to
// 0010_dynamic_hosts: every host / binding / alias survives, existing aliases
// become source 'merge', host_cidr_bindings enforces its FK / CHECK / PK and
// cascades with its host, and foreign_keys is ON afterwards.
func TestMigration0009To0010DynamicHosts(t *testing.T) {
	ctx := context.Background()
	st := openV0009(t)
	db := st.writer
	if _, err := db.Exec(`SELECT 1 FROM host_cidr_bindings`); err == nil {
		t.Fatal("host_cidr_bindings exists before 0010")
	}
	beforeHosts := dumpHosts(t, db)
	beforeBindings := dumpStrings(t, db, bindingsDump)
	beforeAliases := dumpStrings(t, db, aliasesDump)
	if len(beforeHosts) != 3 || len(beforeBindings) != 3 || len(beforeAliases) != 2 {
		t.Fatalf("seed counts: hosts=%d bindings=%d aliases=%d", len(beforeHosts), len(beforeBindings), len(beforeAliases))
	}

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0009 -> 0010: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0010_dynamic_hosts.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0010 not recorded: n=%d err=%v", n, err)
	}
	afterHosts := dumpHosts(t, db)
	for k, b := range beforeHosts {
		if a, ok := afterHosts[k]; !ok || a != b {
			t.Fatalf("host %s changed:\nbefore %+v\nafter  %+v", k, b, a)
		}
	}
	if len(afterHosts) != len(beforeHosts) {
		t.Fatalf("hosts: %d before, %d after", len(beforeHosts), len(afterHosts))
	}
	if got := dumpStrings(t, db, bindingsDump); strings.Join(got, "\n") != strings.Join(beforeBindings, "\n") {
		t.Fatalf("host_address_bindings changed:\nbefore %v\nafter  %v", beforeBindings, got)
	}
	if got := dumpStrings(t, db, aliasesDump); strings.Join(got, "\n") != strings.Join(beforeAliases, "\n") {
		t.Fatalf("host_mac_aliases changed:\nbefore %v\nafter  %v", beforeAliases, got)
	}
	if got := dumpStrings(t, db, `SELECT DISTINCT source FROM host_mac_aliases`); len(got) != 1 || got[0] != store.BindingSourceMerge {
		t.Fatalf("pre-existing alias sources: %v", got)
	}
	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}
	if fk := pragmaInt(t, db, "foreign_keys"); fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d after Migrate, want 1", fk)
	}
	if got := dumpStrings(t, db, `SELECT "table" || ':' || on_delete FROM pragma_foreign_key_list('host_cidr_bindings')`); len(got) == 0 || got[0] != "hosts:CASCADE" {
		t.Fatalf("host_cidr_bindings foreign keys: %v", got)
	}

	ts := "2026-12-10T00:00:00Z"
	if _, err := db.Exec(`INSERT INTO host_cidr_bindings (network_id, cidr, host_id, created_at) VALUES ('net-a', '198.18.0.0/16', 'mac-02005e000001', ?)`, ts); err != nil {
		t.Fatalf("insert cidr binding: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source) VALUES ('net-a', '02:00:5e:00:00:04', 'srv-1', ?, 'operator')`, ts); err != nil {
		t.Fatalf("insert operator alias: %v", err)
	}
	for _, bad := range []string{
		`INSERT INTO host_cidr_bindings (network_id, cidr, host_id, created_at) VALUES ('net-a', '198.19.0.0/16', 'nope', 'x')`,
		`INSERT INTO host_cidr_bindings (network_id, cidr, host_id, created_at, source) VALUES ('net-a', '198.20.0.0/16', 'srv-1', 'x', 'merge')`,
		`INSERT INTO host_cidr_bindings (network_id, cidr, host_id, created_at) VALUES ('net-a', '198.18.0.0/16', 'srv-1', 'x')`,
		`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source) VALUES ('net-a', '02:00:5e:00:00:05', 'srv-1', 'x', 'bogus')`,
	} {
		if _, err := db.Exec(bad); err == nil {
			t.Fatalf("constraint missing after 0010: %s", bad)
		}
	}
	if _, err := db.Exec(`DELETE FROM hosts WHERE network_id = 'net-a' AND id = 'mac-02005e000001'`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM host_cidr_bindings WHERE host_id = 'mac-02005e000001'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cascade after 0010: cidr bindings left=%d err=%v", n, err)
	}

	// Idempotent re-run; the store API reads the new columns.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	sum, err := st.GetHostSummary(ctx, "net-a", "srv-1")
	if err != nil || strings.Join(sum.MACs, ",") != "02:00:5e:00:00:04" || strings.Join(sum.StaticIPs, ",") != "192.0.2.10" {
		t.Fatalf("GetHostSummary after 0010: %+v err=%v", sum, err)
	}
}

// openV0010 is a populated database at 0010_dynamic_hosts (0011 not applied).
func openV0010(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openV0009(t)
	db := st.writer
	body, err := store.MigrationsFS.ReadFile("migrations/sqlite/0010_dynamic_hosts.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, string(body), `PRAGMA foreign_keys = ON`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("apply 0010: %v", err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
		"0010_dynamic_hosts.sql", store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestMigration0010To0011K8sPodSource upgrades a populated 0010 database to
// 0011_k8s_pod_source: every binding (ids, intervals, MACs, sources) and host
// survives the host_address_bindings rebuild, k8s_pod inserts succeed, the
// source / interval CHECKs, the hosts FK (with cascade) and both indexes are
// kept, and foreign_keys is ON afterwards.
func TestMigration0010To0011K8sPodSource(t *testing.T) {
	ctx := context.Background()
	st := openV0010(t)
	db := st.writer
	ts := "2026-12-10T00:00:00Z"
	if _, err := db.Exec(`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('k0', 'net-a', '10.42.0.5', 'srv-1', '', 'k8s_pod', ?)`, ts); err == nil {
		t.Fatal("k8s_pod accepted before 0011")
	}
	beforeHosts := dumpHosts(t, db)
	beforeBindings := dumpStrings(t, db, bindingsDump)
	if len(beforeBindings) != 3 {
		t.Fatalf("seed bindings: %v", beforeBindings)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0010 -> 0011: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0011_k8s_pod_source.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0011 not recorded: n=%d err=%v", n, err)
	}
	if got := dumpStrings(t, db, bindingsDump); strings.Join(got, "\n") != strings.Join(beforeBindings, "\n") {
		t.Fatalf("host_address_bindings changed:\nbefore %v\nafter  %v", beforeBindings, got)
	}
	afterHosts := dumpHosts(t, db)
	if len(afterHosts) != len(beforeHosts) {
		t.Fatalf("hosts: %d before, %d after", len(beforeHosts), len(afterHosts))
	}
	for k, b := range beforeHosts {
		if afterHosts[k] != b {
			t.Fatalf("host %s changed", k)
		}
	}
	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}
	if fk := pragmaInt(t, db, "foreign_keys"); fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d after Migrate, want 1", fk)
	}
	if got := dumpStrings(t, db, `SELECT "table" || ':' || on_delete FROM pragma_foreign_key_list('host_address_bindings')`); len(got) != 2 || got[0] != "hosts:CASCADE" {
		t.Fatalf("host_address_bindings foreign keys: %v", got)
	}
	if got := dumpStrings(t, db, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'host_address_bindings' AND name LIKE 'idx_%' ORDER BY name`); strings.Join(got, ",") != "idx_hab_host,idx_hab_lookup" {
		t.Fatalf("indexes: %v", got)
	}
	if _, err := db.Exec(`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('k1', 'net-a', '10.42.0.5', 'srv-1', '', 'k8s_pod', ?)`, ts); err != nil {
		t.Fatalf("k8s_pod insert after 0011: %v", err)
	}
	for _, bad := range []string{
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('x1', 'net-a', '10.42.0.6', 'srv-1', '', 'bogus', 'a')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('x2', 'net-a', '10.42.0.7', 'nope', '', 'k8s_pod', 'a')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('x3', 'net-a', '10.42.0.8', 'srv-1', '', 'k8s_pod', 'b', 'a')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('k1', 'net-a', '10.42.0.9', 'srv-1', '', 'k8s_pod', 'a')`,
	} {
		if _, err := db.Exec(bad); err == nil {
			t.Fatalf("constraint missing after 0011: %s", bad)
		}
	}
	if _, err := db.Exec(`DELETE FROM hosts WHERE network_id = 'net-a' AND id = 'srv-1'`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM host_address_bindings WHERE host_id = 'srv-1'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cascade after 0011: bindings left=%d err=%v", n, err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
}

// TestMigration0011PreservesCustomTriggersAndIndexes: the 0011 table rebuild
// keeps operator-added triggers and indexes on host_address_bindings (they
// still exist and still fire), and the upgrade stays idempotent.
func TestMigration0011PreservesCustomTriggersAndIndexes(t *testing.T) {
	ctx := context.Background()
	st := openV0010(t)
	db := st.writer
	for _, q := range []string{
		`CREATE TABLE binding_audit (id TEXT, source TEXT)`,
		`CREATE TRIGGER custom_binding_insert AFTER INSERT ON host_address_bindings BEGIN INSERT INTO binding_audit VALUES (NEW.id, NEW.source); END`,
		`CREATE INDEX custom_hab_mac ON host_address_bindings (mac) WHERE mac <> ''`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	objects := `SELECT type || ':' || name || ':' || sql FROM sqlite_master WHERE tbl_name = 'host_address_bindings' AND sql IS NOT NULL ORDER BY type, name`
	before := dumpStrings(t, db, objects)
	beforeBindings := dumpStrings(t, db, bindingsDump)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0010 -> 0011: %v", err)
	}
	after := dumpStrings(t, db, objects)
	trim := func(in []string) []string { // the table DDL itself changes; compare triggers + indexes
		var out []string
		for _, s := range in {
			if !strings.HasPrefix(s, "table:") {
				out = append(out, s)
			}
		}
		return out
	}
	if strings.Join(trim(after), "\n") != strings.Join(trim(before), "\n") {
		t.Fatalf("triggers/indexes changed:\nbefore %v\nafter  %v", trim(before), trim(after))
	}
	if got := dumpStrings(t, db, bindingsDump); strings.Join(got, "\n") != strings.Join(beforeBindings, "\n") {
		t.Fatalf("bindings changed: %v", got)
	}
	if _, err := db.Exec(`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('k1', 'net-a', '10.42.0.5', 'srv-1', '', 'k8s_pod', '2026-12-10T00:00:00Z')`); err != nil {
		t.Fatalf("k8s_pod insert after 0011: %v", err)
	}
	if got := dumpStrings(t, db, `SELECT id || ':' || source FROM binding_audit`); strings.Join(got, ",") != "k1:k8s_pod" {
		t.Fatalf("custom trigger did not fire after 0011: %v", got)
	}
	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if got := dumpStrings(t, db, objects); strings.Join(trim(got), "\n") != strings.Join(trim(before), "\n") {
		t.Fatalf("second Migrate changed triggers/indexes: %v", got)
	}
}

// openV0011 is a populated database at 0011_k8s_pod_source (0012 not
// applied) with signal suppressions of both pre-0012 match kinds.
func openV0011(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openV0010(t)
	db := st.writer
	body, err := store.MigrationsFS.ReadFile("migrations/sqlite/0011_k8s_pod_source.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, string(body), `PRAGMA foreign_keys = ON`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("apply 0011: %v", err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
		"0011_k8s_pod_source.sql", store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO signal_suppressions (id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, l4_proto, dst_port, reason, created_by, created_at, expires_at, hit_count, last_hit_at)
		 VALUES ('s1', 'net-a', 'suricata', 'sid', '2013028', 'host', 'srv-1', 'ip', '203.0.113.9', 'tcp', 443, 'seed', 'test', '2026-12-01T00:00:00.000000Z', '2027-12-01T00:00:00.000000Z', 7, '2026-12-02T00:00:00.000000Z')`,
		`INSERT INTO signal_suppressions (id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, reason, created_by, created_at, revoked_at, revoked_by)
		 VALUES ('s2', 'net-a', 'crowdsec', 'scenario_exact', 'crowdsecurity/ssh-bf', 'network', 'net-a', 'any', '', 'seed', 'test', '2026-12-01T00:00:00.000000Z', '2026-12-03T00:00:00.000000Z', 'admin')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed suppressions: %v", err)
		}
	}
	return st
}

const suppressionsDump = `SELECT id || '|' || network_id || '|' || source || '|' || match_kind || '|' || match_value || '|' || scope_type || '|' || scope_id || '|' ||
	target_type || '|' || target_value || '|' || l4_proto || '|' || dst_port || '|' || reason || '|' || created_by || '|' || created_at || '|' ||
	COALESCE(expires_at, '-') || '|' || COALESCE(revoked_at, '-') || '|' || revoked_by || '|' || hit_count || '|' || COALESCE(last_hit_at, '-')
	FROM signal_suppressions ORDER BY id`

// TestMigration0011To0012TriageP1 upgrades a populated 0011 database to
// 0012_triage_p1_indexes_and_prefix: every suppression row and column
// survives the signal_suppressions rebuild, signature_prefix inserts succeed,
// the other CHECKs and both stock indexes are kept, operator-added triggers
// and indexes survive and still fire, the flow_summaries target indexes
// exist and are used by the timeline target query, and the upgrade is
// idempotent.
func TestMigration0011To0012TriageP1(t *testing.T) {
	ctx := context.Background()
	st := openV0011(t)
	db := st.writer
	insert := `INSERT INTO signal_suppressions (id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, reason, created_by, created_at)
		VALUES (?, 'net-a', 'suricata', ?, ?, 'host', 'srv-1', ?, 'r', 'test', '2026-12-10T00:00:00.000000Z')`
	if _, err := db.Exec(insert, "p0", "signature_prefix", "ET TOR Known", "any"); err == nil {
		t.Fatal("signature_prefix accepted before 0012")
	}
	for _, q := range []string{
		`CREATE TABLE sup_audit (id TEXT, kind TEXT)`,
		`CREATE TRIGGER custom_sup_insert AFTER INSERT ON signal_suppressions BEGIN INSERT INTO sup_audit VALUES (NEW.id, NEW.match_kind); END`,
		`CREATE INDEX custom_sigsup_scope ON signal_suppressions (scope_type, scope_id)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	objects := `SELECT type || ':' || name || ':' || sql FROM sqlite_master WHERE tbl_name = 'signal_suppressions' AND type IN ('index', 'trigger') AND sql IS NOT NULL ORDER BY type, name`
	beforeObjects := dumpStrings(t, db, objects)
	before := dumpStrings(t, db, suppressionsDump)
	if len(before) != 2 {
		t.Fatalf("seed: %v", before)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0011 -> 0012: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0012_triage_p1_indexes_and_prefix.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0012 not recorded: n=%d err=%v", n, err)
	}
	if got := dumpStrings(t, db, suppressionsDump); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Fatalf("signal_suppressions changed:\nbefore %v\nafter  %v", before, got)
	}
	if got := dumpStrings(t, db, objects); strings.Join(got, "\n") != strings.Join(beforeObjects, "\n") {
		t.Fatalf("triggers/indexes changed:\nbefore %v\nafter  %v", beforeObjects, got)
	}
	if got := dumpStrings(t, db, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'signal_suppressions' AND name LIKE 'idx_%' ORDER BY name`); strings.Join(got, ",") != "idx_sigsup_expiry,idx_sigsup_match" {
		t.Fatalf("stock indexes: %v", got)
	}
	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}
	if fk := pragmaInt(t, db, "foreign_keys"); fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d after Migrate, want 1", fk)
	}
	if _, err := db.Exec(insert, "p1", "signature_prefix", "ET TOR Known Tor Relay", "any"); err != nil {
		t.Fatalf("signature_prefix insert after 0012: %v", err)
	}
	if got := dumpStrings(t, db, `SELECT id || ':' || kind FROM sup_audit`); strings.Join(got, ",") != "p1:signature_prefix" {
		t.Fatalf("custom trigger did not fire after 0012: %v", got)
	}
	for _, bad := range [][]any{
		{"x1", "regex", ".*", "any"},
		{"x2", "sid", "1", "everything"},
		{"p1", "sid", "1", "any"}, // primary key kept
	} {
		if _, err := db.Exec(insert, bad...); err == nil {
			t.Fatalf("constraint missing after 0012: %v", bad)
		}
	}
	if _, err := db.Exec(`INSERT INTO signal_suppressions (id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, reason, created_by, created_at)
		VALUES ('x3', 'net-a', 'suricata', 'sid', '1', 'galaxy', 'x', 'any', 'r', 'test', 'a')`); err == nil {
		t.Fatal("scope_type CHECK missing after 0012")
	}
	// The store API reads the upgraded rows.
	sups, err := st.ListActiveSignalSuppressions(ctx, "net-a", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, s := range sups {
		ids = append(ids, s.ID+":"+s.MatchKind)
	}
	if strings.Join(ids, ",") != "s1:sid,p1:signature_prefix" {
		t.Fatalf("active suppressions after 0012: %v", ids)
	}

	// flow_summaries sni / http_host target indexes exist (dst_ip and
	// matched_domain are covered by 0001's idx_flows_dst / idx_flows_domain).
	if got := dumpStrings(t, db, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'flow_summaries' AND name LIKE 'idx_flow%' ORDER BY name`); strings.Join(got, ",") !=
		"idx_flow_summaries_net_http_host_started,idx_flow_summaries_net_sni_started,idx_flows_domain,idx_flows_dst,idx_flows_host_time,idx_flows_retention_state" {
		t.Fatalf("flow_summaries indexes: %v", got)
	}
	assertFlowTimelinePlans(t, db)

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if got := dumpStrings(t, db, objects); strings.Join(got, "\n") != strings.Join(beforeObjects, "\n") {
		t.Fatalf("second Migrate changed triggers/indexes: %v", got)
	}
}

func explainPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query(`EXPLAIN QUERY PLAN `+query, args...)
	if err != nil {
		t.Fatalf("explain: %v\n%s", err, query)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		details = append(details, detail)
	}
	return strings.Join(details, "\n")
}

// assertFlowTimelinePlans checks the real ListFlowTimeline SQL: an IP target
// is a single idx_flows_dst SEARCH, a domain target walks the matched_domain
// / sni / http_host indexes, and no variant SCANs flow_summaries.
func assertFlowTimelinePlans(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		q      store.FlowTimelineQuery
		want   []string
		forbid []string
	}{
		{"ipv4 target", store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: "203.0.113.9"},
			[]string{"SEARCH flow_summaries USING INDEX idx_flows_dst (network_id=? AND dst_ip=?)"}, []string{"sni", "http_host", "matched_domain", "UNION"}},
		{"ipv6 target with host", store.FlowTimelineQuery{NetworkIDs: []string{"net-a", "net-b"}, HostID: "srv-1", Target: "2001:DB8::9"},
			[]string{"USING INDEX idx_flows_dst"}, []string{"UNION"}},
		{"domain target", store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: "api.example.com", Limit: 20, Offset: 40},
			[]string{"USING INDEX idx_flows_domain (network_id=? AND matched_domain=?)", "USING INDEX idx_flow_summaries_net_sni_started (network_id=? AND sni=?)",
				"USING INDEX idx_flow_summaries_net_http_host_started (network_id=? AND http_host=?)"}, []string{"dst_ip"}},
	} {
		query, args := flowTimelineSQL(tc.q)
		plan := explainPlan(t, db, query, args...)
		if strings.Contains(plan, "SCAN flow_summaries") {
			t.Fatalf("%s: plan scans flow_summaries:\n%s", tc.name, plan)
		}
		for _, w := range tc.want {
			if !strings.Contains(plan, w) {
				t.Fatalf("%s: plan lacks %q:\n%s", tc.name, w, plan)
			}
		}
		for _, f := range tc.forbid {
			if strings.Contains(query, f+" = ?") || (f == "UNION" && strings.Contains(query, "UNION")) {
				t.Fatalf("%s: query must not filter on %s:\n%s", tc.name, f, query)
			}
		}
	}
	// Canonical IP form is bound (stored dst_ip values are canonical).
	if _, args := flowTimelineSQL(store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: "2001:DB8:0::9"}); args[1] != "2001:db8::9" {
		t.Fatalf("IP target not canonicalized: %v", args)
	}
}
