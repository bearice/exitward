package sqlite

import (
	"context"
	"path/filepath"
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
