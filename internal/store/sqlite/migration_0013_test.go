package sqlite

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// openV0012 is a populated database at 0012_triage_p1_indexes_and_prefix
// (0013 not applied) with a flow exemption, an active and a resolved review
// and DNS observations.
func openV0012(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openV0011(t)
	db := st.writer
	body, err := store.MigrationsFS.ReadFile("migrations/sqlite/0012_triage_p1_indexes_and_prefix.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`PRAGMA foreign_keys = OFF`, string(body), `PRAGMA foreign_keys = ON`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("apply 0012: %v", err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
		"0012_triage_p1_indexes_and_prefix.sql", store.SHA256Hex(body), store.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO flow_exemptions (id, network_id, scope_type, scope_id, proto, dst_ports_json, skip_baseline, reason, created_by, created_at)
		 VALUES ('ex-1', 'net-a', 'host', 'srv-1', 'tcp', '[8443]', 1, 'seed', 'test', '2026-12-01T00:00:00.000000Z')`,
		`INSERT INTO review_items (id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at)
		 VALUES ('rv-1', 'net-a', 'srv-1', 'raw_ip', '203.0.113.9', 'tcp', 8443, '["raw_ip"]', 'needs_human', 60, 3, 'd1', '{}', 4, '2026-12-01T00:00:00.000000Z', '2026-12-02T03:04:05.000000Z')`,
		`INSERT INTO review_items (id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution)
		 VALUES ('rv-2', 'net-a', 'srv-1', 'domain', 'old.example.com', 'tcp', 443, '["first_seen"]', 'suppressed', 30, 2, 'd2', '{}', 1, '2026-11-01T00:00:00.000000Z', '2026-11-02T00:00:00.000000Z', '2026-11-02T00:00:00.000000Z', 'admin', 'dismiss')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	return st
}

// TestMigration0012To0013TriageP2 upgrades a populated 0012 database to
// 0013_triage_p2_dst_cidrs_and_last_occ: existing exemptions read back with
// no dst_cidrs (any destination IP), existing reviews get last_occurrence_at
// backfilled from updated_at, the network-wide reverse-DNS index exists and
// serves the get_review_detail lookup without scanning dns_observations, the
// new columns round-trip through the store API, and the upgrade is idempotent.
func TestMigration0012To0013TriageP2(t *testing.T) {
	ctx := context.Background()
	st := openV0012(t)
	db := st.writer
	if _, err := db.Exec(`SELECT dst_cidrs_json FROM flow_exemptions`); err == nil {
		t.Fatal("dst_cidrs_json exists before 0013")
	}
	reviewsBefore := dumpStrings(t, db, `SELECT id || '|' || status || '|' || version || '|' || occurrence_count || '|' || updated_at FROM review_items ORDER BY id`)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0012 -> 0013: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0013_triage_p2_dst_cidrs_and_last_occ.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0013 not recorded: n=%d err=%v", n, err)
	}
	if got := dumpStrings(t, db, `SELECT id || '|' || dst_cidrs_json FROM flow_exemptions`); strings.Join(got, ",") != "ex-1|[]" {
		t.Fatalf("dst_cidrs_json default: %v", got)
	}
	if got := dumpStrings(t, db, `SELECT id || '|' || status || '|' || version || '|' || occurrence_count || '|' || updated_at FROM review_items ORDER BY id`); strings.Join(got, "\n") != strings.Join(reviewsBefore, "\n") {
		t.Fatalf("review rows changed:\n%v\n%v", reviewsBefore, got)
	}
	if got := dumpStrings(t, db, `SELECT id || '|' || last_occurrence_at FROM review_items ORDER BY id`); strings.Join(got, ",") !=
		"rv-1|2026-12-02T03:04:05.000000Z,rv-2|2026-11-02T00:00:00.000000Z" {
		t.Fatalf("last_occurrence_at backfill: %v", got)
	}
	if got := dumpStrings(t, db, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}

	// Store API reads the upgraded rows.
	exs, err := st.ListActiveFlowExemptions(ctx, "net-a", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if err != nil || len(exs) != 1 || exs[0].DstCIDRs != nil || fmt.Sprint(exs[0].DstPorts) != "[8443]" {
		t.Fatalf("exemption after 0013: %+v err=%v", exs, err)
	}
	d, err := st.GetReviewDetail(ctx, []string{"net-a"}, "rv-1")
	if err != nil || d.Item.LastOccurrenceAt == nil || !d.Item.LastOccurrenceAt.Equal(time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("review detail after 0013: %+v err=%v", d, err)
	}

	// A real sighting advances last_occurrence_at (never backwards).
	upd := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	created, item, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-a", HostID: "srv-1", TargetType: "raw_ip", Target: "203.0.113.9",
		L4Proto: "tcp", DstPort: 8443, TriggerReasons: []string{"raw_ip"}, RiskScore: 10, CreatedAt: upd, UpdatedAt: upd})
	if err != nil || created || item.OccurrenceCount != 5 || item.LastOccurrenceAt == nil || !item.LastOccurrenceAt.Equal(upd) {
		t.Fatalf("upsert after 0013: created=%v %+v err=%v", created, item, err)
	}

	// The reverse-DNS lookup is one bounded index range, never a table scan.
	if got := dumpStrings(t, db, `SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'dns_observations' AND name = 'idx_dns_net_resolved_ip_observed'`); len(got) != 1 {
		t.Fatalf("reverse DNS index missing: %v", got)
	}
	plan := explainPlan(t, db, reverseDNSSQL, "net-a", "203.0.113.9", store.FormatTime(upd.Add(-store.ReverseDNSWindow)), store.ReverseDNSScanRows, store.ReverseDNSMaxDomains)
	if strings.Contains(plan, "SCAN dns_observations") || !strings.Contains(plan, "USING INDEX idx_dns_net_resolved_ip_observed (network_id=? AND resolved_ip=? AND observed_at>?)") {
		t.Fatalf("reverse DNS plan:\n%s", plan)
	}

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
}

// TestReverseResolvedDomainsSQLite: newest-first distinct qnames resolved to
// the review's IP by any host of the same network inside the window, capped.
func TestReverseResolvedDomainsSQLite(t *testing.T) {
	ctx := context.Background()
	st := openV0012(t)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ins := func(net, host, qname, ip string, at time.Time) {
		t.Helper()
		if err := st.InsertDNSObservation(ctx, store.DNSObservationRecord{AgentID: "gw", NetworkID: net, HostID: host, ClientIP: "192.0.2.10",
			SensorSource: "dnstap", QName: qname, RRType: "A", RCode: "NOERROR", ResolvedIP: ip, CNAMEJSON: "[]", DNSTTLSec: 60,
			ObservedAt: at, ExpiresAt: at.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	ins("net-a", "srv-1", "a.example.com", "203.0.113.9", now.Add(-3*time.Hour))
	ins("net-a", "ws-9", "b.example.com", "203.0.113.9", now.Add(-time.Hour)) // other host, same network
	ins("net-a", "srv-1", "a.example.com", "203.0.113.9", now.Add(-2*time.Hour))
	ins("net-a", "srv-1", "stale.example.com", "203.0.113.9", now.Add(-8*24*time.Hour)) // outside the window
	ins("net-b", "x-1", "foreign.example.com", "203.0.113.9", now.Add(-time.Minute))    // other network
	ins("net-a", "srv-1", "unrelated.example.com", "203.0.113.10", now.Add(-time.Minute))
	r := store.ReviewItemRecord{NetworkID: "net-a", TargetType: "raw_ip", Target: "203.0.113.9"}
	got, err := st.reverseResolvedDomains(ctx, r, now)
	if err != nil || strings.Join(got, ",") != "b.example.com,a.example.com" {
		t.Fatalf("resolved domains = %v err=%v", got, err)
	}
	r.TargetType, r.Target = "domain", "a.example.com"
	if got, err := st.reverseResolvedDomains(ctx, r, now); err != nil || got != nil {
		t.Fatalf("domain review must not reverse-resolve: %v %v", got, err)
	}
	for i := 0; i < store.ReverseDNSMaxDomains+5; i++ {
		ins("net-a", "srv-1", fmt.Sprintf("cdn%02d.example.net", i), "198.51.100.7", now.Add(-time.Duration(100-i)*time.Minute))
	}
	got, err = st.reverseResolvedDomains(ctx, store.ReviewItemRecord{NetworkID: "net-a", TargetType: "raw_ip", Target: "198.51.100.7"}, now)
	if err != nil || len(got) != store.ReverseDNSMaxDomains || got[0] != "cdn24.example.net" || got[len(got)-1] != "cdn05.example.net" {
		t.Fatalf("capped resolved domains = %v err=%v", got, err)
	}
}
