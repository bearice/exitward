package sqlite

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// TestMigration0017To0018ExemptionDstDomains upgrades a populated 0017
// database to 0018_exemption_dst_domains: existing exemptions default to '[]'
// (no name narrowing), new dst_domains values round-trip through the store,
// RecentFlowNames returns distinct non-empty names scoped strictly by
// (network, host, dst_ip, proto, dst_port, time window), and re-migrating is
// idempotent.
func TestMigration0017To0018ExemptionDstDomains(t *testing.T) {
	ctx := context.Background()
	st := openV0013(t)
	for _, m := range []string{"0014_host_l7_inspect.sql", "0015_agent_liveness.sql", "0016_revision_mldsa65.sql", "0017_alert_digest.sql"} {
		applyMigrationFile(t, st, m)
	}
	if _, err := st.writer.Exec(`SELECT dst_domains_json FROM flow_exemptions`); err == nil {
		t.Fatal("dst_domains_json exists before 0018")
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0017 -> 0018: %v", err)
	}
	var n int
	if err := st.writer.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = '0018_exemption_dst_domains.sql'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("0018 not recorded: n=%d err=%v", n, err)
	}
	if got := dumpStrings(t, st.writer, `SELECT id || '|' || dst_domains_json FROM flow_exemptions`); strings.Join(got, ",") != "ex-1|[]" {
		t.Fatalf("dst_domains_json default: %v", got)
	}

	now := time.Date(2027, 1, 1, 4, 0, 0, 0, time.UTC)
	exs, err := st.ListActiveFlowExemptions(ctx, "net-a", now)
	if err != nil || len(exs) != 1 || exs[0].DstDomains != nil {
		t.Fatalf("existing exemption after 0018: %+v err=%v", exs, err)
	}

	// Insert and read back a name-scoped exemption.
	err = st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		return tx.InsertFlowExemption(ctx, store.FlowExemptionRecord{
			ID: "ex-dom", NetworkID: "net-a", ScopeType: "host", ScopeID: "srv-1",
			Proto: "tcp", DstPorts: []int{443}, DstDomains: []string{"*.discord.gg", "discord.gg"},
			SkipBaseline: true, Reason: "discord raw-ip reconnects", CreatedBy: "test", CreatedAt: now,
		})
	})
	if err != nil {
		t.Fatalf("insert dst_domains exemption: %v", err)
	}
	gotEx, err := st.GetFlowExemption(ctx, "net-a", "ex-dom")
	if err != nil || strings.Join(gotEx.DstDomains, ",") != "*.discord.gg,discord.gg" {
		t.Fatalf("GetFlowExemption dst_domains: %+v err=%v", gotEx, err)
	}

	// RecentFlowNames scoping and ordering.
	insFlow := func(id, net, host, dst, proto string, port int, start time.Time, sni, hh, md string) {
		t.Helper()
		_, err := st.UpsertFlowSummary(ctx, store.FlowSummaryRecord{
			AgentID: "gw", NetworkID: net, SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: id,
			HostID: host, SrcIP: "192.0.2.10", DstIP: dst, SrcPort: 40000, DstPort: port, L4Proto: proto,
			SNI: sni, HTTPHost: hh, MatchedDomain: md, StartedAt: start, EndedAt: start, State: "closed",
		})
		if err != nil {
			t.Fatalf("insert flow %s: %v", id, err)
		}
	}
	insFlow("f1", "net-a", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-2*time.Hour), "gateway-us-east1-d.discord.gg", "", "")
	insFlow("f2", "net-a", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-1*time.Hour), "", "api.discord.gg", "gateway-us-east1-d.discord.gg")
	insFlow("f3", "net-a", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-30*time.Minute), "", "", "") // empty names ignored
	// Out of scope / out of window rows must never leak in:
	insFlow("f4", "net-a", "other-host", "162.159.133.234", "tcp", 443, now.Add(-10*time.Minute), "other.example", "", "")
	insFlow("f5", "net-b", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-10*time.Minute), "foreign.example", "", "")
	insFlow("f6", "net-a", "srv-1", "162.159.133.235", "tcp", 443, now.Add(-10*time.Minute), "other-ip.example", "", "")
	insFlow("f7", "net-a", "srv-1", "162.159.133.234", "udp", 443, now.Add(-10*time.Minute), "wrong-proto.example", "", "")
	insFlow("f8", "net-a", "srv-1", "162.159.133.234", "tcp", 8443, now.Add(-10*time.Minute), "wrong-port.example", "", "")
	insFlow("f9", "net-a", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-25*time.Hour), "too-old.example", "", "")

	names, err := st.RecentFlowNames(ctx, "net-a", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatalf("RecentFlowNames: %v", err)
	}
	if want := "api.discord.gg,gateway-us-east1-d.discord.gg"; strings.Join(names, ",") != want {
		t.Fatalf("RecentFlowNames = %v, want %s", names, want)
	}

	// Over 50 repeated flows to a single non-matching SNI must NOT evict an
	// older matching SNI within the 24h window.
	for i := 0; i < 60; i++ {
		insFlow(fmt.Sprintf("busy-%02d", i), "net-a", "srv-1", "162.159.133.234", "tcp", 443,
			now.Add(-time.Duration(60-i)*time.Second), "busy.example", "", "")
	}
	names, err = st.RecentFlowNames(ctx, "net-a", "srv-1", "162.159.133.234", "tcp", 443, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatalf("RecentFlowNames after busy flows: %v", err)
	}
	if want := "busy.example,api.discord.gg,gateway-us-east1-d.discord.gg"; strings.Join(names, ",") != want {
		t.Fatalf("RecentFlowNames evicted older match: got %v, want %s", names, want)
	}

	if got := dumpStrings(t, st.writer, `PRAGMA integrity_check`); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("integrity_check: %v", got)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
	_ = fmt.Sprint(names)
}
