package postgres

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

// TestFlowTimelinePlansPostgres checks the real ListFlowTimeline SQL on
// PostgreSQL (EXITWARD_TEST_PG_DSN): with sequential scans disabled, an IP
// target is an idx_flows_dst index scan and a domain target uses the
// matched_domain / sni / http_host indexes, so no variant needs a Seq Scan
// of flow_summaries (the former OR across unindexed columns always did).
func TestFlowTimelinePlansPostgres(t *testing.T) {
	dsn := os.Getenv("EXITWARD_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	schema := "exitward_ft_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), dsn); err == nil {
			_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			_ = c.Close(context.Background())
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	qv := u.Query()
	qv.Set("search_path", schema)
	u.RawQuery = qv.Encode()
	st, err := Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: u.String(), MaxOpenConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for i, rec := range []store.FlowSummaryRecord{
		{SrcIP: "192.0.2.21", SrcPort: 40000, DstIP: "203.0.113.9", SNI: "api.example.com"},
		{SrcIP: "192.0.2.21", SrcPort: 40001, DstIP: "203.0.113.10", HTTPHost: "api.example.com"},
		{SrcIP: "192.0.2.21", SrcPort: 40002, DstIP: "2001:db8::9", MatchedDomain: "api.example.com"},
	} {
		rec.AgentID, rec.SensorInstanceID, rec.SensorRunID, rec.SensorFlowID = "gw", "s", "r", uuid.NewString()
		rec.NetworkID, rec.HostID, rec.L4Proto, rec.DstPort, rec.State = "net-a", "ws-1", "tcp", 443, "closed"
		rec.StartedAt, rec.EndedAt = now.Add(time.Duration(i)*time.Second), now.Add(time.Duration(i+5)*time.Second)
		if _, err := st.UpsertFlowSummary(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	// The store returns the same rows the plans below are about.
	for target, want := range map[string]int{"203.0.113.9": 1, "2001:DB8:0::9": 1, "api.example.com": 3, "none.example.com": 0} {
		got, err := st.ListFlowTimeline(ctx, store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: target})
		if err != nil || len(got) != want {
			t.Fatalf("ListFlowTimeline(%s) = %d rows (want %d), err=%v", target, len(got), want, err)
		}
	}
	page, err := st.ListFlowTimeline(ctx, store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: "api.example.com", Limit: 1, Offset: 1})
	if err != nil || len(page) != 1 || page[0].SrcPort != 40001 {
		t.Fatalf("domain target pagination: %+v err=%v", page, err)
	}

	// Realistic distribution for the planner: many distinct destinations,
	// mostly empty sni / http_host / matched_domain, then ANALYZE.
	if _, err := st.pool.Exec(ctx, `INSERT INTO flow_summaries (id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, network_id, host_id,
		src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, started_at, ended_at, state)
		SELECT 'bulk-' || g, 'gw', 's', 'r', 'bulk-' || g, 'net-a', 'ws-1', '192.0.2.21', 30000 + g % 20000,
			'198.51.' || (g % 250) || '.' || ((g / 250) % 250), 'tcp', 443,
			CASE WHEN g % 3 = 0 THEN 'h' || (g % 997) || '.example.net' ELSE '' END,
			CASE WHEN g % 7 = 0 THEN 'w' || (g % 991) || '.example.org' ELSE '' END,
			CASE WHEN g % 5 = 0 THEN 'd' || (g % 983) || '.example.com' ELSE '' END,
			$1::timestamptz - g * interval '1 second', $1::timestamptz - g * interval '1 second' + interval '5 seconds', 'closed'
		FROM generate_series(1, 20000) g`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `ANALYZE flow_summaries`); err != nil {
		t.Fatal(err)
	}
	conn, err := st.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SET enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), "RESET enable_seqscan") }()
	for _, tc := range []struct {
		target string
		want   []string
	}{
		{"203.0.113.9", []string{"idx_flows_dst"}},
		{"api.example.com", []string{"idx_flows_domain", "idx_flow_summaries_net_sni_started", "idx_flow_summaries_net_http_host_started"}},
	} {
		query, args := flowTimelineSQL(store.FlowTimelineQuery{NetworkIDs: []string{"net-a"}, Target: tc.target})
		rows, err := conn.Query(ctx, "EXPLAIN "+query, args...)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, l)
		}
		rows.Close()
		plan := strings.Join(lines, "\n")
		if strings.Contains(plan, "Seq Scan on flow_summaries") {
			t.Fatalf("%s: plan needs a Seq Scan:\n%s", tc.target, plan)
		}
		for _, w := range tc.want {
			if !strings.Contains(plan, w) {
				t.Fatalf("%s: plan lacks %s:\n%s", tc.target, w, plan)
			}
		}
	}
}
