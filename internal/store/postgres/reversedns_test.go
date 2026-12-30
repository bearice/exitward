package postgres

import (
	"context"
	"fmt"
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

// TestReverseResolvedDomainsPostgres (EXITWARD_TEST_PG_DSN): get_review_detail
// resolved_domains returns newest-first distinct qnames resolved to the
// review's IP by any host of the same network inside the window, capped, and
// the query is an idx_dns_net_resolved_ip_observed range walk (no Seq Scan of
// dns_observations even on a large table).
func TestReverseResolvedDomainsPostgres(t *testing.T) {
	dsn := os.Getenv("EXITWARD_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	schema := "exitward_rd_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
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
	ins := func(net, host, qname, ip string, at time.Time) {
		t.Helper()
		if err := st.InsertDNSObservation(ctx, store.DNSObservationRecord{AgentID: "gw", NetworkID: net, HostID: host, ClientIP: "192.0.2.10",
			SensorSource: "dnstap", QName: qname, RRType: "A", RCode: "NOERROR", ResolvedIP: ip, CNAMEJSON: "[]", DNSTTLSec: 60,
			ObservedAt: at, ExpiresAt: at.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	ins("net-a", "srv-1", "a.example.com", "203.0.113.9", now.Add(-3*time.Hour))
	ins("net-a", "ws-9", "b.example.com", "203.0.113.9", now.Add(-time.Hour))
	ins("net-a", "srv-1", "a.example.com", "203.0.113.9", now.Add(-2*time.Hour))
	ins("net-a", "srv-1", "stale.example.com", "203.0.113.9", now.Add(-8*24*time.Hour))
	ins("net-b", "x-1", "foreign.example.com", "203.0.113.9", now.Add(-time.Minute))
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

	// Realistic distribution for the planner, then EXPLAIN the real SQL.
	if _, err := st.pool.Exec(ctx, `INSERT INTO dns_observations (id, agent_id, network_id, host_id, client_ip, sensor_source, qname, rrtype, rcode, resolved_ip, observed_at, expires_at)
		SELECT 'bulk-' || g, 'gw', 'net-a', 'h' || (g % 40), '192.0.2.10', 'dnstap', 'q' || (g % 3001) || '.example.org', 'A', 'NOERROR',
			'198.51.' || (g % 250) || '.' || ((g / 250) % 250), $1::timestamptz - g * interval '1 second', $1::timestamptz
		FROM generate_series(1, 30000) g`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `ANALYZE dns_observations`); err != nil {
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
	rows, err := conn.Query(ctx, "EXPLAIN "+pgReverseDNSSQL, "net-a", "203.0.113.9", now.Add(-store.ReverseDNSWindow), store.ReverseDNSScanRows, store.ReverseDNSMaxDomains)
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
	if strings.Contains(plan, "Seq Scan on dns_observations") || !strings.Contains(plan, "idx_dns_net_resolved_ip_observed") {
		t.Fatalf("reverse DNS plan:\n%s", plan)
	}
}
