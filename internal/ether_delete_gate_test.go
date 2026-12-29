package integration_test

// Issue #15 release gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN).
//
// Part A: Suricata eve-log.ethernet L2 MAC attribution end to end — real EVE
// lines through the agent Follower (ethernet_mac_binding) into the
// correlator. First-packet IPv4/IPv6 dns / tls / quic / http / flow (incl.
// flow.start backdating, also after a packet record of the same flow) /
// alert (outbound + inbound) attribute to their mac-* or static host without
// any unknown-* host; ethernet_cidrs keeps routed pool traffic unbound on the
// agent and the server-side cidr guard keeps a known node MAC from binding a
// host_cidr_bindings pool address.
//
// Part B: dynamic delete_host over REST, MCP and preview_policy_diff — 428 /
// -32010 two-step confirmation with exact impact counts, 409 on active
// host-scoped rules / suppressions / exemptions and stale preconditions,
// idempotent replay, deletion of every owned row (incl. assessments and merge
// tombstones), audit, signed revision, PRAGMA foreign_key_check, re-ingest of
// a deleted static host's MAC, and a buffered DNS-grace flow of a deleted host.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

// rawDB runs read-only verification SQL ("?" placeholders) on either dialect.
type rawDB struct {
	driver string
	sqlite *sql.DB
	pgDSN  string
}

func (r rawDB) query(t *testing.T, q string, args ...any) [][]string {
	t.Helper()
	ctx := context.Background()
	var out [][]string
	if r.driver == "sqlite" {
		rows, err := r.sqlite.QueryContext(ctx, q, args...)
		if err != nil {
			t.Fatalf("raw sqlite %q: %v", q, err)
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			row := make([]string, len(cols))
			for i, v := range vals {
				if b, ok := v.([]byte); ok {
					row[i] = string(b)
				} else {
					row[i] = fmt.Sprint(v)
				}
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	n := 0
	pq := regexp.MustCompile(`\?`).ReplaceAllStringFunc(q, func(string) string { n++; return fmt.Sprintf("$%d", n) })
	conn, err := pgx.Connect(ctx, r.pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, pq, args...)
	if err != nil {
		t.Fatalf("raw pg %q: %v", pq, err)
	}
	defer rows.Close()
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			t.Fatal(err)
		}
		row := make([]string, len(vals))
		for i, v := range vals {
			switch x := v.(type) {
			case []byte:
				row[i] = string(x)
			case map[string]any, []any:
				b, _ := json.Marshal(x)
				row[i] = string(b)
			default:
				row[i] = fmt.Sprint(v)
			}
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (r rawDB) count(t *testing.T, q string, args ...any) int64 {
	t.Helper()
	rows := r.query(t, q, args...)
	var n int64
	if len(rows) != 1 || len(rows[0]) != 1 {
		t.Fatalf("count %q: %v", q, rows)
	}
	_, _ = fmt.Sscan(rows[0][0], &n)
	return n
}

func (r rawDB) col(t *testing.T, q string, args ...any) []string {
	t.Helper()
	var out []string
	for _, row := range r.query(t, q, args...) {
		out = append(out, row[0])
	}
	return out
}

type storeWithRaw struct {
	st  store.Store
	raw rawDB
}

// openRawStores mirrors openTestStores but also returns a raw verification
// handle for each dialect.
func openRawStores(t *testing.T) []storeWithRaw {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "exitward.db")
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: path, SQLiteSyncMode: "FULL", MaxOpenConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close(); _ = st.Close() })
	out := []storeWithRaw{{st: st, raw: rawDB{driver: "sqlite", sqlite: raw}}}
	if pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN"); pgDSN != "" {
		schema := "exitward_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
		admin, err := pgx.Connect(ctx, pgDSN)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		_ = admin.Close(ctx)
		scoped := withPGSearchPath(pgDSN, schema)
		pg, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 8})
		if err != nil {
			t.Fatal(err)
		}
		if err := pg.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = pg.Close()
			if c, err := pgx.Connect(context.Background(), pgDSN); err == nil {
				_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
				_ = c.Close(context.Background())
			}
		})
		out = append(out, storeWithRaw{st: pg, raw: rawDB{driver: "postgres", pgDSN: scoped}})
	}
	return out
}

const (
	nodeMAC = "02:00:5e:00:01:01"
	lapMAC  = "02:00:5e:00:00:70"
	gwMAC   = "02:00:5e:00:00:fe"
)

func etherDeleteConfig(graceSec int) *config.ServerConfig {
	cfg := dynConfig()
	for i := range cfg.Networks {
		if cfg.Networks[i].ID == dhNet {
			cfg.Networks[i].LocalCIDRs = append(cfg.Networks[i].LocalCIDRs, "198.18.0.0/15")
		}
	}
	cfg.Limits.DNSReconcileGraceSec = graceSec
	cfg.StaticHosts = append(cfg.StaticHosts,
		config.StaticHostConfig{ID: "node-1", NetworkID: dhNet, DisplayName: "K3s node", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only",
			MACs: []string{nodeMAC}},
		config.StaticHostConfig{ID: "pods", NetworkID: dhNet, DisplayName: "Pod network", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only",
			CIDRs: []string{"198.18.0.0/16"}},
		config.StaticHostConfig{ID: "lap-1", NetworkID: dhNet, DisplayName: "Laptop", Role: "workstation", Mode: "observe", AgentAutonomy: "suggest_only",
			IPs: []string{"192.0.2.70"}, MAC: lapMAC})
	return cfg
}

func gateMAC(n int) string { return fmt.Sprintf("02:00:5e:00:10:%02x", n) }
func gateMACHost(n int) string {
	return "mac-" + strings.ReplaceAll(gateMAC(n), ":", "")
}

func TestEtherDeleteGate(t *testing.T) {
	for _, sr := range openRawStores(t) {
		t.Run(sr.st.Driver(), func(t *testing.T) {
			t.Run("ether", func(t *testing.T) { runEtherGate(t, sr) })
			t.Run("delete_host", func(t *testing.T) { runDeleteHostGate(t, sr) })
		})
	}
}

// ---------------------------------------------------------------- Part A

func runEtherGate(t *testing.T, sr storeWithRaw) {
	ctx := context.Background()
	st, raw := sr.st, sr.raw
	clock := time.Now().UTC().Truncate(time.Second)
	e := newDynHostsEnv(t, st, etherDeleteConfig(0), clock)
	t0 := clock.Add(-10 * time.Minute)
	ts := func(sec int) string {
		return t0.Add(time.Duration(sec) * time.Second).Format("2006-01-02T15:04:05.000000-0700")
	}
	pkt := func(src, dst string) string {
		return fmt.Sprintf(`"ether":{"ether_type":34525,"src_mac":%q,"dest_mac":%q}`, src, dst)
	}
	fl := func(srcs ...string) string {
		b, _ := json.Marshal(srcs)
		return fmt.Sprintf(`"ether":{"src_macs":%s,"dest_macs":[%q]}`, b, gwMAC)
	}
	l7 := func(sec int, typ, src, dst, sni, ether string) string {
		proto, body := "TCP", fmt.Sprintf(`"tls":{"sni":%q}`, sni)
		switch typ {
		case "quic":
			proto, body = "UDP", fmt.Sprintf(`"quic":{"sni":%q}`, sni)
		case "http":
			body = fmt.Sprintf(`"tx_id":0,"http":{"hostname":%q,"http_method":"GET","status":200}`, sni)
		}
		return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":%q,"src_ip":%q,"src_port":50000,"dest_ip":%q,"dest_port":443,"proto":%q,%s,%s}`,
			ts(sec), 1000+sec, typ, src, dst, proto, body, ether)
	}
	dns := func(sec int, src string, sport int, dst string, dport int, qname, ether string) string {
		return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"dns","src_ip":%q,"src_port":%d,"dest_ip":%q,"dest_port":%d,"proto":"UDP","dns":{"version":3,"type":"response","rcode":"NOERROR","queries":[{"rrname":%q,"rrtype":"A"}],"answers":[{"rrname":%q,"rrtype":"A","rdata":"203.0.113.7","ttl":60}]},%s}`,
			ts(sec), 2000+sec, src, sport, dst, dport, qname, qname, ether)
	}
	flow := func(sec, start int, src, dst, ether string) string {
		return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"flow","src_ip":%q,"src_port":50100,"dest_ip":%q,"dest_port":8443,"proto":"TCP","app_proto":"failed","flow":{"bytes_toserver":100,"bytes_toclient":200,"start":%q,"end":%q,"state":"closed"},%s}`,
			ts(sec), 3000+sec, src, dst, ts(start), ts(sec), ether)
	}
	alert := func(sec int, src, dst, ether string) string {
		return fmt.Sprintf(`{"timestamp":%q,"flow_id":%d,"event_type":"alert","src_ip":%q,"src_port":51000,"dest_ip":%q,"dest_port":443,"proto":"TCP","alert":{"action":"allowed","signature_id":900123,"signature":"Gate test","category":"Test","severity":2},%s}`,
			ts(sec), 4000+sec, src, dst, ether)
	}
	lines := []string{
		dns(1, "2001:db8:1::53", 53, "2001:db8:1::a1", 40000, "v6.example.org", pkt(gwMAC, gateMAC(1))), // response: client = dest_ip
		dns(2, "192.0.2.37", 40002, "198.51.100.53", 53, "v4.example.org", pkt(gateMAC(11), gwMAC)),     // client = src_ip
		l7(3, "tls", "192.0.2.31", "198.51.100.10", "tls.example.org", pkt(gateMAC(2), gwMAC)),
		l7(4, "quic", "2001:db8:1::a2", "2001:db8:ff::10", "quic.example.org", pkt(gateMAC(3), gwMAC)),
		l7(5, "http", "192.0.2.32", "198.51.100.11", "http.example.org", pkt(gateMAC(4), gwMAC)),
		flow(30, 0, "2001:db8:1::a4", "2001:db8:ff::11", fl(gateMAC(5))),                     // first-ever record, start < timestamp
		alert(6, "192.0.2.33", "203.0.113.50", pkt(gateMAC(6), gwMAC)),                       // outbound
		alert(7, "203.0.113.51", "2001:db8:1::a5", pkt(gwMAC, gateMAC(7))),                   // inbound
		l7(8, "tls", "192.0.2.34", "198.51.100.12", "node.example.org", pkt(nodeMAC, gwMAC)), // known static MAC
		l7(40, "tls", "192.0.2.35", "198.51.100.13", "late.example.org", pkt(gateMAC(8), gwMAC)),
		flow(60, 35, "192.0.2.35", "198.51.100.13", fl(gateMAC(8))),                         // flow record after its packet record, starts earlier
		l7(9, "tls", "198.18.7.7", "198.51.100.14", "pod.example.org", pkt(nodeMAC, gwMAC)), // routed pool: agent must not bind
		flow(70, 65, "192.0.2.36", "198.51.100.15", fl(gateMAC(9), gateMAC(10))),            // multi-MAC flow: skipped
	}
	evePath := filepath.Join(t.TempDir(), "eve.json")
	if err := os.WriteFile(evePath, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := suricata.NewFollower(evePath, "s1", "r1", "lan", []string{"192.0.2.0/24", "2001:db8:1::/64", "198.18.0.0/15"}, 1<<20, suricata.Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.EnableEthernetBinding(suricata.EthernetBinding{CIDRs: []string{"192.0.2.0/24", "2001:db8:1::/64"}, IgnoreMACs: []string{gwMAC}}); err != nil {
		t.Fatal(err)
	}
	res, err := f.ReadBatchLimited(f.Cursor(), suricata.ReadLimits{MaxEvents: 100, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	f.CommitCursor(res.Cursor)
	var bound []string
	for i, ev := range res.Events {
		if ev.Kind != protocol.EventKindHostBinding {
			continue
		}
		if i+1 >= len(res.Events) || res.Events[i+1].Kind == protocol.EventKindHostBinding {
			t.Fatalf("binding %d is not immediately followed by its triggering event", i)
		}
		bound = append(bound, ev.HostBinding.IP+"="+ev.HostBinding.MAC)
	}
	for _, ip := range []string{"198.18.7.7", "192.0.2.36"} {
		for _, b := range bound {
			if strings.HasPrefix(b, ip+"=") {
				t.Fatalf("agent bound %s (routed pool / multi-MAC flow must stay unbound): %v", ip, bound)
			}
		}
	}
	e.send(t, res.Events...)

	owner := func(q string, args ...any) string {
		t.Helper()
		got := raw.col(t, q, args...)
		if len(got) == 0 {
			t.Fatalf("no row for %q %v", q, args)
		}
		for _, g := range got[1:] {
			if g != got[0] {
				t.Fatalf("rows for %q %v attributed to several hosts: %v", q, args, got)
			}
		}
		return got[0]
	}
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s attributed to %s, want %s", what, got, want)
		}
	}
	want("v6 dns response (dest_ip client)", owner(`SELECT host_id FROM dns_observations WHERE network_id = ? AND client_ip = ?`, dhNet, "2001:db8:1::a1"), gateMACHost(1))
	want("v4 dns (src_ip client)", owner(`SELECT host_id FROM dns_observations WHERE network_id = ? AND client_ip = ?`, dhNet, "192.0.2.37"), gateMACHost(11))
	want("tls", owner(`SELECT host_id FROM egress_baselines WHERE network_id = ? AND target = ?`, dhNet, "tls.example.org"), gateMACHost(2))
	want("quic", owner(`SELECT host_id FROM egress_baselines WHERE network_id = ? AND target = ?`, dhNet, "quic.example.org"), gateMACHost(3))
	want("http", owner(`SELECT host_id FROM egress_baselines WHERE network_id = ? AND target = ?`, dhNet, "http.example.org"), gateMACHost(4))
	want("backdated first flow", owner(`SELECT host_id FROM flow_summaries WHERE network_id = ? AND src_ip = ?`, dhNet, "2001:db8:1::a4"), gateMACHost(5))
	want("outbound alert", owner(`SELECT host_id FROM external_signals WHERE network_id = ? AND indicator = ?`, dhNet, "203.0.113.50"), gateMACHost(6))
	want("inbound alert", owner(`SELECT host_id FROM external_signals WHERE network_id = ? AND indicator = ?`, dhNet, "203.0.113.51"), gateMACHost(7))
	want("known static MAC", owner(`SELECT host_id FROM egress_baselines WHERE network_id = ? AND target = ?`, dhNet, "node.example.org"), "node-1")
	want("flow after its packet record", owner(`SELECT host_id FROM flow_summaries WHERE network_id = ? AND src_ip = ?`, dhNet, "192.0.2.35"), gateMACHost(8))
	want("routed pool tls", owner(`SELECT host_id FROM egress_baselines WHERE network_id = ? AND target = ?`, dhNet, "pod.example.org"), "pods")
	want("multi-MAC flow", owner(`SELECT host_id FROM flow_summaries WHERE network_id = ? AND src_ip = ?`, dhNet, "192.0.2.36"), "unknown-192_0_2_36")
	unknown := raw.col(t, `SELECT id FROM hosts WHERE network_id = ? AND id LIKE 'unknown-%' ORDER BY id`, dhNet)
	if strings.Join(unknown, ",") != "unknown-192_0_2_36" {
		t.Fatalf("ether-attributed first packets must create no unknown-* host; got %v", unknown)
	}
	// The flow at 192.0.2.35 extended the packet-record binding back to flow.start.
	if h, err := st.ResolveHostAt(ctx, dhNet, "192.0.2.35", t0.Add(35*time.Second)); err != nil || h.ID != gateMACHost(8) {
		t.Fatalf("binding for 192.0.2.35 at flow.start: %v %v", h, err)
	}
	if n := raw.count(t, `SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND ip = ?`, dhNet, "198.18.7.7"); n != 0 {
		t.Fatalf("routed pool address got %d per-IP bindings", n)
	}

	// Server-side defense in depth: even if an agent (misconfigured
	// ethernet_cidrs) reports a pool address with the known node MAC, the
	// host_cidr_bindings pool keeps it: no per-IP binding, no stolen flow.
	at := clock.Add(time.Minute)
	e.send(t,
		protocol.TelemetryEvent{Kind: protocol.EventKindHostBinding, EventID: "ether-pool", ObservedAt: at,
			HostBinding: &protocol.HostBindingObservation{IP: "198.18.5.5", MAC: nodeMAC, State: suricata.EtherBindingState}},
		e.flowAt("pool-flow", "198.18.5.5", "203.0.113.90", at))
	if n := raw.count(t, `SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND ip = ?`, dhNet, "198.18.5.5"); n != 0 {
		t.Fatalf("known node MAC bound a cidr-pool address (%d bindings)", n)
	}
	want("pool flow", owner(`SELECT host_id FROM flow_summaries WHERE network_id = ? AND src_ip = ?`, dhNet, "198.18.5.5"), "pods")
	// A non-pool address of the same node MAC still binds normally.
	e.send(t, protocol.TelemetryEvent{Kind: protocol.EventKindHostBinding, EventID: "ether-node", ObservedAt: at,
		HostBinding: &protocol.HostBindingObservation{IP: "192.0.2.44", MAC: nodeMAC, State: suricata.EtherBindingState}})
	if h, err := st.ResolveHostAt(ctx, dhNet, "192.0.2.44", at); err != nil || h.ID != "node-1" {
		t.Fatalf("node MAC binding outside the pool: %v %v", h, err)
	}
}

// ---------------------------------------------------------------- Part B

// doRaw sends a raw request body (nil = no body).
func doRaw(t *testing.T, url, method, token string, body []byte) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

type ownedCounts map[string]int64

var impactKeys = []string{"open_bindings", "total_bindings", "mac_aliases", "cidr_bindings", "baselines", "open_reviews", "total_reviews",
	"flows", "dns_observations", "external_signals", "merge_tombstones"}

func countOwned(t *testing.T, raw rawDB, host string) ownedCounts {
	t.Helper()
	q := func(sql string, args ...any) int64 { return raw.count(t, sql, args...) }
	return ownedCounts{
		"open_bindings":    q(`SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND host_id = ? AND valid_to IS NULL`, dhNet, host),
		"total_bindings":   q(`SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"mac_aliases":      q(`SELECT COUNT(*) FROM host_mac_aliases WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"cidr_bindings":    q(`SELECT COUNT(*) FROM host_cidr_bindings WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"baselines":        q(`SELECT COUNT(*) FROM egress_baselines WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"open_reviews":     q(`SELECT COUNT(*) FROM review_items WHERE network_id = ? AND host_id = ? AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`, dhNet, host),
		"total_reviews":    q(`SELECT COUNT(*) FROM review_items WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"flows":            q(`SELECT COUNT(*) FROM flow_summaries WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"dns_observations": q(`SELECT COUNT(*) FROM dns_observations WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"external_signals": q(`SELECT COUNT(*) FROM external_signals WHERE network_id = ? AND host_id = ?`, dhNet, host),
		"merge_tombstones": q(`SELECT COUNT(*) FROM host_merges WHERE network_id = ? AND (source_host_id = ? OR target_host_id = ?)`, dhNet, host, host),
		"hosts":            q(`SELECT COUNT(*) FROM hosts WHERE network_id = ? AND id = ?`, dhNet, host),
	}
}

func assertImpact(t *testing.T, what string, got any, want ownedCounts) {
	t.Helper()
	im, _ := got.(map[string]any)
	if im == nil {
		t.Fatalf("%s: no delete_impact in %v", what, got)
	}
	for _, k := range impactKeys {
		if v, _ := im[k].(float64); int64(v) != want[k] {
			t.Fatalf("%s: delete_impact.%s = %v, want %d (impact %v)", what, k, im[k], want[k], im)
		}
	}
	for _, k := range []string{"active_policy_rules", "active_signal_suppressions", "active_flow_exemptions"} {
		if v, _ := im[k].(float64); v != 0 {
			t.Fatalf("%s: %s = %v", what, k, v)
		}
	}
}

func runDeleteHostGate(t *testing.T, sr storeWithRaw) {
	ctx := context.Background()
	st, raw := sr.st, sr.raw
	clock := time.Now().UTC().Truncate(time.Second)
	e := newDynHostsEnv(t, st, etherDeleteConfig(0), clock)
	e.seq = 1000 // same ingest boot epoch as the ether subtest's env
	t1 := clock.Add(time.Second)
	victim := "mac-02005e000060"
	base := "/api/v1/hosts/" + dhNet + "/"

	// ---------------------------------------------------------------- seed a host with rows in every table
	e.send(t,
		bindingEv(t1, "192.0.2.60", "02:00:5e:00:00:60", "victim", false),
		e.flowAt("v-flow", "192.0.2.60", "203.0.113.60", t1),
		protocol.TelemetryEvent{Kind: protocol.EventKindL7Observation, EventID: "v-l7", SensorRunID: "r1", SensorFlowID: "v-l7", ObservedAt: t1,
			L7: &protocol.L7Observation{SrcIP: "192.0.2.60", SrcPort: 40000, DstIP: "203.0.113.61", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "victim.example.org"}},
		protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, EventID: "v-dns", ObservedAt: t1,
			DNS: &protocol.DNSObservation{ClientIP: "192.0.2.60", ResolverIP: "192.0.2.1", QName: "victim.example.org", RRType: "A",
				Answers: []protocol.DNSRR{{Owner: "victim.example.org", RRType: "A", RData: "203.0.113.61", TTLSec: 60}}}},
		protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: "v-sig", ObservedAt: t1,
			Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.60", DstIP: "203.0.113.62", DstPort: 443, L4Proto: "tcp",
				Indicator: "203.0.113.62", Severity: "high", SignatureOrScenario: "SID:900200 Gate", Metadata: map[string]string{"sid": "900200"}}},
		e.flowAt("u-flow", "192.0.2.61", "203.0.113.63", t1),
		e.flowAt("keep-flow", "192.0.2.21", "203.0.113.64", t1),
		bindingEv(t1, "192.0.2.65", "02:00:5e:00:00:65", "", false),
		bindingEv(t1, "192.0.2.66", "02:00:5e:00:00:66", "", false),
	)
	if code, _, out := e.hc.do("POST", "admin-secret", base+"unknown-192_0_2_61/merge", "", map[string]any{"target_host_id": victim, "reason": "fold"}); code != 200 {
		t.Fatalf("merge into victim: %d %v", code, out)
	}
	if code, _, out := e.hc.do("PUT", "admin-secret", base+victim+"/bindings", "",
		map[string]any{"macs": []string{"02:00:5e:00:00:62"}, "cidrs": []string{"198.51.100.64/28"}, "reason": "bindings"}); code != 200 {
		t.Fatalf("set victim bindings: %d %v", code, out)
	}
	revIDs := raw.col(t, `SELECT id FROM review_items WHERE network_id = ? AND host_id = ?`, dhNet, victim)
	if len(revIDs) == 0 {
		t.Fatal("victim has no reviews to delete")
	}
	if err := st.InsertAssessment(ctx, store.AssessmentRecord{ID: "asm-1", ReviewItemID: revIDs[0], ActorType: "agent", ActorID: "gate", EvidenceDigest: "d",
		RecommendedAction: "escalate", RiskScore: 50, Confidence: 0.5, Reasoning: "gate", EvidenceRefsJSON: "[]", CreatedAt: t1}); err != nil {
		t.Fatal(err)
	}
	want := countOwned(t, raw, victim)
	for _, k := range impactKeys {
		if k == "open_reviews" || k == "open_bindings" {
			continue
		}
		if want[k] == 0 {
			t.Fatalf("seed must give the victim rows in every table; %s = 0 (%v)", k, want)
		}
	}
	keepBefore := countOwned(t, raw, "ws-1")

	// ---------------------------------------------------------------- guards
	if code, out := doRaw(t, e.srv.URL+base+victim, "DELETE", "reader-secret", nil); code != http.StatusForbidden {
		t.Fatalf("reader delete: %d %v", code, out)
	}
	if code, out := doRaw(t, e.srv.URL+base+"nope", "DELETE", "admin-secret", nil); code != http.StatusNotFound {
		t.Fatalf("unknown host delete: %d %v", code, out)
	}
	if code, out := doRaw(t, e.srv.URL+base+victim, "DELETE", "admin-secret", []byte(`{"reason":"x"} {}`)); code != http.StatusBadRequest {
		t.Fatalf("trailing data must be rejected: %d %v", code, out)
	}
	if code, out := doRaw(t, e.srv.URL+base+victim, "DELETE", "admin-secret", []byte(`{"bogus":1}`)); code != http.StatusBadRequest {
		t.Fatalf("unknown field must be rejected: %d %v", code, out)
	}
	for _, nonObject := range []string{`null`, ` null `, `[]`, `"x"`, `1`, `true`} {
		if code, out := doRaw(t, e.srv.URL+base+victim, "DELETE", "admin-secret", []byte(nonObject)); code != http.StatusBadRequest {
			t.Fatalf("non-object body %q must be rejected: %d %v", nonObject, code, out)
		}
	}
	// A whitespace-only body is an empty body: the normal 428 probe.
	if code, out := doRaw(t, e.srv.URL+base+victim, "DELETE", "admin-secret", []byte(" \n")); code != http.StatusPreconditionRequired {
		t.Fatalf("whitespace-only body must behave like an empty body (428): %d %v", code, out)
	}
	expectInUse := func(what, frag string) {
		t.Helper()
		code, out := doRaw(t, e.srv.URL+base+victim, "DELETE", "admin-secret", nil)
		if code != http.StatusConflict || out["code"] != "host_in_use" || !strings.Contains(fmt.Sprint(out["error"]), frag) {
			t.Fatalf("%s: want 409 host_in_use naming %q, got %d %v", what, frag, code, out)
		}
		code, _, out = e.hc.do("POST", "admin-secret", "/api/v1/policies/preview", "", map[string]any{"operation": "delete_host", "network_id": dhNet, "delete": map[string]any{"host_id": victim}})
		if code != http.StatusConflict || out["code"] != "host_in_use" {
			t.Fatalf("%s preview: want 409, got %d %v", what, code, out)
		}
		if _, errObj := e.mcpCall(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": victim}); errObj == nil || errObj["code"] != float64(-32009) {
			t.Fatalf("%s MCP: want -32009, got %v", what, errObj)
		}
	}
	code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/policies", "", map[string]any{"network_id": dhNet,
		"rule": map[string]any{"scope_type": "host", "scope_id": victim, "action": "allow", "match_type": "exact_domain", "pattern": "ok.example.org"}})
	if code != http.StatusCreated {
		t.Fatalf("host rule: %d %v", code, out)
	}
	ruleID, _ := out["rule_id"].(string)
	expectInUse("active rule", "1 active policy rule(s)")
	if code, _, out := e.hc.do("DELETE", "admin-secret", "/api/v1/policies/"+ruleID+"?network_id="+dhNet, "", nil); code != 200 {
		t.Fatalf("revoke rule: %d %v", code, out)
	}
	code, _, out = e.hc.do("POST", "admin-secret", "/api/v1/suppressions", "", map[string]any{"network_id": dhNet, "source": "suricata", "match_kind": "sid",
		"match_value": "900200", "scope_type": "host", "scope_id": victim, "target_type": "any", "reason": "noise"})
	if code != http.StatusCreated {
		t.Fatalf("host suppression: %d %v", code, out)
	}
	supID := objID(t, out, "suppression")
	expectInUse("active suppression", "1 active signal suppression(s)")
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/suppressions/"+supID+"/revoke", "", map[string]any{"reason": "done"}); code != 200 {
		t.Fatalf("revoke suppression: %d %v", code, out)
	}
	code, _, out = e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", map[string]any{"network_id": dhNet, "scope_type": "host", "scope_id": victim,
		"proto": "udp", "dst_port_ranges": []string{"30300-30599"}, "reason": "p2p"})
	if code != http.StatusCreated {
		t.Fatalf("host exemption: %d %v", code, out)
	}
	exID := objID(t, out, "flow_exemption")
	expectInUse("active exemption", "1 active flow exemption(s)")
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions/"+exID+"/revoke", "", map[string]any{"reason": "done"}); code != 200 {
		t.Fatalf("revoke exemption: %d %v", code, out)
	}

	vh, err := st.GetHost(ctx, dhNet, victim)
	if err != nil {
		t.Fatal(err)
	}
	updated := vh.UpdatedAt.UTC().Format(time.RFC3339Nano)
	if code, _, out := e.hc.do("DELETE", "admin-secret", base+victim, "", map[string]any{"expected_updated_at": "2001-01-01T00:00:00Z"}); code != http.StatusConflict || out["code"] != "stale_host" {
		t.Fatalf("stale expected_updated_at: %d %v", code, out)
	}
	if code, _, out := e.hc.do("DELETE", "admin-secret", base+victim, "", map[string]any{"expected_state_version": 999999}); code != http.StatusConflict || out["code"] != "state_conflict" {
		t.Fatalf("stale expected_state_version: %d %v", code, out)
	}
	// Always two-step: even this unprotected host returns 428 (empty-body probe).
	code, out = doRaw(t, e.srv.URL+base+victim, "DELETE", "admin-secret", nil)
	if code != http.StatusPreconditionRequired || out["code"] != "confirmation_required" {
		t.Fatalf("delete probe: want 428, got %d %v", code, out)
	}
	pv, _ := out["preview"].(map[string]any)
	if pv["requires_confirmation"] != true || pv["confirmation_token"] == "" || pv["operation"] != "delete_host" {
		t.Fatalf("428 preview: %v", pv)
	}
	assertImpact(t, "428 preview", pv["delete_impact"], want)
	if want := countOwned(t, raw, victim); want["hosts"] != 1 {
		t.Fatal("428 must not delete anything")
	}

	// ---------------------------------------------------------------- preview_policy_diff token -> REST DELETE
	beforeRev, _ := st.GetLatestRevision(ctx, dhNet)
	code, _, pvOut := e.hc.do("POST", "admin-secret", "/api/v1/policies/preview", "", map[string]any{"operation": "delete_host", "network_id": dhNet,
		"delete": map[string]any{"host_id": victim, "expected_updated_at": updated}, "reason": "retire"})
	if code != 200 || pvOut["requires_confirmation"] != true || pvOut["policy_changed"] != true {
		t.Fatalf("REST preview delete_host: %d %v", code, pvOut)
	}
	assertImpact(t, "REST preview", pvOut["delete_impact"], want)
	tok, _ := pvOut["confirmation_token"].(string)
	body := map[string]any{"expected_updated_at": updated, "reason": "retire", "confirmation_token": tok}
	code, hdr, res := e.hc.do("DELETE", "admin-secret", base+victim, "idem-del-1", body)
	if code != 200 || res["host_id"] != victim || res["operation"] != "delete_host" || res["policy_changed"] != true {
		t.Fatalf("confirmed delete: %d %v", code, res)
	}
	if hdr.Get("Idempotent-Replayed") != "" {
		t.Fatal("first delete must not be a replay")
	}
	stats, _ := res["delete"].(map[string]any)
	for k, wk := range map[string]string{"bindings_deleted": "total_bindings", "mac_aliases_deleted": "mac_aliases", "cidr_bindings_deleted": "cidr_bindings",
		"baselines_deleted": "baselines", "reviews_deleted": "total_reviews", "flows_deleted": "flows", "dns_observations_deleted": "dns_observations",
		"external_signals_deleted": "external_signals", "merge_tombstones_deleted": "merge_tombstones"} {
		if v, _ := stats[k].(float64); int64(v) != want[wk] {
			t.Fatalf("delete stats %s = %v, want %d (%v)", k, stats[k], want[wk], stats)
		}
	}
	if stats["host_deleted"] != true {
		t.Fatalf("host_deleted: %v", stats)
	}
	// Idempotent replay (host already gone): the cached result.
	code, hdr, replay := e.hc.do("DELETE", "admin-secret", base+victim, "idem-del-1", body)
	if code != 200 || hdr.Get("Idempotent-Replayed") != "true" || replay["replayed"] != true || replay["audit_id"] != res["audit_id"] {
		t.Fatalf("idempotent replay: %d %v %v", code, hdr, replay)
	}
	// The token is single use.
	if code, _, out := e.hc.do("DELETE", "admin-secret", base+victim, "", body); code != http.StatusNotFound {
		t.Fatalf("delete after delete: %d %v", code, out)
	}

	// ---------------------------------------------------------------- every owned row is gone; others untouched
	after := countOwned(t, raw, victim)
	for k, v := range after {
		if v != 0 {
			t.Fatalf("after delete %s = %d (%v)", k, v, after)
		}
	}
	for _, id := range revIDs {
		if n := raw.count(t, `SELECT COUNT(*) FROM agent_assessments WHERE review_item_id = ?`, id); n != 0 {
			t.Fatalf("assessments of deleted review %s survived", id)
		}
	}
	if keepAfter := countOwned(t, raw, "ws-1"); fmt.Sprint(keepAfter) != fmt.Sprint(keepBefore) {
		t.Fatalf("unrelated host rows changed: %v -> %v", keepBefore, keepAfter)
	}
	if raw.driver == "sqlite" {
		if rows := raw.query(t, `PRAGMA foreign_key_check`); len(rows) != 0 {
			t.Fatalf("PRAGMA foreign_key_check after DeleteHost: %v", rows)
		}
	}
	audit := raw.query(t, `SELECT CAST(old_value_json AS TEXT), CAST(new_value_json AS TEXT), reason, revision FROM policy_audit_log WHERE network_id = ? AND action = 'delete_host' AND target_ref = ?`, dhNet, "host:"+victim)
	if len(audit) != 1 {
		t.Fatalf("delete_host audit rows: %v", audit)
	}
	var old map[string]any
	if err := json.Unmarshal([]byte(audit[0][0]), &old); err != nil {
		t.Fatalf("audit old_value %q: %v", audit[0][0], err)
	}
	oh, _ := old["host"].(map[string]any)
	if oh["id"] != victim || old["impact"] == nil || old["deleted"] == nil || strings.TrimSpace(audit[0][1]) != "null" || audit[0][2] != "retire" {
		t.Fatalf("audit row: old=%v new=%q reason=%q", old, audit[0][1], audit[0][2])
	}
	assertImpact(t, "audit impact", old["impact"], want)
	afterRev, err := st.GetLatestRevision(ctx, dhNet)
	if err != nil || (beforeRev != nil && afterRev.Revision <= beforeRev.Revision) || afterRev.StateVersion <= beforeRev.StateVersion {
		t.Fatalf("delete must publish a new signed revision: before %+v after %+v (%v)", beforeRev, afterRev, err)
	}
	if strings.Contains(afterRev.PayloadJSON, `"`+victim+`"`) || !strings.Contains(beforeRev.PayloadJSON, `"`+victim+`"`) {
		t.Fatal("signed revision must drop the deleted host")
	}
	if got := fmt.Sprint(audit[0][3]); got != fmt.Sprint(afterRev.Revision) {
		t.Fatalf("audit revision %s, want %d", got, afterRev.Revision)
	}

	// ---------------------------------------------------------------- MCP: -32010 message token, preview_policy_diff, strict args
	b65, b66 := "mac-02005e000065", "mac-02005e000066"
	if _, errObj := e.mcpCall(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": nil}); errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("null arg: %v", errObj)
	}
	if _, errObj := e.mcpCall(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": b65, "force": true}); errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("unknown arg: %v", errObj)
	}
	if _, errObj := e.mcpCall(t, "reader-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": b65}); errObj == nil || errObj["code"] != float64(-32003) {
		t.Fatalf("reader MCP delete: %v", errObj)
	}
	_, errObj := e.mcpCall(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": b65, "reason": "mcp retire"})
	if msg, _ := errObj["message"].(string); !strings.Contains(msg, "delete_impact=open_bindings:1,total_bindings:1") || !strings.Contains(msg, "irreversible delete_host") {
		t.Fatalf("-32010 message must carry the delete impact: %v", errObj)
	}
	mres := e.mcpConfirm(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": b65, "reason": "mcp retire"})
	if mres["host_id"] != b65 || countOwned(t, raw, b65)["hosts"] != 0 {
		t.Fatalf("MCP delete_host: %v", mres)
	}
	pvm, errObj := e.mcpCall(t, "reader-secret", "preview_policy_diff", map[string]any{"operation": "delete_host", "network_id": dhNet,
		"delete": map[string]any{"host_id": b66}, "reason": "mcp preview"})
	if errObj != nil || pvm["requires_confirmation"] != true {
		t.Fatalf("MCP preview delete_host: %v %v", pvm, errObj)
	}
	assertImpact(t, "MCP preview", pvm["delete_impact"], countOwned(t, raw, b66))
	// The token is bound to the principal: the reader's token is refused for the admin.
	if _, errObj := e.mcpCall(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": b66, "reason": "mcp preview", "confirmation_token": pvm["confirmation_token"]}); errObj == nil || errObj["code"] != float64(-32009) {
		t.Fatalf("foreign-principal token: %v", errObj)
	}
	pvm, errObj = e.mcpCall(t, "admin-secret", "preview_policy_diff", map[string]any{"operation": "delete_host", "network_id": dhNet,
		"delete": map[string]any{"host_id": b66}, "reason": "mcp preview"})
	if errObj != nil {
		t.Fatal(errObj)
	}
	mres, errObj = e.mcpCall(t, "admin-secret", "delete_host", map[string]any{"network_id": dhNet, "host_id": b66, "reason": "mcp preview", "confirmation_token": pvm["confirmation_token"]})
	if errObj != nil || mres["host_id"] != b66 || countOwned(t, raw, b66)["hosts"] != 0 {
		t.Fatalf("delete_host with preview_policy_diff token: %v %v", mres, errObj)
	}

	// ---------------------------------------------------------------- deleting a static_hosts-seeded host, then re-observing its MAC
	e.confirm2(t, "DELETE", "admin-secret", base+"lap-1", map[string]any{"reason": "retired laptop"}, http.StatusOK)
	if n := countOwned(t, raw, "lap-1")["hosts"]; n != 0 {
		t.Fatal("lap-1 not deleted")
	}
	t2 := clock.Add(time.Minute)
	e.send(t, bindingEv(t2, "192.0.2.71", lapMAC, "", false), e.flowAt("lap-flow", "192.0.2.71", "203.0.113.71", t2))
	if h, err := st.ResolveHostAt(ctx, dhNet, "192.0.2.71", t2); err != nil || h.ID != "mac-02005e000070" {
		t.Fatalf("re-observed MAC of a deleted static host: %v %v", h, err)
	}

	// ---------------------------------------------------------------- buffered DNS-grace flow of a deleted host
	g := newDynHostsEnv(t, st, etherDeleteConfig(30), clock)
	g.seq = 2000
	now := time.Now().UTC()
	g.send(t, bindingEv(now, "192.0.2.80", "02:00:5e:00:00:80", "", false), g.flowAt("grace-flow", "192.0.2.80", "203.0.113.80", now))
	gh := "mac-02005e000080"
	if c := countOwned(t, raw, gh); c["flows"] != 1 || c["baselines"] != 0 {
		t.Fatalf("raw-IP flow must be buffered for late DNS: %v", c)
	}
	g.confirm2(t, "DELETE", "admin-secret", base+gh, map[string]any{"reason": "gone"}, http.StatusOK)
	if err := g.cor.ReconcilePending(ctx, now.Add(time.Hour)); err != nil {
		t.Fatalf("reconcile after deleting the buffered flow's host: %v", err)
	}
	if c := countOwned(t, raw, gh); c["hosts"] != 0 || c["baselines"] != 0 || c["total_reviews"] != 0 || c["flows"] != 0 {
		t.Fatalf("buffered flow resurrected rows for a deleted host: %v", c)
	}
	if g.cor.PendingDropped() != 0 {
		t.Fatalf("pending flow should be finalized (dropped silently), not failed: %d", g.cor.PendingDropped())
	}
	_ = authz.CapModeAdmin
}
