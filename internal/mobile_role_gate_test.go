package integration_test

// Issue #12 release gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN): host
// role "mobile" end to end — static_hosts seeding, update_host (REST + MCP),
// role-scoped signal_suppressions / flow_exemptions / policy_rules, and the
// non-critical risk semantics (mobile behaves like workstation unless
// protected). Also the v0.3.1 (0008) -> 0009_host_role_mobile upgrade on
// PostgreSQL (the SQLite upgrade is proven in internal/store/sqlite).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

func mobileConfig() *config.ServerConfig {
	cfg := dynConfig()
	cfg.StaticHosts = append(cfg.StaticHosts,
		config.StaticHostConfig{ID: "phone-1", NetworkID: "net-p", DisplayName: "Staff Phone", Role: "mobile", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.40"}},
		// A protected mobile device lives in net-q so net-p role:mobile scopes have no protected member.
		config.StaticHostConfig{ID: "phone-q", NetworkID: "net-q", DisplayName: "Exec Phone", Role: "mobile", Mode: "warn", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"2001:db8:2::40"}})
	return cfg
}

func newMobileEnv(t *testing.T, st store.Store) *dynEnv {
	t.Helper()
	cfg := mobileConfig()
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(context.Background()); err != nil {
		t.Fatal(err)
	}
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	svc := policy.NewService(st, signer, cfg.Policy)
	svc.SetTriageDefaults(cfg.Triage)
	e := &dynEnv{st: st, cfg: cfg, auth: auth, cor: cor, svc: svc, now: time.Now().UTC().Truncate(time.Second)}
	now := time.Now().UTC()
	e.clock.Store(&now)
	svc.SetClock(func() time.Time { return *e.clock.Load() })
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	e.srv = httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc).Handler())
	t.Cleanup(e.srv.Close)
	e.hc = supHTTP{t: t, url: e.srv.URL}
	return e
}

func TestMobileRoleGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runMobileRoleGate(t, st) })
	}
}

func runMobileRoleGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newMobileEnv(t, st)
	gwP := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
	gwQ := &authz.AgentPrincipal{AgentID: "gw-q", NetworkID: "net-q", Name: "GW Q", Role: "ingest_only"}
	sendAs := func(agent *authz.AgentPrincipal, events ...protocol.TelemetryEvent) {
		t.Helper()
		e.seq++
		hash, err := protocol.ComputeEventsHash(events)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-mobile",
			BatchSeq: e.seq, PayloadSHA256: hash, SentAt: e.now, Events: events}); err != nil {
			t.Fatalf("ProcessBatch seq=%d: %v", e.seq, err)
		}
	}
	reviewsIn := func(network, host, target string) []store.ReviewItemRecord {
		t.Helper()
		items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{network}, HostID: host, Target: target, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	sig := func(id, srcIP, dom string, sid int, dstIP string) protocol.TelemetryEvent {
		return protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: id, SensorInstanceID: "suricata-p", SensorRunID: "run-1",
			ObservedAt: e.now, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: srcIP, DstIP: dstIP, DstPort: 443,
				L4Proto: "tcp", Indicator: dstIP, Domain: dom, DomainSource: "tls_sni", Severity: "high",
				SignatureOrScenario: "SID:" + strconv.Itoa(sid) + " ET POLICY test", Category: "Policy"}}
	}

	// --- static_hosts seeding persists role mobile on both dialects.
	for _, k := range [][2]string{{"net-p", "phone-1"}, {"net-q", "phone-q"}} {
		h, err := st.GetHost(ctx, k[0], k[1])
		if err != nil || h.Role != "mobile" {
			t.Fatalf("static host %s/%s: %+v err=%v", k[0], k[1], h, err)
		}
	}

	// --- Risk semantics: mobile is a non-critical consumer endpoint (like
	// workstation); only protected=true escalates to critical.
	sendAs(gwP, e.flow("m-raw-phone", "192.0.2.40", "198.51.100.60", "udp", 40000, 30400))
	sendAs(gwP, e.flow("m-raw-ws", "192.0.2.21", "198.51.100.60", "udp", 40000, 30400))
	sendAs(gwP, e.flow("m-raw-srv", "192.0.2.22", "198.51.100.60", "udp", 40000, 30400))
	sendAs(gwQ, e.flow("m-raw-phoneq", "2001:db8:2::40", "198.51.100.60", "udp", 40000, 30400))
	risk := func(network, host string) int {
		t.Helper()
		items := reviewsIn(network, host, "198.51.100.60")
		if len(items) != 1 {
			t.Fatalf("raw_ip reviews for %s/%s: %d", network, host, len(items))
		}
		return items[0].RiskScore
	}
	phoneRisk, wsRisk, srvRisk, protRisk := risk("net-p", "phone-1"), risk("net-p", "ws-1"), risk("net-p", "srv-1"), risk("net-q", "phone-q")
	// (udp/30400: an ordinary port for a phone, so demoted to risk 60 by
	// triage.raw_ip_demote_ports, but not for a workstation.)
	if phoneRisk != 60 || wsRisk != 75 || wsRisk >= srvRisk || protRisk != srvRisk {
		t.Fatalf("raw_ip risk: mobile=%d workstation=%d server=%d protected-mobile=%d; want mobile(60)<workstation(75)<server==protected-mobile",
			phoneRisk, wsRisk, srvRisk, protRisk)
	}
	sendAs(gwP, sig("m-ids-phone", "192.0.2.40", "ids.example.org", 2019001, "198.51.100.61"))
	sendAs(gwP, sig("m-ids-ws", "192.0.2.21", "ids.example.org", 2019001, "198.51.100.61"))
	sendAs(gwQ, protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: "m-ids-phoneq", SensorInstanceID: "suricata-q", SensorRunID: "run-1",
		ObservedAt: e.now, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "2001:db8:2::40", DstIP: "198.51.100.61", DstPort: 443,
			L4Proto: "tcp", Indicator: "198.51.100.61", Domain: "ids.example.org", DomainSource: "tls_sni", Severity: "high",
			SignatureOrScenario: "SID:2019001 ET POLICY test", Category: "Policy"}})
	idsRisk := func(network, host string) int {
		t.Helper()
		items := reviewsIn(network, host, "ids.example.org")
		if len(items) != 1 {
			t.Fatalf("ids reviews for %s/%s: %d", network, host, len(items))
		}
		return items[0].RiskScore
	}
	// IDS alert risk is role-independent today; mobile must simply never exceed workstation.
	if p, w, q := idsRisk("net-p", "phone-1"), idsRisk("net-p", "ws-1"), idsRisk("net-q", "phone-q"); p != w || q < p {
		t.Fatalf("ids risk: mobile=%d workstation=%d protected-mobile=%d", p, w, q)
	}

	// --- update_host: REST profile + MCP re-role observed hosts to mobile.
	sendAs(gwP,
		bindingEv(e.now, "192.0.2.150", "02:00:5e:10:01:50", "pixel", false),
		bindingEv(e.now, "192.0.2.151", "02:00:5e:10:01:51", "ipad", false))
	for _, id := range []string{"mac-02005e100150", "mac-02005e100151"} {
		if h, err := st.GetHost(ctx, "net-p", id); err != nil || h.Role != "unknown" {
			t.Fatalf("observed host %s: %+v err=%v", id, h, err)
		}
	}
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts/net-p/mac-02005e100150/profile", "", map[string]any{"role": "phone"}); code != http.StatusBadRequest {
		t.Fatalf("unknown role via REST: want 400, got %d %v", code, out)
	}
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts/net-p/mac-02005e100150/profile", "", map[string]any{"display_name": "Pixel", "role": "mobile"}); code != http.StatusOK {
		t.Fatalf("role mobile via REST: %d %v", code, out)
	}
	if h, _ := st.GetHost(ctx, "net-p", "mac-02005e100150"); h == nil || h.Role != "mobile" || h.DisplayName != "Pixel" || h.NameSource != "operator" {
		t.Fatalf("REST profile not applied: %+v", h)
	}
	tools := callMCPRaw(t, e.srv.URL+"/mcp", "admin-secret", "tools/list", map[string]any{})
	if !mcpRoleEnumHasMobile(t, tools, "update_host") {
		t.Fatal("MCP update_host role enum lacks mobile")
	}
	out := callMCPTool(t, e.srv.URL+"/mcp", "admin-secret", "update_host", map[string]any{
		"network_id": "net-p", "host_id": "mac-02005e100151", "display_name": "iPad", "role": "mobile", "reason": "mobile gate"})
	if !strings.Contains(out, "update_host") {
		t.Fatalf("MCP update_host result: %s", out)
	}
	if h, _ := st.GetHost(ctx, "net-p", "mac-02005e100151"); h == nil || h.Role != "mobile" || h.DisplayName != "iPad" {
		t.Fatalf("MCP profile not applied: %+v", h)
	}
	if logs, err := st.ListAuditLog(ctx, []string{"net-p"}, 200); err != nil {
		t.Fatal(err)
	} else {
		n := 0
		for _, l := range logs {
			if l.Action == policy.OpUpdateHost && strings.Contains(l.NewValueJSON, `"mobile"`) {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("update_host audit rows with role mobile: %d, want 2", n)
		}
	}

	// Role edits re-sign policy (role-scoped rules may now apply); measure
	// suppression/exemption isolation from here.
	policyBefore := e.policySnapshot(t)

	// --- signal_suppressions scope role:mobile. No protected mobile host in
	// net-p, so no two-step confirmation (unlike server/infra/iot).
	supBody := func(network, scopeID, target string, sid int) map[string]any {
		return map[string]any{"network_id": network, "source": "suricata", "match_kind": "sid", "match_value": strconv.Itoa(sid),
			"scope_type": "role", "scope_id": scopeID, "target_type": "domain_exact", "target_value": target, "reason": "mobile push"}
	}
	code, _, res := e.hc.do("POST", "admin-secret", "/api/v1/suppressions", "", supBody("net-p", "mobile", "push.example.net", 2019100))
	if code != http.StatusCreated {
		t.Fatalf("role:mobile suppression: want 201 without confirmation, got %d %v", code, res)
	}
	supRec, _ := res["suppression"].(map[string]any)
	if supRec["scope_type"] != "role" || supRec["scope_id"] != "mobile" {
		t.Fatalf("suppression record: %v", supRec)
	}
	if code, _, res := e.hc.do("POST", "admin-secret", "/api/v1/suppressions", "", supBody("net-p", "Mobile", "push2.example.net", 2019100)); code != http.StatusCreated {
		t.Fatalf("role scope ids are case-normalized: %d %v", code, res)
	}
	// The protected mobile host in net-q makes role:mobile there an indirect protected impact.
	if code, _, res := e.hc.do("POST", "admin-q-secret", "/api/v1/suppressions", "", supBody("net-q", "mobile", "push.example.net", 2019100)); code != http.StatusPreconditionRequired || res["code"] != "confirmation_required" {
		t.Fatalf("role:mobile with protected member: want 428, got %d %v", code, res)
	}
	sendAs(gwP,
		sig("m-sup-phone", "192.0.2.40", "push.example.net", 2019100, "198.51.100.62"),
		sig("m-sup-ipad", "192.0.2.151", "push.example.net", 2019100, "198.51.100.62"),
		sig("m-sup-ws", "192.0.2.21", "push.example.net", 2019100, "198.51.100.62"))
	if len(reviewsIn("net-p", "phone-1", "push.example.net")) != 0 || len(reviewsIn("net-p", "mac-02005e100151", "push.example.net")) != 0 {
		t.Fatal("role:mobile suppression did not apply to mobile hosts")
	}
	if len(reviewsIn("net-p", "ws-1", "push.example.net")) != 1 {
		t.Fatal("role:mobile suppression leaked to a workstation")
	}

	// --- flow_exemptions scope role:mobile.
	exBody := map[string]any{"network_id": "net-p", "scope_type": "role", "scope_id": "mobile", "proto": "udp",
		"dst_port_ranges": []string{"3478-3481"}, "reason": "WebRTC / FaceTime relay"}
	code, _, res = e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", exBody)
	if code != http.StatusCreated {
		t.Fatalf("role:mobile exemption: want 201 without confirmation, got %d %v", code, res)
	}
	sendAs(gwP,
		e.flow("m-ex-phone", "192.0.2.40", "198.51.100.63", "udp", 40000, 3478),
		e.flow("m-ex-ws", "192.0.2.21", "198.51.100.63", "udp", 40000, 3478))
	if len(reviewsIn("net-p", "phone-1", "198.51.100.63")) != 0 {
		t.Fatal("role:mobile exemption did not apply to the mobile host")
	}
	if len(reviewsIn("net-p", "ws-1", "198.51.100.63")) != 1 {
		t.Fatal("role:mobile exemption leaked to a workstation")
	}
	if code, _, res := e.hc.do("POST", "admin-q-secret", "/api/v1/exemptions", "", map[string]any{"network_id": "net-q", "scope_type": "role", "scope_id": "mobile",
		"proto": "udp", "dst_ports": []int{3478}, "reason": "x"}); code != http.StatusPreconditionRequired {
		t.Fatalf("role:mobile exemption with protected member: want 428, got %d %v", code, res)
	}
	// Suppressions and exemptions never touch egress policy.
	if after := e.policySnapshot(t); after != policyBefore {
		t.Fatalf("suppression/exemption writes touched policy: before %+v after %+v", policyBefore, after)
	}

	// --- policy_rules scope role:mobile (signed revision, scope matches only mobile hosts).
	adminP, _ := e.auth.AuthenticateAPI("admin-secret", time.Now().UTC())
	if _, err := e.svc.Apply(ctx, adminP, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
		Rule: &policy.RuleSpec{ScopeType: "role", ScopeID: "pirate", Action: "deny", MatchType: "exact_domain", Pattern: "x.example.org", L4Proto: "tcp", DstPort: 443}, Reason: "bad"}); err == nil {
		t.Fatal("unknown role policy scope accepted")
	}
	if _, err := e.svc.Apply(ctx, adminP, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
		Rule:   &policy.RuleSpec{ScopeType: "role", ScopeID: "mobile", Action: "deny", MatchType: "exact_domain", Pattern: "sideload.example.org", L4Proto: "tcp", DstPort: 443},
		Reason: "block sideload store on phones"}); err != nil {
		t.Fatalf("role:mobile policy rule: %v", err)
	}
	rules, err := st.ListActivePolicyRules(ctx, "net-p", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var mobileRule *store.PolicyRuleRecord
	for i := range rules {
		if rules[i].ScopeType == "role" && rules[i].ScopeID == "mobile" {
			mobileRule = &rules[i]
		}
	}
	if mobileRule == nil {
		t.Fatalf("role:mobile rule not active: %+v", rules)
	}
	if after := e.policySnapshot(t); after.revision <= policyBefore.revision || after.sv <= policyBefore.sv {
		t.Fatalf("role:mobile rule did not produce a new signed revision: before %+v after %+v", policyBefore, after)
	}
	er := eval.PolicyRule{ID: mobileRule.ID, NetworkID: mobileRule.NetworkID, ScopeType: mobileRule.ScopeType, ScopeID: mobileRule.ScopeID}
	for _, c := range []struct {
		host string
		want bool
	}{{"phone-1", true}, {"mac-02005e100150", true}, {"ws-1", false}, {"srv-1", false}} {
		h, err := st.GetHost(ctx, "net-p", c.host)
		if err != nil {
			t.Fatal(err)
		}
		if got := eval.RuleScopeApplies(er, eval.HostContext{ID: h.ID, NetworkID: h.NetworkID, Role: h.Role, Protected: h.Protected}); got != c.want {
			t.Fatalf("role:mobile rule applies to %s (role %s) = %v, want %v", c.host, h.Role, got, c.want)
		}
	}
	verdict := func(host string) string {
		t.Helper()
		raw := callMCPTool(t, e.srv.URL+"/mcp", "reader-secret", "explain_decision", map[string]any{
			"network_id": "net-p", "host_id": host, "target_type": "domain", "target": "sideload.example.org", "l4_proto": "tcp", "dst_port": 443})
		var env struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		var d struct {
			Decision eval.Decision `json:"decision"`
		}
		if err := json.Unmarshal([]byte(raw), &env); err != nil || len(env.Content) != 1 {
			t.Fatalf("explain_decision %s envelope: %v (%s)", host, err, raw)
		}
		if err := json.Unmarshal([]byte(env.Content[0].Text), &d); err != nil {
			t.Fatalf("explain_decision %s: %v (%s)", host, err, raw)
		}
		if d.Decision.Verdict == "deny" && (d.Decision.MatchedRuleID != mobileRule.ID || d.Decision.MatchedScope != "role") {
			t.Fatalf("explain_decision %s matched %+v, want rule %s", host, d.Decision, mobileRule.ID)
		}
		return d.Decision.Verdict
	}
	if p, w := verdict("phone-1"), verdict("ws-1"); p != "deny" || w == "deny" {
		t.Fatalf("explain_decision: phone-1=%q ws-1=%q", p, w)
	}
}

// mcpRoleEnumHasMobile reports whether tool's role property enum lists "mobile".
func mcpRoleEnumHasMobile(t *testing.T, list map[string]any, tool string) bool {
	t.Helper()
	res, _ := list["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	for _, raw := range tools {
		td, _ := raw.(map[string]any)
		if td["name"] != tool {
			continue
		}
		schema, _ := td["inputSchema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		role, _ := props["role"].(map[string]any)
		enum, _ := role["enum"].([]any)
		for _, v := range enum {
			if v == "mobile" {
				return true
			}
		}
		return false
	}
	t.Fatalf("tool %s not listed", tool)
	return false
}

// TestMobileRoleMigrationPostgres upgrades a populated v0.3.1 (0008) PostgreSQL
// schema to 0009: hosts columns, host_address_bindings and host_mac_aliases
// survive untouched, the role CHECK is replaced (even under a non-default
// name), and role mobile is accepted while unknown roles stay rejected.
func TestMobileRoleMigrationPostgres(t *testing.T) {
	pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	schema := "exitward_mig9_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	admin, err := pgx.Connect(ctx, pgDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), pgDSN); err == nil {
			_, _ = c.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
			_ = c.Close(context.Background())
		}
	})
	scoped := withPGSearchPath(pgDSN, schema)
	conn, err := pgx.Connect(ctx, scoped)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql", "0004_inventory.sql", "0004_signal_domain.sql",
		"0005_signal_suppressions.sql", "0006_external_decisions.sql", "0007_dynamic_triage.sql", "0008_host_context.sql"} {
		body, err := store.MigrationsFS.ReadFile("migrations/postgres/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations VALUES ($1, $2, $3)`, name, store.SHA256Hex(body), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate an operator-renamed constraint: 0009 must find it by column, not by name.
	if _, err := conn.Exec(ctx, `ALTER TABLE hosts RENAME CONSTRAINT hosts_role_check TO legacy_hosts_role_ck`); err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, s := range []string{
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, mode_locked, name_source, context_json, context_version, context_updated_at, context_updated_by)
		 VALUES ('srv-1', 'net-a', 'Server One', 'server', 'enforce_whitelist', TRUE, 'none', 'rack 4', $1, $1, TRUE, 'config', '{"summary":"db"}', 3, $1, 'api:alice')`,
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, mode_locked, name_source, context_json, context_version, context_updated_at, context_updated_by)
		 VALUES ('mac-02005e000001', 'net-a', 'pixel-phone', 'unknown', 'observe', FALSE, 'suggest_only', '', $1, $1, FALSE, 'dhcp', '{}', 0, NULL, '')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('b1', 'net-a', '192.0.2.10', 'srv-1', '', 'static_inventory', $1, NULL)`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('b2', 'net-a', '192.0.2.11', 'mac-02005e000001', '02:00:5e:00:00:01', 'observed', $1, NULL)`,
		`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ('net-a', '02:00:5e:00:00:02', 'mac-02005e000001', $1)`,
	} {
		if _, err := conn.Exec(ctx, s, ts); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE hosts SET role = 'mobile' WHERE id = 'srv-1'`); err == nil {
		t.Fatal("v0.3.1 schema unexpectedly accepted role mobile")
	}
	dump := func(q string) []string {
		t.Helper()
		rows, err := conn.Query(ctx, q)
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
		sort.Strings(out)
		return out
	}
	const (
		hostsQ    = `SELECT concat_ws('|', id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, mode_locked, name_source, context_json, context_version, COALESCE(context_updated_at::text, '-'), context_updated_by) FROM hosts`
		bindingsQ = `SELECT concat_ws('|', id, network_id, ip, host_id, mac, source, valid_from, COALESCE(valid_to::text, '-')) FROM host_address_bindings`
		aliasesQ  = `SELECT concat_ws('|', network_id, mac, host_id, created_at) FROM host_mac_aliases`
	)
	before := [3][]string{dump(hostsQ), dump(bindingsQ), dump(aliasesQ)}

	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0008 -> 0009: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	after := [3][]string{dump(hostsQ), dump(bindingsQ), dump(aliasesQ)}
	for i, name := range []string{"hosts", "host_address_bindings", "host_mac_aliases"} {
		if fmt.Sprint(before[i]) != fmt.Sprint(after[i]) || len(after[i]) == 0 {
			t.Fatalf("%s changed by 0009:\nbefore %v\nafter  %v", name, before[i], after[i])
		}
	}
	if got := dump(`SELECT conname::text FROM pg_constraint WHERE conrelid = 'hosts'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%role%'`); fmt.Sprint(got) != "[hosts_role_check]" {
		t.Fatalf("hosts role CHECK constraints after 0009: %v", got)
	}
	if _, err := conn.Exec(ctx, `UPDATE hosts SET role = 'mobile' WHERE id = 'mac-02005e000001'`); err != nil {
		t.Fatalf("role mobile rejected after 0009: %v", err)
	}
	if _, err := conn.Exec(ctx, `UPDATE hosts SET role = 'phone' WHERE id = 'srv-1'`); err == nil {
		t.Fatal("unknown role accepted after 0009")
	}
	h, err := st.GetHost(ctx, "net-a", "mac-02005e000001")
	if err != nil || h.Role != "mobile" || h.NameSource != "dhcp" {
		t.Fatalf("GetHost after 0009: %+v err=%v", h, err)
	}
}
