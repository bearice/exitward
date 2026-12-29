package integration_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
	"github.com/bearice/exitward/internal/suppression"
)

// ---------------------------------------------------------------- pure matching

func TestSuppressionDomainLabelBoundary(t *testing.T) {
	cases := []struct {
		name, suffix string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"a.example.com", "example.com", true},
		{"deep.a.example.com", "example.com", true},
		{"evil-example.com", "example.com", false},
		{"myexample.com", "example.com", false},
		{"badexample.com", "example.com", false},
		{"example.com.evil.test", "example.com", false},
		{"", "example.com", false},
		{"example.com", "", false},
	}
	for _, c := range cases {
		if got := suppression.DomainSuffixMatch(c.name, c.suffix); got != c.want {
			t.Errorf("DomainSuffixMatch(%q, %q) = %v, want %v", c.name, c.suffix, got, c.want)
		}
	}

	host := &store.HostRecord{ID: "ws-1", NetworkID: "net-p", Role: "workstation"}
	sup := store.SignalSuppressionRecord{ID: "s1", NetworkID: "net-p", Source: "suricata", MatchKind: "sid", MatchValue: "2013028",
		ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_suffix", TargetValue: "example.com"}
	base := suppression.Candidate{Source: "Suricata", SID: 2013028, HasSID: true, NetworkID: "net-p", Host: host}
	for dom, want := range map[string]bool{"example.com": true, "a.example.com": true, "evil-example.com": false, "myexample.com": false} {
		c := base
		c.Domain = dom
		if got := suppression.Matches(sup, c); got != want {
			t.Errorf("Matches(domain_suffix example.com, %q) = %v, want %v", dom, got, want)
		}
	}
	// Exact SID only (no prefix/substring matching), exact host, proto/port filters.
	c := base
	c.Domain, c.SID = "a.example.com", 20130280
	if suppression.Matches(sup, c) {
		t.Error("SID 20130280 must not match suppression for SID 2013028")
	}
	c = base
	c.Domain, c.Host = "a.example.com", &store.HostRecord{ID: "ws-2", Role: "workstation"}
	if suppression.Matches(sup, c) {
		t.Error("host-scoped suppression matched a different host")
	}
	sup.L4Proto, sup.DstPort = "tcp", 443
	c = base
	c.Domain, c.L4Proto, c.DstPort = "a.example.com", "udp", 443
	if suppression.Matches(sup, c) {
		t.Error("l4_proto filter ignored")
	}
	c.L4Proto, c.DstPort = "TCP", 8443
	if suppression.Matches(sup, c) {
		t.Error("dst_port filter ignored")
	}
	c.DstPort = 443
	if !suppression.Matches(sup, c) {
		t.Error("proto/port filtered suppression should match tcp/443")
	}
	// Scenario matching is exact (no regex, no substring).
	scen := store.SignalSuppressionRecord{NetworkID: "net-p", Source: "crowdsec", MatchKind: "scenario_exact", MatchValue: "crowdsecurity/http-probing",
		ScopeType: "network", ScopeID: "net-p", TargetType: "any"}
	if !suppression.Matches(scen, suppression.Candidate{Source: "crowdsec", Scenario: "crowdsecurity/http-probing", NetworkID: "net-p"}) {
		t.Error("exact scenario should match")
	}
	if suppression.Matches(scen, suppression.Candidate{Source: "crowdsec", Scenario: "crowdsecurity/http-probing-v2", NetworkID: "net-p"}) {
		t.Error("scenario_exact must not prefix-match")
	}

	// host == nil (signal not attributable to a host): host/role scopes never
	// match, network scope still does.
	nilHost := suppression.Candidate{Source: "suricata", SID: 2013028, HasSID: true, NetworkID: "net-p", Domain: "a.example.com"}
	for _, tc := range []struct {
		scopeType, scopeID string
		want               bool
	}{{"host", "ws-1", false}, {"role", "workstation", false}, {"network", "net-p", true}} {
		r := store.SignalSuppressionRecord{NetworkID: "net-p", Source: "suricata", MatchKind: "sid", MatchValue: "2013028",
			ScopeType: tc.scopeType, ScopeID: tc.scopeID, TargetType: "domain_suffix", TargetValue: "example.com"}
		if got := suppression.Matches(r, nilHost); got != tc.want {
			t.Errorf("nil-host candidate with %s scope: got %v, want %v", tc.scopeType, got, tc.want)
		}
	}
	// Role scope matches by host.Role at runtime.
	roleSup := store.SignalSuppressionRecord{NetworkID: "net-p", Source: "suricata", MatchKind: "sid", MatchValue: "2013028",
		ScopeType: "role", ScopeID: "workstation", TargetType: "any"}
	if !suppression.Matches(roleSup, base) {
		t.Error("role scope should match a host with that role")
	}
	c = base
	c.Host = &store.HostRecord{ID: "srv-1", Role: "server"}
	if suppression.Matches(roleSup, c) {
		t.Error("role scope matched a host with a different role")
	}

	// Validation rejects wildcards, non-positive SIDs, and IPs posing as domains.
	bad := []suppression.Spec{
		{Source: "suricata", MatchKind: "sid", MatchValue: "abc", ScopeType: "host", ScopeID: "ws-1", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "0", ScopeType: "host", ScopeID: "ws-1", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_exact", TargetValue: "*.example.com"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_exact", TargetValue: "203.0.113.42"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "any", TargetValue: "example.com"},
		{Source: "suricata", MatchKind: "regex", MatchValue: ".*", ScopeType: "host", ScopeID: "ws-1", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "network", ScopeID: "net-other", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_suffix", TargetValue: "com"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_suffix", TargetValue: "*.com"},
	}
	for i, sp := range bad {
		if err := suppression.Normalize(&sp, "net-p"); !errors.Is(err, suppression.ErrInvalid) {
			t.Errorf("bad spec %d accepted: %+v", i, sp)
		}
	}
	good := suppression.Spec{Source: " Suricata ", MatchKind: "SID", MatchValue: "SID:2013028", ScopeType: "host", ScopeID: "ws-1",
		TargetType: "domain_suffix", TargetValue: "*.Example.COM.", L4Proto: "any"}
	if err := suppression.Normalize(&good, "net-p"); err != nil || good.MatchValue != "2013028" || good.TargetValue != "example.com" || good.Source != "suricata" || good.L4Proto != "" {
		t.Fatalf("normalize: %v %+v", err, good)
	}
}

// ---------------------------------------------------------------- migration 0001 -> 0005

func TestSignalSuppressionMigrationUpgrade(t *testing.T) {
	ctx := context.Background()
	legacyInsert := `INSERT INTO external_signals (id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at)
		VALUES ('legacy-1', 'gw-1', 's1', 'r1', 'ev-legacy', 'net-1', 'h-1', 'suricata', 'ids_alert', '', '203.0.113.10', 'legacy.example.com', 'dns', 'high', 'SID:100 Legacy', '{}', `
	verify := func(t *testing.T, st store.Store) {
		t.Helper()
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("Migrate 0004 -> 0005: %v", err)
		}
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("idempotent re-migrate: %v", err)
		}
		sigs, err := st.ListExternalSignalsForHost(ctx, "net-1", "h-1", 10, false)
		if err != nil || len(sigs) != 1 || sigs[0].SuppressedBy != "" || sigs[0].Domain != "legacy.example.com" {
			t.Fatalf("legacy signal after upgrade: %+v err=%v", sigs, err)
		}
		now := time.Now().UTC()
		rec := store.SignalSuppressionRecord{ID: store.NewID(), NetworkID: "net-1", Source: "suricata", MatchKind: "sid", MatchValue: "100",
			ScopeType: "host", ScopeID: "h-1", TargetType: "any", Reason: "upgrade check", CreatedBy: "test", CreatedAt: now}
		if err := st.CreateSignalSuppression(ctx, rec); err != nil {
			t.Fatalf("create suppression post-upgrade: %v", err)
		}
		if err := st.RecordSignalSuppressionHit(ctx, rec.ID, now); err != nil {
			t.Fatal(err)
		}
		got, err := st.GetSignalSuppression(ctx, "net-1", rec.ID)
		if err != nil || got.HitCount != 1 || got.LastHitAt == nil || got.RevokedAt != nil {
			t.Fatalf("get suppression: %+v err=%v", got, err)
		}
	}

	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "upgrade.db")
		raw, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql", "0004_signal_domain.sql"} {
			body, err := store.MigrationsFS.ReadFile("migrations/sqlite/" + name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(string(body)); err != nil {
				t.Fatalf("apply %s: %v", name, err)
			}
			if _, err := raw.Exec(`INSERT INTO schema_migrations VALUES (?, ?, ?)`, name, store.SHA256Hex(body), store.FormatTime(time.Now())); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := raw.Exec(legacyInsert+`?)`, store.FormatTime(time.Now())); err != nil {
			t.Fatalf("legacy insert: %v", err)
		}
		_ = raw.Close()
		st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: path, SQLiteSyncMode: "FULL", MaxOpenConns: 4})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		verify(t, st)
	})

	t.Run("postgres", func(t *testing.T) {
		pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
		if pgDSN == "" {
			t.Skip("EXITWARD_TEST_PG_DSN not set")
		}
		schema := "exitward_mig_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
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
		if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL)`); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql", "0004_signal_domain.sql"} {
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
		if _, err := conn.Exec(ctx, legacyInsert+`$1)`, time.Now().UTC()); err != nil {
			t.Fatalf("legacy insert: %v", err)
		}
		_ = conn.Close(ctx)
		st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		verify(t, st)
	})
}

// ---------------------------------------------------------------- end-to-end gate

func TestSignalSuppressionGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runSignalSuppressionGate(t, st) })
	}
}

type supHTTP struct {
	t   *testing.T
	url string
}

func (h supHTTP) do(method, token, path, idem string, body any) (int, http.Header, map[string]any) {
	h.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, h.url+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, resp.Header, out
}

func runSignalSuppressionGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := phase2Config()
	cfg.StaticHosts = append(cfg.StaticHosts, config.StaticHostConfig{ID: "ws-2", NetworkID: "net-p", DisplayName: "Workstation 2",
		Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.23"}})
	cfg.APITokens = append(cfg.APITokens, config.APITokenConfig{ID: "tok-triage", Principal: "triager", Token: "triage-secret",
		NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "triage"}})
	cfg.Triage.IgnoreAlertSIDs = []int{2100498}
	// A protected host with a non-default role: role-scoped suppressions for
	// "workstation" must require confirmation because of indirect impact.
	cfg.StaticHosts = append(cfg.StaticHosts, config.StaticHostConfig{ID: "ws-3", NetworkID: "net-p", DisplayName: "Protected Workstation",
		Role: "workstation", Mode: "warn", Protected: true, AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.24"}})
	// A second network for cross-network isolation checks (tokens are scoped to net-p).
	cfg.Networks = append(cfg.Networks, config.NetworkConfig{ID: "net-q", Name: "Other Segment", LocalCIDRs: []string{"2001:db8:2::/64"}})
	cfg.StaticHosts = append(cfg.StaticHosts, config.StaticHostConfig{ID: "q-1", NetworkID: "net-q", DisplayName: "Other Host",
		Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"2001:db8:2::10"}})
	cfg.Agents = append(cfg.Agents, config.AgentCredConfig{ID: "gw-q", NetworkID: "net-q", Name: "GW Q", Role: "ingest_only", Token: "agent-q-secret"})
	auth, err := authz.NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	signer, err := policy.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	svc := policy.NewService(st, signer, cfg.Policy)
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	apiSrv := api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc)
	srv := httptest.NewServer(apiSrv.Handler())
	defer srv.Close()
	hc := supHTTP{t: t, url: srv.URL}

	// Seed one real policy revision so "zero revision bumps" is meaningful.
	adminP, _ := auth.AuthenticateAPI("admin-secret", time.Now().UTC())
	if _, err := svc.Apply(ctx, adminP, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
		Rule: hostRule("ws-1", "deny", "known-bad.example.org", 443), Reason: "seed"}); err != nil {
		t.Fatal(err)
	}
	type policyState struct {
		rules    int
		revision int64
		sv       int64
	}
	snapshot := func() policyState {
		t.Helper()
		rules, err := st.ListPolicyRules(ctx, []string{"net-p"}, "", "")
		if err != nil {
			t.Fatal(err)
		}
		var rev int64
		if r, err := st.GetLatestRevision(ctx, "net-p"); err == nil {
			rev = r.Revision
		}
		sv, _ := st.GetNetworkStateVersion(ctx, "net-p")
		return policyState{rules: len(rules), revision: rev, sv: sv}
	}
	before := snapshot()

	agent := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
	now := time.Now().UTC().Truncate(time.Second)
	seq := int64(0)
	send := func(events ...protocol.TelemetryEvent) {
		t.Helper()
		seq++
		hash, err := protocol.ComputeEventsHash(events)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-sup",
			BatchSeq: seq, PayloadSHA256: hash, SentAt: now, Events: events}); err != nil {
			t.Fatalf("ProcessBatch seq=%d: %v", seq, err)
		}
	}
	sig := func(id, srcIP, dom string, sid int, dstIP string) protocol.TelemetryEvent {
		return protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: id, SensorInstanceID: "suricata-p", SensorRunID: "run-1",
			ObservedAt: now, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: srcIP, DstIP: dstIP, DstPort: 443,
				L4Proto: "tcp", Indicator: dstIP, Domain: dom, DomainSource: "tls_sni", Severity: "high",
				SignatureOrScenario: "SID:" + strconv.Itoa(sid) + " ET POLICY test", Category: "Policy"}}
	}
	reviews := func(host, target string) []store.ReviewItemRecord {
		t.Helper()
		items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-p"}, HostID: host, Target: target, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	supBody := func(scopeType, scopeID, targetType, targetValue string, sid int, extra map[string]any) map[string]any {
		b := map[string]any{"network_id": "net-p", "source": "suricata", "match_kind": "sid", "match_value": strconv.Itoa(sid),
			"scope_type": scopeType, "scope_id": scopeID, "target_type": targetType, "target_value": targetValue, "reason": "known benign"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	supID := func(res map[string]any) string {
		t.Helper()
		s, _ := res["suppression"].(map[string]any)
		id, _ := s["id"].(string)
		if id == "" {
			t.Fatalf("no suppression id in %v", res)
		}
		return id
	}

	// --- RBAC: reader forbidden; triage narrow host scopes only; admin any scope.
	if code, _, body := hc.do("POST", "reader-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_exact", "tracker.example.com", 2013028, nil)); code != http.StatusForbidden {
		t.Fatalf("reader create: want 403, got %d %v", code, body)
	}
	code, _, res := hc.do("POST", "triage-secret", "/api/v1/suppressions", "idem-exact", supBody("host", "ws-1", "domain_exact", "Tracker.Example.COM", 2013028, map[string]any{"ttl_sec": 86400}))
	if code != http.StatusCreated {
		t.Fatalf("triage host+domain_exact: %d %v", code, res)
	}
	exactID := supID(res)
	if res["policy_changed"] != false {
		t.Fatalf("suppression reported policy change: %v", res)
	}
	code, hdr, replay := hc.do("POST", "triage-secret", "/api/v1/suppressions", "idem-exact", supBody("host", "ws-1", "domain_exact", "Tracker.Example.COM", 2013028, map[string]any{"ttl_sec": 86400}))
	if code != http.StatusOK || hdr.Get("Idempotent-Replayed") != "true" || supID(replay) != exactID {
		t.Fatalf("idempotent replay: %d %v %v", code, hdr, replay)
	}
	code, _, res = hc.do("POST", "triage-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_suffix", "example.net", 2013028, nil))
	if code != http.StatusCreated {
		t.Fatalf("triage host+domain_suffix: %d %v", code, res)
	}
	suffixID := supID(res)
	for name, body := range map[string]map[string]any{
		"network scope": supBody("network", "net-p", "domain_exact", "x.example.com", 2013028, nil),
		"role scope":    supBody("role", "workstation", "domain_exact", "x.example.com", 2013028, nil),
		"target any":    supBody("host", "ws-1", "any", "", 2013028, nil),
	} {
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", body); code != http.StatusForbidden {
			t.Fatalf("triage %s: want 403, got %d %v", name, code, out)
		}
	}
	for name, body := range map[string]map[string]any{
		"bad sid":        supBody("host", "ws-1", "domain_exact", "x.example.com", 0, map[string]any{"match_value": "abc"}),
		"missing reason": supBody("host", "ws-1", "domain_exact", "x.example.com", 2013028, map[string]any{"reason": ""}),
		"wildcard":       supBody("host", "ws-1", "domain_exact", "*.example.com", 2013028, nil),
	} {
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", body); code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d %v", name, code, out)
		}
	}
	// policy_admin: network scope + any target is protected -> 2-step confirmation.
	netBody := supBody("network", "net-p", "any", "", 2999999, nil)
	code, _, res = hc.do("POST", "admin-secret", "/api/v1/suppressions", "", netBody)
	if code != http.StatusPreconditionRequired || res["code"] != "confirmation_required" {
		t.Fatalf("admin network scope: want 428, got %d %v", code, res)
	}
	netBody["confirmation_token"] = res["preview"].(map[string]any)["confirmation_token"]
	code, _, res = hc.do("POST", "admin-secret", "/api/v1/suppressions", "", netBody)
	if code != http.StatusCreated {
		t.Fatalf("admin confirmed network scope: %d %v", code, res)
	}
	netID := supID(res)

	// Protected host: triage narrow suppression still needs confirmation; token is single-use.
	protBody := supBody("host", "srv-1", "domain_exact", "updates.example.com", 2013028, nil)
	code, _, res = hc.do("POST", "triage-secret", "/api/v1/suppressions", "", protBody)
	if code != http.StatusPreconditionRequired {
		t.Fatalf("protected host without token: want 428, got %d %v", code, res)
	}
	pv := res["preview"].(map[string]any)
	if ph, _ := pv["protected_hosts"].([]any); len(ph) != 1 || ph[0] != "srv-1" {
		t.Fatalf("protected preview subject: %v", pv)
	}
	protBody["confirmation_token"] = pv["confirmation_token"]
	if code, _, res = hc.do("POST", "triage-secret", "/api/v1/suppressions", "", protBody); code != http.StatusCreated {
		t.Fatalf("protected host confirmed: %d %v", code, res)
	}
	if code, _, res = hc.do("POST", "triage-secret", "/api/v1/suppressions", "", protBody); code != http.StatusConflict || res["code"] != "confirmation_reused" {
		t.Fatalf("confirmation token reuse: want 409 confirmation_reused, got %d %v", code, res)
	}
	if code, _, res = hc.do("POST", "admin-secret", "/api/v1/suppressions", "", protBody); code != http.StatusConflict || res["code"] != "confirmation_invalid" {
		t.Fatalf("confirmation token bound to principal: want 409 confirmation_invalid, got %d %v", code, res)
	}

	// --- Decoupling invariant: zero policy_rules, zero revisions, zero state_version bumps.
	if after := snapshot(); after != before {
		t.Fatalf("suppression writes touched egress policy: before %+v after %+v", before, after)
	}

	// --- Ingest: suppressed signals are persisted with suppressed_by and raise no review.
	batch := []protocol.TelemetryEvent{
		sig("e-exact", "192.0.2.21", "tracker.example.com", 2013028, "198.51.100.10"),
		sig("e-suffix", "192.0.2.21", "cdn.sub.example.net", 2013028, "198.51.100.11"),
		sig("e-boundary", "192.0.2.21", "badexample.net", 2013028, "198.51.100.12"),
		sig("e-otherdom", "192.0.2.21", "other.example.org", 2013028, "198.51.100.13"),
		sig("e-otherhost", "192.0.2.23", "tracker.example.com", 2013028, "198.51.100.10"),
		sig("e-config", "192.0.2.21", "gpl.example.com", 2100498, "198.51.100.14"),
		sig("e-network", "192.0.2.23", "anything.example.com", 2999999, "198.51.100.15"),
	}
	send(batch...)
	for _, c := range []struct {
		host, target string
		want         int
	}{
		{"ws-1", "tracker.example.com", 0},
		{"ws-1", "cdn.sub.example.net", 0},
		{"ws-1", "gpl.example.com", 0},
		{"ws-2", "anything.example.com", 0},
		{"ws-1", "badexample.net", 1},      // strict label boundary: example.net suffix does not cover badexample.net
		{"ws-1", "other.example.org", 1},   // same SID, different domain
		{"ws-2", "tracker.example.com", 1}, // same SID + domain, different host
	} {
		if got := len(reviews(c.host, c.target)); got != c.want {
			t.Fatalf("reviews(%s, %s) = %d, want %d", c.host, c.target, got, c.want)
		}
	}
	// Duplicate delivery of the same source events (new batch seq) must not inflate hit_count.
	send(batch[0], batch[1])
	for id, want := range map[string]int64{exactID: 1, suffixID: 1, netID: 1} {
		rec, err := st.GetSignalSuppression(ctx, "net-p", id)
		if err != nil {
			t.Fatal(err)
		}
		if rec.HitCount != want || rec.LastHitAt == nil {
			t.Fatalf("suppression %s hit_count=%d last_hit=%v, want %d", id, rec.HitCount, rec.LastHitAt, want)
		}
	}
	visible, err := st.ListExternalSignalsForHost(ctx, "net-p", "ws-1", 50, false)
	if err != nil {
		t.Fatal(err)
	}
	all, err := st.ListExternalSignalsForHost(ctx, "net-p", "ws-1", 50, true)
	if err != nil {
		t.Fatal(err)
	}
	suppressedBy := map[string]string{}
	for _, s := range all {
		suppressedBy[s.SourceEventID] = s.SuppressedBy
	}
	if suppressedBy["e-exact"] != exactID || suppressedBy["e-suffix"] != suffixID || suppressedBy["e-config"] != store.SuppressedByConfigSIDs ||
		suppressedBy["e-boundary"] != "" || suppressedBy["e-otherdom"] != "" {
		t.Fatalf("suppressed_by mapping: %v", suppressedBy)
	}
	if len(all) != 5 || len(visible) != 2 {
		t.Fatalf("ws-1 signals: all=%d visible=%d, want 5/2", len(all), len(visible))
	}
	for _, s := range visible {
		if s.SuppressedBy != "" {
			t.Fatalf("default listing leaked suppressed signal %+v", s)
		}
	}
	// HTTP signals endpoint mirrors the store semantics.
	_, _, out := hc.do("GET", "reader-secret", "/api/v1/hosts/net-p/ws-1/signals", "", nil)
	if n := len(out["signals"].([]any)); n != 2 {
		t.Fatalf("GET signals default: %d, want 2", n)
	}
	_, _, out = hc.do("GET", "reader-secret", "/api/v1/hosts/net-p/ws-1/signals?include_suppressed=true", "", nil)
	sigs := out["signals"].([]any)
	if len(sigs) != 5 {
		t.Fatalf("GET signals include_suppressed: %d, want 5", len(sigs))
	}
	foundBadge := false
	for _, s := range sigs {
		if s.(map[string]any)["suppressed_by"] == exactID {
			foundBadge = true
		}
	}
	if !foundBadge {
		t.Fatal("suppressed_by missing from signal JSON")
	}

	// --- dismiss_review_id: atomically dismiss the originating review with a note.
	boundary := reviews("ws-1", "badexample.net")[0]
	otherHost := reviews("ws-2", "tracker.example.com")[0]
	if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_exact", "badexample.net", 2013028,
		map[string]any{"dismiss_review_id": otherHost.ID})); code != http.StatusForbidden {
		t.Fatalf("triage dismissing another host's review: want 403, got %d %v", code, out)
	}
	code, _, res = hc.do("POST", "triage-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_exact", "badexample.net", 2013028,
		map[string]any{"dismiss_review_id": boundary.ID, "ttl_sec": 7 * 86400}))
	if code != http.StatusCreated || res["dismissed_review_id"] != boundary.ID || res["review_status"] != "suppressed" {
		t.Fatalf("create with dismiss: %d %v", code, res)
	}
	dismissID := supID(res)
	if r := reviews("ws-1", "badexample.net")[0]; r.Status != "suppressed" || !strings.Contains(r.ResolutionNote, dismissID) {
		t.Fatalf("dismissed review: %+v", r)
	}

	// --- Revocation: triage cannot revoke broad suppressions; revoking restores review creation.
	if code, _, out := hc.do("DELETE", "triage-secret", "/api/v1/suppressions/"+netID, "", map[string]any{"reason": "nope"}); code != http.StatusForbidden {
		t.Fatalf("triage revoke network suppression: want 403, got %d %v", code, out)
	}
	if code, _, out := hc.do("DELETE", "triage-secret", "/api/v1/suppressions/"+exactID, "", map[string]any{"reason": "false negative risk"}); code != http.StatusOK {
		t.Fatalf("triage revoke: %d %v", code, out)
	}
	if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions/"+exactID+"/revoke", "", map[string]any{"reason": "again"}); code != http.StatusNotFound {
		t.Fatalf("double revoke: want 404, got %d %v", code, out)
	}
	send(sig("e-after-revoke", "192.0.2.21", "tracker.example.com", 2013028, "198.51.100.10"))
	if got := len(reviews("ws-1", "tracker.example.com")); got != 1 {
		t.Fatalf("review after revoke: %d, want 1", got)
	}
	// Admin revokes the protected network suppression with confirmation (POST alias).
	code, _, res = hc.do("POST", "admin-secret", "/api/v1/suppressions/"+netID+"/revoke", "", map[string]any{"reason": "done"})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("protected revoke without token: want 428, got %d %v", code, res)
	}
	code, _, res = hc.do("POST", "admin-secret", "/api/v1/suppressions/"+netID+"/revoke", "", map[string]any{"reason": "done",
		"confirmation_token": res["preview"].(map[string]any)["confirmation_token"]})
	if code != http.StatusOK {
		t.Fatalf("protected revoke confirmed: %d %v", code, res)
	}

	// --- Expiry: an elapsed suppression no longer matches and the reaper audits it.
	svc.SetClock(func() time.Time { return time.Now().UTC().Add(-2 * time.Hour) })
	triP, _ := auth.AuthenticateAPI("triage-secret", time.Now().UTC())
	expRes, err := svc.CreateSuppression(ctx, triP, policy.SuppressionRequest{NetworkID: "net-p", Reason: "short lived",
		Suppression: &suppression.Spec{Source: "suricata", MatchKind: "sid", MatchValue: "2013028", ScopeType: "host", ScopeID: "ws-1",
			TargetType: "domain_exact", TargetValue: "expiring.example.com", TTLSec: 3600}})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return time.Now().UTC() })
	send(sig("e-expired", "192.0.2.21", "expiring.example.com", 2013028, "198.51.100.16"))
	if got := len(reviews("ws-1", "expiring.example.com")); got != 1 {
		t.Fatalf("review after expiry: %d, want 1", got)
	}
	if n, err := svc.ReapExpiredSuppressions(ctx); err != nil || n != 1 {
		t.Fatalf("reap expired suppressions: n=%d err=%v", n, err)
	}
	if rec, _ := st.GetSignalSuppression(ctx, "net-p", expRes.Suppression.ID); rec.RevokedAt == nil || rec.RevokedBy != "expiry-reaper" {
		t.Fatalf("expired suppression not reaped: %+v", rec)
	}

	// --- Listing: active only by default, include_inactive reveals revoked/expired.
	_, _, out = hc.do("GET", "reader-secret", "/api/v1/suppressions", "", nil)
	active := map[string]bool{}
	for _, s := range out["suppressions"].([]any) {
		active[s.(map[string]any)["id"].(string)] = true
	}
	if active[exactID] || active[netID] || active[expRes.Suppression.ID] || !active[suffixID] || !active[dismissID] {
		t.Fatalf("active listing: %v", active)
	}
	_, _, out = hc.do("GET", "reader-secret", "/api/v1/suppressions?include_inactive=true&host_id=ws-1", "", nil)
	inactive := map[string]bool{}
	for _, s := range out["suppressions"].([]any) {
		inactive[s.(map[string]any)["id"].(string)] = true
	}
	if !inactive[exactID] || !inactive[expRes.Suppression.ID] || inactive[netID] {
		t.Fatalf("include_inactive host listing: %v", inactive)
	}

	// --- Immutable audit entries for create / revoke / expire.
	logs, err := st.ListAuditLog(ctx, []string{"net-p"}, 200)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, l := range logs {
		actions[l.Action]++
		if strings.HasPrefix(l.Action, "create_signal_suppression") && l.Revision != before.revision {
			t.Fatalf("suppression audit references unexpected revision %d (want %d)", l.Revision, before.revision)
		}
	}
	if actions[policy.OpCreateSuppression] < 6 || actions[policy.OpRevokeSuppression] != 2 || actions["expire_signal_suppressions"] != 1 {
		t.Fatalf("audit actions: %v", actions)
	}

	// --- MCP: tool visibility by capability; read tokens cannot create.
	listTools := func(token string) map[string]bool {
		out := callMCPRaw(t, srv.URL+"/mcp", token, "tools/list", map[string]any{})
		names := map[string]bool{}
		for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
			names[tl.(map[string]any)["name"].(string)] = true
		}
		return names
	}
	for token, want := range map[string][3]bool{
		"reader-secret": {true, false, false},
		"triage-secret": {true, true, true},
		"admin-secret":  {true, true, true},
	} {
		names := listTools(token)
		got := [3]bool{names["list_signal_suppressions"], names["create_signal_suppression"], names["revoke_signal_suppression"]}
		if got != want {
			t.Fatalf("%s MCP tools list/create/revoke = %v, want %v", token, got, want)
		}
	}
	mcpCreate := map[string]any{"network_id": "net-p", "source": "suricata", "match_kind": "sid", "match_value": "2013030",
		"scope_type": "host", "scope_id": "ws-2", "target_type": "ip", "target_value": "198.51.100.20", "reason": "mcp triage"}
	if out := callMCPRaw(t, srv.URL+"/mcp", "reader-secret", "tools/call", map[string]any{"name": "create_signal_suppression", "arguments": mcpCreate}); out["error"] == nil ||
		out["error"].(map[string]any)["code"].(float64) != -32003 {
		t.Fatalf("reader MCP create: want -32003, got %v", out)
	}
	mcpBroad := map[string]any{}
	for k, v := range mcpCreate {
		mcpBroad[k] = v
	}
	mcpBroad["target_type"], mcpBroad["target_value"] = "any", ""
	if out := callMCPRaw(t, srv.URL+"/mcp", "triage-secret", "tools/call", map[string]any{"name": "create_signal_suppression", "arguments": mcpBroad}); out["error"] == nil {
		t.Fatalf("triage MCP broad create should fail: %v", out)
	}
	if txt := callMCPTool(t, srv.URL+"/mcp", "triage-secret", "create_signal_suppression", mcpCreate); !strings.Contains(txt, "198.51.100.20") {
		t.Fatalf("triage MCP create: %s", txt)
	}
	if txt := callMCPTool(t, srv.URL+"/mcp", "reader-secret", "list_signal_suppressions", map[string]any{"host_id": "ws-2"}); !strings.Contains(txt, "2013030") {
		t.Fatalf("MCP list: %s", txt)
	}
	send(sig("e-ip", "192.0.2.23", "", 2013030, "198.51.100.20"))
	if got := len(reviews("ws-2", "198.51.100.20")); got != 0 {
		t.Fatalf("ip-target suppression did not suppress raw-IP review: %d", got)
	}

	// --- Idempotency-Key digest conflicts on create and revoke.
	if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "idem-conflict", supBody("host", "ws-2", "domain_exact", "idem-a.example.org", 2013060, nil)); code != http.StatusCreated {
		t.Fatalf("idempotent create A: %d %v", code, out)
	} else {
		idemID := supID(out)
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "idem-conflict", supBody("host", "ws-2", "domain_exact", "idem-b.example.org", 2013060, nil)); code != http.StatusConflict || out["code"] != "idempotency_conflict" {
			t.Fatalf("create idempotency digest conflict: want 409 idempotency_conflict, got %d %v", code, out)
		}
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions/"+idemID+"/revoke", "idem-revoke", map[string]any{"reason": "first"}); code != http.StatusOK {
			t.Fatalf("idempotent revoke: %d %v", code, out)
		}
		if code, hdr, _ := hc.do("POST", "triage-secret", "/api/v1/suppressions/"+idemID+"/revoke", "idem-revoke", map[string]any{"reason": "first"}); code != http.StatusOK || hdr.Get("Idempotent-Replayed") != "true" {
			t.Fatalf("revoke replay: %d %v", code, hdr)
		}
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions/"+idemID+"/revoke", "idem-revoke", map[string]any{"reason": "different"}); code != http.StatusConflict || out["code"] != "idempotency_conflict" {
			t.Fatalf("revoke idempotency digest conflict: want 409 idempotency_conflict, got %d %v", code, out)
		}
	}

	// --- Cross-network isolation: net-p tokens cannot reach net-q reviews or suppressions.
	{
		agentQ := &authz.AgentPrincipal{AgentID: "gw-q", NetworkID: "net-q", Name: "GW Q", Role: "ingest_only"}
		ev := []protocol.TelemetryEvent{{Kind: protocol.EventKindExternalSignal, EventID: "q-sig-1", SensorInstanceID: "suricata-q", SensorRunID: "run-1",
			ObservedAt: now, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "2001:db8:2::10", DstIP: "203.0.113.50",
				DstPort: 443, L4Proto: "tcp", Indicator: "203.0.113.50", Domain: "q.example.org", Severity: "high", SignatureOrScenario: "SID:2013070 q"}}}
		hash, _ := protocol.ComputeEventsHash(ev)
		if _, err := cor.ProcessBatch(ctx, agentQ, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-q", BatchSeq: 1,
			PayloadSHA256: hash, SentAt: now, Events: ev}); err != nil {
			t.Fatal(err)
		}
		qReviews, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-q"}, Limit: 10})
		if err != nil || len(qReviews) != 1 {
			t.Fatalf("net-q review: %v %v", qReviews, err)
		}
		if code, _, out := hc.do("POST", "admin-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_exact", "x-net.example.org", 2013070,
			map[string]any{"dismiss_review_id": qReviews[0].ID})); code != http.StatusNotFound {
			t.Fatalf("cross-network dismiss_review_id: want 404, got %d %v", code, out)
		}
		if r, _ := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-q"}, Limit: 10}); r[0].Status == "suppressed" {
			t.Fatal("cross-network review was dismissed")
		}
		qSup := store.SignalSuppressionRecord{ID: store.NewID(), NetworkID: "net-q", Source: "suricata", MatchKind: "sid", MatchValue: "2013070",
			ScopeType: "host", ScopeID: "q-1", TargetType: "domain_exact", TargetValue: "q.example.org", Reason: "q", CreatedBy: "test", CreatedAt: time.Now().UTC()}
		if err := st.CreateSignalSuppression(ctx, qSup); err != nil {
			t.Fatal(err)
		}
		if code, _, out := hc.do("POST", "admin-secret", "/api/v1/suppressions/"+qSup.ID+"/revoke", "", map[string]any{"reason": "x"}); code != http.StatusNotFound {
			t.Fatalf("cross-network revoke (no network_id): want 404, got %d %v", code, out)
		}
		if code, _, out := hc.do("DELETE", "admin-secret", "/api/v1/suppressions/"+qSup.ID+"?network_id=net-q", "", nil); code != http.StatusForbidden {
			t.Fatalf("cross-network revoke (explicit network_id): want 403, got %d %v", code, out)
		}
		if code, _, out := hc.do("GET", "admin-secret", "/api/v1/suppressions?network_id=net-q", "", nil); code != http.StatusForbidden {
			t.Fatalf("cross-network list: want 403, got %d %v", code, out)
		}
		if rec, _ := st.GetSignalSuppression(ctx, "net-q", qSup.ID); rec.RevokedAt != nil {
			t.Fatal("cross-network suppression was revoked")
		}
		// Read-only tokens get 403 (not 404) before any store probe.
		if code, _, out := hc.do("POST", "reader-secret", "/api/v1/suppressions/"+qSup.ID+"/revoke", "", map[string]any{"reason": "x"}); code != http.StatusForbidden {
			t.Fatalf("reader revoke: want 403, got %d %v", code, out)
		}
	}

	// --- Role scopes: built-in protected role and a non-default role holding a
	// protected host both require confirmation; a role with no protected hosts does not.
	confirmCreate := func(token string, body map[string]any) string {
		t.Helper()
		code, _, res := hc.do("POST", token, "/api/v1/suppressions", "", body)
		if code != http.StatusPreconditionRequired || res["code"] != "confirmation_required" {
			t.Fatalf("role scope %v: want 428, got %d %v", body["scope_id"], code, res)
		}
		pv := res["preview"].(map[string]any)
		if ph, _ := pv["protected_hosts"].([]any); len(ph) != 1 || ph[0] != "role:"+body["scope_id"].(string) {
			t.Fatalf("role confirmation subject: %v", pv)
		}
		body["confirmation_token"] = pv["confirmation_token"]
		code, _, res = hc.do("POST", token, "/api/v1/suppressions", "", body)
		if code != http.StatusCreated {
			t.Fatalf("confirmed role scope: %d %v", code, res)
		}
		return supID(res)
	}
	serverRoleID := confirmCreate("admin-secret", supBody("role", "server", "domain_exact", "role-srv.example.org", 2013080, nil))
	wsRoleID := confirmCreate("admin-secret", supBody("role", "workstation", "domain_exact", "role-ws.example.org", 2013081, nil))
	if code, _, out := hc.do("POST", "admin-secret", "/api/v1/suppressions", "", supBody("role", "container", "domain_exact", "role-ct.example.org", 2013082, nil)); code != http.StatusCreated {
		t.Fatalf("role scope without protected hosts: want 201, got %d %v", code, out)
	}
	if code, _, out := hc.do("POST", "admin-secret", "/api/v1/suppressions/"+wsRoleID+"/revoke", "", map[string]any{"reason": "check"}); code != http.StatusPreconditionRequired {
		t.Fatalf("revoke non-default role with protected host: want 428, got %d %v", code, out)
	}
	send(
		sig("e-role-srv", "192.0.2.22", "role-srv.example.org", 2013080, "198.51.100.30"),   // srv-1 role server: suppressed
		sig("e-role-ws2", "192.0.2.23", "role-ws.example.org", 2013081, "198.51.100.31"),    // ws-2 role workstation: suppressed
		sig("e-role-srv-ws", "192.0.2.22", "role-ws.example.org", 2013081, "198.51.100.31"), // srv-1 not a workstation: review
	)
	if len(reviews("srv-1", "role-srv.example.org")) != 0 || len(reviews("ws-2", "role-ws.example.org")) != 0 || len(reviews("srv-1", "role-ws.example.org")) != 1 {
		t.Fatal("role-scoped runtime matching by host.Role failed")
	}
	for id, want := range map[string]int64{serverRoleID: 1, wsRoleID: 1} {
		if rec, _ := st.GetSignalSuppression(ctx, "net-p", id); rec.HitCount != want {
			t.Fatalf("role suppression %s hit_count=%d want %d", id, rec.HitCount, want)
		}
	}

	// --- Single-label TLD domain_suffix rejected at the API.
	if code, _, out := hc.do("POST", "admin-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_suffix", "com", 2013028, nil)); code != http.StatusBadRequest {
		t.Fatalf("single-label domain_suffix: want 400, got %d %v", code, out)
	}

	// --- Domain-valued indicators (no L7 domain) match domain_exact / domain_suffix.
	for _, b := range []map[string]any{
		supBody("host", "ws-1", "domain_exact", "ioc.example.org", 2013090, nil),
		supBody("host", "ws-1", "domain_suffix", "feed.example.org", 2013091, nil),
	} {
		if code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", b); code != http.StatusCreated {
			t.Fatalf("indicator suppression: %d %v", code, out)
		}
	}
	domInd := func(id, ind string, sid int) protocol.TelemetryEvent {
		ev := sig(id, "192.0.2.21", "", sid, "")
		ev.Signal.Indicator, ev.Signal.DomainSource = ind, ""
		return ev
	}
	send(domInd("e-ind-exact", "IOC.Example.org", 2013090), domInd("e-ind-suffix", "a.feed.example.org", 2013091), domInd("e-ind-other", "other-ioc.example.org", 2013090))
	if len(reviews("ws-1", "ioc.example.org")) != 0 || len(reviews("ws-1", "a.feed.example.org")) != 0 {
		t.Fatal("domain-valued indicator not suppressed")
	}
	if len(reviews("ws-1", "other-ioc.example.org")) != 1 {
		t.Fatal("unrelated domain-valued indicator should still raise a review")
	}

	// --- Non-ASCII reasons: the dismiss note is truncated on a UTF-8 rune boundary
	// (invalid UTF-8 would be rejected by PostgreSQL with SQLSTATE 22021).
	{
		other := reviews("ws-1", "other.example.org")[0]
		reason := strings.Repeat("é", 499) // 998 bytes; note prefix pushes the cut mid-rune
		code, _, out := hc.do("POST", "triage-secret", "/api/v1/suppressions", "", supBody("host", "ws-1", "domain_exact", "other.example.org", 2013028,
			map[string]any{"reason": reason, "dismiss_review_id": other.ID}))
		if code != http.StatusCreated {
			t.Fatalf("utf-8 reason create: %d %v", code, out)
		}
		r := reviews("ws-1", "other.example.org")[0]
		if r.Status != "suppressed" || len(r.ResolutionNote) > 1000 || !utf8.ValidString(r.ResolutionNote) || !strings.Contains(r.ResolutionNote, supID(out)) {
			t.Fatalf("utf-8 truncated note invalid: status=%s len=%d valid=%v", r.Status, len(r.ResolutionNote), utf8.ValidString(r.ResolutionNote))
		}
	}

	// Final decoupling check after every create/revoke/expire/dismiss path.
	if after := snapshot(); after != before {
		t.Fatalf("suppression lifecycle touched egress policy: before %+v after %+v", before, after)
	}
}

// countingStore counts ListActiveSignalSuppressions calls.
type countingStore struct {
	store.Store
	calls atomic.Int32
}

func (c *countingStore) ListActiveSignalSuppressions(ctx context.Context, networkID string, now time.Time) ([]store.SignalSuppressionRecord, error) {
	c.calls.Add(1)
	return c.Store.ListActiveSignalSuppressions(ctx, networkID, now)
}

// TestSignalSuppressionBatchQueryBudget proves an alert burst costs at most one
// active-suppression query per ingest batch, and a new batch sees new suppressions.
func TestSignalSuppressionBatchQueryBudget(t *testing.T) {
	for _, base := range openTestStores(t) {
		t.Run(base.Driver(), func(t *testing.T) {
			ctx := context.Background()
			st := &countingStore{Store: base}
			cfg := phase2Config()
			cor := correlator.New(st, cfg)
			if err := cor.SeedStaticInventory(ctx); err != nil {
				t.Fatal(err)
			}
			agent := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
			now := time.Now().UTC().Truncate(time.Second)
			burst := func(seq int64, prefix string) {
				t.Helper()
				var evs []protocol.TelemetryEvent
				for i := 0; i < 25; i++ {
					evs = append(evs, protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: prefix + strconv.Itoa(i), SensorInstanceID: "s", SensorRunID: "r",
						ObservedAt: now, Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.21", DstIP: "198.51.100.40",
							DstPort: 443, L4Proto: "tcp", Indicator: "198.51.100.40", Domain: "burst" + strconv.Itoa(i) + ".example.org", Severity: "high", SignatureOrScenario: "SID:2013100 burst"}})
				}
				hash, _ := protocol.ComputeEventsHash(evs)
				if _, err := cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-burst", BatchSeq: seq,
					PayloadSHA256: hash, SentAt: now, Events: evs}); err != nil {
					t.Fatal(err)
				}
			}
			burst(1, "b1-")
			if n := st.calls.Load(); n != 1 {
				t.Fatalf("batch 1: %d ListActiveSignalSuppressions calls, want 1", n)
			}
			// A suppression created between batches is seen by the next batch (no staleness).
			if err := base.CreateSignalSuppression(ctx, store.SignalSuppressionRecord{ID: store.NewID(), NetworkID: "net-p", Source: "suricata", MatchKind: "sid",
				MatchValue: "2013100", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_suffix", TargetValue: "example.org", Reason: "burst",
				CreatedBy: "test", CreatedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			burst(2, "b2-")
			if n := st.calls.Load(); n != 2 {
				t.Fatalf("after batch 2: %d calls, want 2", n)
			}
			sigs, err := base.ListExternalSignalsForHost(ctx, "net-p", "ws-1", 100, true)
			if err != nil {
				t.Fatal(err)
			}
			suppressed := 0
			for _, s := range sigs {
				if strings.HasPrefix(s.SourceEventID, "b2-") && s.SuppressedBy != "" {
					suppressed++
				}
			}
			if suppressed != 25 {
				t.Fatalf("batch 2 suppressed %d/25 signals", suppressed)
			}
		})
	}
}
