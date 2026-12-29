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
	"testing"
	"time"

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

	// Validation rejects wildcards, non-positive SIDs, and IPs posing as domains.
	bad := []suppression.Spec{
		{Source: "suricata", MatchKind: "sid", MatchValue: "abc", ScopeType: "host", ScopeID: "ws-1", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "0", ScopeType: "host", ScopeID: "ws-1", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_exact", TargetValue: "*.example.com"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "domain_exact", TargetValue: "203.0.113.42"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "host", ScopeID: "ws-1", TargetType: "any", TargetValue: "example.com"},
		{Source: "suricata", MatchKind: "regex", MatchValue: ".*", ScopeType: "host", ScopeID: "ws-1", TargetType: "any"},
		{Source: "suricata", MatchKind: "sid", MatchValue: "1", ScopeType: "network", ScopeID: "net-other", TargetType: "any"},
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

// ---------------------------------------------------------------- migration 0001 -> 0004

func TestSignalSuppressionMigrationUpgrade(t *testing.T) {
	ctx := context.Background()
	legacyInsert := `INSERT INTO external_signals (id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at)
		VALUES ('legacy-1', 'gw-1', 's1', 'r1', 'ev-legacy', 'net-1', 'h-1', 'suricata', 'ids_alert', '', '203.0.113.10', 'legacy.example.com', 'dns', 'high', 'SID:100 Legacy', '{}', `
	verify := func(t *testing.T, st store.Store) {
		t.Helper()
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("Migrate 0003 -> 0004: %v", err)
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
		for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_signal_domain.sql"} {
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
		for _, name := range []string{"0001_init.sql", "0002_phase2.sql", "0003_signal_domain.sql"} {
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

	// Final decoupling check after every create/revoke/expire/dismiss path.
	if after := snapshot(); after != before {
		t.Fatalf("suppression lifecycle touched egress policy: before %+v after %+v", before, after)
	}
}
