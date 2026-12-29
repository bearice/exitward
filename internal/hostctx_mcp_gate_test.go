package integration_test

// Issue #11 release gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// Part A — persistent structured host context on every host (REST, MCP,
// seed ownership, idempotency, optimistic concurrency, audit, merge, GC,
// policy isolation); Part B — MCP alert-review ergonomics (status validation
// and aliases, keyset cursor pagination, compact mode, 64 KiB budget
// trimming, summarize_reviews, correlated external_signals). Also the
// v0.3.0 (0007) -> 0008 upgrade on both dialects.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

type hcEnv struct {
	st    store.Store
	cfg   *config.ServerConfig
	auth  *authz.Authorizer
	cor   *correlator.Engine
	svc   *policy.Service
	srv   *httptest.Server
	hc    supHTTP
	clock atomic.Pointer[time.Time]
}

func hcConfig() *config.ServerConfig {
	cfg := dynConfig()
	cfg.APITokens = append(cfg.APITokens,
		config.APITokenConfig{ID: "tok-padmin", Principal: "padmin", Token: "padmin-secret", NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "policy_admin"}},
		config.APITokenConfig{ID: "tok-mode", Principal: "moder", Token: "mode-secret", NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "mode_admin"}})
	for i := range cfg.StaticHosts {
		switch cfg.StaticHosts[i].ID {
		case "ws-1":
			cfg.StaticHosts[i].Notes = "yaml note ws-1"
			cfg.StaticHosts[i].Context = &hostctx.Context{Summary: "YAML summary ws-1", Tags: []string{"Dev Box", "dev-box", "yaml"}}
		case "ws-2":
			cfg.StaticHosts[i].Context = &hostctx.Context{Summary: "YAML summary ws-2"}
		}
	}
	return cfg
}

func newHCEnv(t *testing.T, st store.Store) *hcEnv {
	t.Helper()
	cfg := hcConfig()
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
	e := &hcEnv{st: st, cfg: cfg, auth: auth, cor: cor, svc: svc}
	now := time.Now().UTC()
	e.clock.Store(&now)
	svc.SetClock(func() time.Time { return *e.clock.Load() })
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	e.srv = httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc).Handler())
	t.Cleanup(e.srv.Close)
	e.hc = supHTTP{t: t, url: e.srv.URL}
	return e
}

func (e *hcEnv) snapshot(t *testing.T) policySnap {
	t.Helper()
	ctx := context.Background()
	rules, err := e.st.ListPolicyRules(ctx, []string{"net-p"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var rev int64
	if r, err := e.st.GetLatestRevision(ctx, "net-p"); err == nil {
		rev = r.Revision
	}
	sv, _ := e.st.GetNetworkStateVersion(ctx, "net-p")
	return policySnap{rules: len(rules), revision: rev, sv: sv}
}

func (e *hcEnv) audits(t *testing.T, action string) int {
	t.Helper()
	logs, err := e.st.ListAuditLog(context.Background(), []string{"net-p"}, 200)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range logs {
		if l.Action == action {
			n++
		}
	}
	return n
}

// mcpResult calls an MCP tool and decodes the JSON text content (or returns the RPC error).
func (e *hcEnv) mcpResult(t *testing.T, token, tool string, args any) (map[string]any, map[string]any) {
	t.Helper()
	out := callMCPRaw(t, e.srv.URL+"/mcp", token, "tools/call", map[string]any{"name": tool, "arguments": args})
	if errObj, ok := out["error"].(map[string]any); ok {
		return nil, errObj
	}
	res, _ := out["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("%s: unexpected result %v", tool, out)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("%s: decode text: %v", tool, err)
	}
	return m, nil
}

func (e *hcEnv) mustMCP(t *testing.T, token, tool string, args any) map[string]any {
	t.Helper()
	m, errObj := e.mcpResult(t, token, tool, args)
	if errObj != nil {
		t.Fatalf("%s: rpc error %v", tool, errObj)
	}
	return m
}

func (e *hcEnv) toolNames(t *testing.T, token string) map[string]bool {
	t.Helper()
	out := callMCPRaw(t, e.srv.URL+"/mcp", token, "tools/list", map[string]any{})
	res, _ := out["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	names := map[string]bool{}
	for _, x := range tools {
		names[x.(map[string]any)["name"].(string)] = true
	}
	return names
}

func hostCtx(t *testing.T, st store.Store, id string) *store.HostRecord {
	t.Helper()
	h, err := st.GetHost(context.Background(), "net-p", id)
	if err != nil {
		t.Fatalf("GetHost %s: %v", id, err)
	}
	return h
}

func ctxField(h *store.HostRecord) *hostctx.Context { return hostctx.ParseStored(string(h.Context)) }

// ---------------------------------------------------------------- Part A

func TestHostContextGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runHostContextGate(t, st) })
	}
}

func runHostContextGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	adminP, _ := e.auth.AuthenticateAPI("admin-secret", time.Now().UTC())
	if _, err := e.svc.Apply(ctx, adminP, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
		Rule: hostRule("ws-1", "deny", "known-bad.example.org", 443), Reason: "seed"}); err != nil {
		t.Fatal(err)
	}
	before := e.snapshot(t)

	// 1. YAML seed: normalized context, version 0, notes from YAML.
	h := hostCtx(t, st, "ws-1")
	if c := ctxField(h); h.ContextVersion != 0 || c.Summary != "YAML summary ws-1" || strings.Join(c.Tags, ",") != "dev-box,yaml" || h.Notes != "yaml note ws-1" {
		t.Fatalf("seeded ws-1: version=%d ctx=%+v notes=%q", h.ContextVersion, c, h.Notes)
	}
	code, _, out := e.hc.do("GET", "reader-secret", "/api/v1/hosts/net-p/ws-1", "", nil)
	host, _ := out["host"].(map[string]any)
	if code != 200 || host["context_version"] != float64(0) || host["context"].(map[string]any)["summary"] != "YAML summary ws-1" {
		t.Fatalf("GET host: %d %v", code, out)
	}

	// 2. RBAC: read-only, mode_admin-only and out-of-network tokens are refused (403 before any probe).
	body := map[string]any{"context": map[string]any{"summary": "x"}, "reason": "r"}
	for _, tok := range []string{"reader-secret", "mode-secret", "admin-q-secret"} {
		if code, _, out := e.hc.do("PUT", tok, "/api/v1/hosts/net-p/ws-1/context", "", body); code != http.StatusForbidden {
			t.Fatalf("%s PUT context: want 403, got %d %v", tok, code, out)
		}
		if code, _, _ := e.hc.do("PUT", tok, "/api/v1/hosts/net-p/no-such-host/context", "", body); code != http.StatusForbidden {
			t.Fatalf("%s PUT unknown host: want 403 (no existence leak), got %d", tok, code)
		}
	}

	// 3. Triage token edits a STATIC host with optimistic concurrency + idempotency.
	full := map[string]any{
		"summary": "Build server for CI pipelines", "os": "Linux", "owner": "platform-team",
		"tags":     []string{"CI", "build_server", "ci"},
		"services": []map[string]any{{"name": "sshd", "ports": []int{22}, "description": "admin access"}},
		"expected_egress": []map[string]any{
			{"target": "*.Example.COM", "proto": "TCP", "ports": []int{443, 443}, "purpose": "package mirror"},
			{"target": "198.51.100.7/24", "ports": []int{8443}},
			{"target": "2001:db8::10"},
		},
		"triage_guidance": "Pulls artifacts nightly.\nEscalate anything else.",
	}
	put := map[string]any{"context": full, "notes": "runtime note", "expected_context_version": 0, "reason": "document ws-1"}
	code, hdr, res := e.hc.do("PUT", "triage-secret", "/api/v1/hosts/net-p/ws-1/context", "idem-ws1", put)
	if code != 200 || res["context_version"] != float64(1) || res["policy_changed"] != false || hdr.Get("Idempotent-Replayed") != "" {
		t.Fatalf("triage PUT static host: %d %v", code, res)
	}
	auditID := res["audit_id"]
	h = hostCtx(t, st, "ws-1")
	c := ctxField(h)
	if h.ContextVersion != 1 || h.Notes != "runtime note" || h.ContextUpdatedBy != "tok-triage:triager" || h.ContextUpdatedAt == nil ||
		strings.Join(c.Tags, ",") != "build-server,ci" || len(c.ExpectedEgress) != 3 ||
		c.ExpectedEgress[0].Target != "example.com" || c.ExpectedEgress[0].TargetType != hostctx.TargetDomainSuffix || c.ExpectedEgress[0].Proto != "tcp" ||
		len(c.ExpectedEgress[0].Ports) != 1 || c.ExpectedEgress[1].Target != "198.51.100.0/24" || c.ExpectedEgress[1].TargetType != hostctx.TargetCIDR ||
		c.ExpectedEgress[1].Proto != "any" || c.ExpectedEgress[2].TargetType != hostctx.TargetIP || c.TriageGuidance != "Pulls artifacts nightly.\nEscalate anything else." {
		t.Fatalf("stored ws-1 context: v=%d notes=%q by=%q ctx=%+v", h.ContextVersion, h.Notes, h.ContextUpdatedBy, c)
	}
	// Same key + same body replays; same key + different body conflicts.
	code, hdr, res = e.hc.do("PUT", "triage-secret", "/api/v1/hosts/net-p/ws-1/context", "idem-ws1", put)
	if code != 200 || hdr.Get("Idempotent-Replayed") != "true" || res["audit_id"] != auditID || res["replayed"] != true {
		t.Fatalf("idempotent replay: %d %v %v", code, hdr, res)
	}
	put2 := map[string]any{"context": map[string]any{"summary": "other"}, "expected_context_version": 0, "reason": "document ws-1"}
	if code, _, res := e.hc.do("PUT", "triage-secret", "/api/v1/hosts/net-p/ws-1/context", "idem-ws1", put2); code != http.StatusConflict || res["code"] != "idempotency_conflict" {
		t.Fatalf("idempotency conflict: %d %v", code, res)
	}
	// Stale expected_context_version is refused.
	if code, _, res := e.hc.do("PUT", "triage-secret", "/api/v1/hosts/net-p/ws-1/context", "", put2); code != http.StatusConflict || res["code"] != "stale_host" {
		t.Fatalf("stale version: %d %v", code, res)
	}
	if hostCtx(t, st, "ws-1").ContextVersion != 1 {
		t.Fatal("stale write changed the host")
	}

	// 4. Strict validation (400, nothing written).
	bad := []map[string]any{
		{"context": map[string]any{"summary": "x", "bogus": 1}, "reason": "r"},
		{"context": map[string]any{"tags": []string{"bad tag!"}}, "reason": "r"},
		{"context": map[string]any{"summary": "line\u0007bell"}, "reason": "r"},
		{"context": map[string]any{"owner": "evil\u202eowner"}, "reason": "r"},
		{"context": map[string]any{"services": []map[string]any{{"name": "x", "ports": []int{70000}}}}, "reason": "r"},
		{"context": map[string]any{"expected_egress": []map[string]any{{"target": "not a domain"}}}, "reason": "r"},
		{"context": map[string]any{"expected_egress": []map[string]any{{"target": "198.51.100.1", "proto": "icmp", "ports": []int{1}}}}, "reason": "r"},
		{"context": map[string]any{"triage_guidance": strings.Repeat("g", hostctx.MaxGuidanceRunes+1)}, "reason": "r"},
		{"context": map[string]any{"summary": "ok"}}, // reason required
		{"reason": "nothing to change"}, // context or notes required
		{"notes": strings.Repeat("n", hostctx.MaxNotesBytes+1), "reason": "r"},
	}
	egress := make([]map[string]any, 0, hostctx.MaxExpectedEgress)
	for i := 0; i < hostctx.MaxExpectedEgress; i++ {
		egress = append(egress, map[string]any{"target": fmt.Sprintf("h%02d-%s.example.net", i, strings.Repeat("x", 40)), "purpose": strings.Repeat("p", 250)})
	}
	bad = append(bad, map[string]any{"context": map[string]any{"expected_egress": egress}, "reason": "oversize"})
	for i, b := range bad {
		if code, _, res := e.hc.do("PUT", "admin-secret", "/api/v1/hosts/net-p/ws-2/context", "", b); code != http.StatusBadRequest {
			t.Fatalf("bad[%d]: want 400, got %d %v", i, code, res)
		}
	}
	if code, _, _ := e.hc.do("PUT", "admin-secret", "/api/v1/hosts/net-p/no-such-host/context", "", map[string]any{"context": map[string]any{}, "reason": "r"}); code != http.StatusNotFound {
		t.Fatalf("unknown host: want 404, got %d", code)
	}
	if h := hostCtx(t, st, "ws-2"); h.ContextVersion != 0 || ctxField(h).Summary != "YAML summary ws-2" {
		t.Fatalf("invalid writes changed ws-2: %+v", h)
	}

	// 5. policy_admin-only token edits an OBSERVED mac-* host; a protected static host needs no confirmation.
	now := time.Now().UTC()
	if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: "mac-02005e0000c1", NetworkID: "net-p", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if code, _, res := e.hc.do("PUT", "padmin-secret", "/api/v1/hosts/net-p/mac-02005e0000c1/context", "",
		map[string]any{"context": map[string]any{"summary": "Smart TV", "tags": []string{"iot"}}, "notes": "living room", "reason": "label device"}); code != 200 || res["context_version"] != float64(1) {
		t.Fatalf("padmin PUT observed host: %d %v", code, res)
	}
	if code, _, res := e.hc.do("PUT", "triage-secret", "/api/v1/hosts/net-p/srv-1/context", "",
		map[string]any{"context": map[string]any{"summary": "Protected DB"}, "reason": "doc"}); code != 200 {
		t.Fatalf("protected host context: %d %v", code, res)
	}

	// 6. MCP: visibility, get_host, update_host_context (notes-only + context), embedded host.context.
	if names := e.toolNames(t, "reader-secret"); !names["get_host"] || !names["summarize_reviews"] || names["update_host_context"] {
		t.Fatalf("reader tools: %v", names)
	}
	for _, tok := range []string{"triage-secret", "padmin-secret"} {
		if !e.toolNames(t, tok)["update_host_context"] {
			t.Fatalf("%s must see update_host_context", tok)
		}
	}
	if e.toolNames(t, "mode-secret")["update_host_context"] {
		t.Fatal("mode_admin-only token must not see update_host_context")
	}
	g := e.mustMCP(t, "reader-secret", "get_host", map[string]any{"network_id": "net-p", "host_id": "ws-1"})
	gh, _ := g["host"].(map[string]any)
	if g["context_version"] != float64(1) || g["static"] != true || gh["context"].(map[string]any)["owner"] != "platform-team" || g["context"] != nil ||
		len(gh["active_ips"].([]any)) != 1 || gh["pending_reviews"] == nil || gh["baseline_count"] == nil {
		t.Fatalf("get_host: %v", g)
	}
	if _, errObj := e.mcpResult(t, "reader-secret", "update_host_context", map[string]any{"network_id": "net-p", "host_id": "ws-1", "notes": "x", "reason": "r"}); errObj == nil || errObj["code"] != float64(-32003) {
		t.Fatalf("reader update_host_context: %v", errObj)
	}
	if _, errObj := e.mcpResult(t, "admin-q-secret", "get_host", map[string]any{"network_id": "net-p", "host_id": "ws-1"}); errObj == nil {
		t.Fatal("get_host outside token scope must fail")
	}
	if _, errObj := e.mcpResult(t, "triage-secret", "update_host_context", map[string]any{"network_id": "net-p", "host_id": "ws-1",
		"context": map[string]any{"summary": "x", "unknown_field": true}, "reason": "r"}); errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("MCP strict context decode: %v", errObj)
	}
	u := e.mustMCP(t, "triage-secret", "update_host_context", map[string]any{"network_id": "net-p", "host_id": "ws-1", "notes": "mcp note",
		"expected_context_version": 1, "reason": "notes only", "idempotency_key": "mcp-1"})
	if u["context_version"] != float64(2) {
		t.Fatalf("MCP notes-only update: %v", u)
	}
	if h := hostCtx(t, st, "ws-1"); h.Notes != "mcp note" || ctxField(h).Owner != "platform-team" {
		t.Fatalf("notes-only update must keep context: %+v", h)
	}
	_, item, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: "ws-1", TargetType: "domain", Target: "ctx.example.org",
		L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"new_domain"}, RiskScore: 40, EvidenceDigest: "d", EvidenceJSON: `{}`, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	d := e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": item.ID})
	dh, _ := d["host"].(map[string]any)
	if dh["context"].(map[string]any)["summary"] != "Build server for CI pipelines" || dh["context_version"] != float64(2) {
		t.Fatalf("get_review_detail host.context: %v", dh)
	}

	// 7. Egress policy is untouched: no rule, no state_version bump, no revision.
	if after := e.snapshot(t); after != before {
		t.Fatalf("host context changed policy state: before %+v after %+v", before, after)
	}
	if n := e.audits(t, policy.OpUpdateHostContext); n != 4 {
		t.Fatalf("update_host_context audit entries: want 4, got %d", n)
	}

	// 8. Re-seed with changed YAML: runtime-edited ws-1 keeps context+notes; untouched ws-2 follows YAML.
	e.cfg.StaticHosts[0].Context = &hostctx.Context{Summary: "YAML v2 ws-1"}
	e.cfg.StaticHosts[0].Notes = "yaml note v2"
	for i := range e.cfg.StaticHosts {
		if e.cfg.StaticHosts[i].ID == "ws-2" {
			e.cfg.StaticHosts[i].Context = &hostctx.Context{Summary: "YAML v2 ws-2", OS: "BSD"}
		}
	}
	if err := correlator.New(st, e.cfg).SeedStaticInventory(ctx); err != nil {
		t.Fatal(err)
	}
	if h := hostCtx(t, st, "ws-1"); h.ContextVersion != 2 || ctxField(h).Summary != "Build server for CI pipelines" || h.Notes != "mcp note" {
		t.Fatalf("re-seed overwrote runtime context: v=%d ctx=%+v notes=%q", h.ContextVersion, ctxField(h), h.Notes)
	}
	if h := hostCtx(t, st, "ws-2"); h.ContextVersion != 0 || ctxField(h).Summary != "YAML v2 ws-2" || ctxField(h).OS != "BSD" {
		t.Fatalf("re-seed must refresh YAML-owned context: %+v", ctxField(h))
	}

	// 9. Concurrent writers with the same expected version: exactly one wins.
	var wg sync.WaitGroup
	var okN, conflictN atomic.Int32
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p, _ := e.auth.AuthenticateAPI("triage-secret", time.Now().UTC())
			v := int64(0)
			_, err := e.svc.UpdateHostContext(ctx, p, policy.HostContextRequest{NetworkID: "net-p", HostID: "ws-2",
				Context: &hostctx.Context{Summary: fmt.Sprintf("writer %d", i)}, ExpectedContextVersion: &v, Reason: "race"})
			switch {
			case err == nil:
				okN.Add(1)
			case errors.Is(err, policy.ErrHostChanged):
				conflictN.Add(1)
			default:
				t.Errorf("race writer %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if okN.Load() != 1 || conflictN.Load() != 5 || hostCtx(t, st, "ws-2").ContextVersion != 1 {
		t.Fatalf("CAS race: ok=%d conflict=%d", okN.Load(), conflictN.Load())
	}

	// 10. Merge: a target without runtime context inherits; a target with runtime context keeps its own.
	for _, id := range []string{"mac-02005e0000c2", "mac-02005e0000c3"} {
		if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: "net-p", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := e.auth.AuthenticateAPI("admin-secret", time.Now().UTC())
	for _, id := range []string{"mac-02005e0000c2", "mac-02005e0000c3"} {
		if _, err := e.svc.UpdateHostContext(ctx, p, policy.HostContextRequest{NetworkID: "net-p", HostID: id,
			Context: &hostctx.Context{Summary: "src " + id}, Notes: ptr("note " + id), Reason: "pre-merge"}); err != nil {
			t.Fatal(err)
		}
	}
	merge := func(src, dst string) store.MergeHostStats {
		t.Helper()
		var ms store.MergeHostStats
		if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
			var err error
			ms, err = tx.MergeHost(ctx, "net-p", src, dst, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ms
	}
	if err := st.UpsertHost(ctx, store.HostRecord{ID: "ws-3", NetworkID: "net-p", DisplayName: "No context", Role: "workstation", Mode: "warn"}); err != nil {
		t.Fatal(err)
	}
	if ms := merge("mac-02005e0000c2", "ws-3"); !ms.ContextInherited || !ms.SourceHostDelete {
		t.Fatalf("merge into context-less target: %+v", ms)
	}
	if h := hostCtx(t, st, "ws-3"); h.ContextVersion != 1 || ctxField(h).Summary != "src mac-02005e0000c2" || h.Notes != "note mac-02005e0000c2" {
		t.Fatalf("inherited context: v=%d ctx=%+v notes=%q", h.ContextVersion, ctxField(h), h.Notes)
	}
	if ms := merge("mac-02005e0000c3", "ws-1"); ms.ContextInherited {
		t.Fatalf("target with runtime context must keep it: %+v", ms)
	}
	if h := hostCtx(t, st, "ws-1"); ctxField(h).Summary != "Build server for CI pipelines" || h.Notes != "mcp note" {
		t.Fatalf("merge overwrote target context: %+v", ctxField(h))
	}
	// get_host follows the merge tombstone.
	if g := e.mustMCP(t, "reader-secret", "get_host", map[string]any{"network_id": "net-p", "host_id": "mac-02005e0000c3"}); g["merged_from"] != "mac-02005e0000c3" || g["host"].(map[string]any)["id"] != "ws-1" {
		t.Fatalf("get_host merged id: %v", g)
	}

	// 11. Orphan GC never collects a host carrying runtime context.
	old := now.AddDate(0, 0, -30)
	for _, id := range []string{"unknown-ctx-keep", "unknown-ctx-bare"} {
		if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: "net-p", CreatedAt: old, UpdatedAt: old}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.UpdateHostContext(ctx, p, policy.HostContextRequest{NetworkID: "net-p", HostID: "unknown-ctx-keep",
		Context: &hostctx.Context{Summary: "documented"}, Reason: "keep"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetHost(ctx, "net-p", "unknown-ctx-bare"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("bare orphan should be collected: %v", err)
	}
	if _, err := st.GetHost(ctx, "net-p", "unknown-ctx-keep"); err != nil {
		t.Fatalf("host with context must survive GC: %v", err)
	}
	if after := e.snapshot(t); after.rules != before.rules || after.revision != before.revision {
		t.Fatalf("policy rules/revisions changed: before %+v after %+v", before, after)
	}
}

func ptr[T any](v T) *T { return &v }

// TestHostContextExampleConfig proves the shipped example config's
// static_hosts[].context parses, validates and normalizes.
func TestHostContextExampleConfig(t *testing.T) {
	cfg, err := config.LoadServerConfig(filepath.Join("..", "configs", "server.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, sh := range cfg.StaticHosts {
		if sh.Context == nil {
			continue
		}
		found = true
		if sh.Context.Summary == "" || len(sh.Context.ExpectedEgress) == 0 || sh.Context.ExpectedEgress[0].TargetType != hostctx.TargetDomainSuffix ||
			sh.Context.ExpectedEgress[0].Target != "example.com" {
			t.Fatalf("example context not normalized: %+v", sh.Context)
		}
	}
	if !found || cfg.LLM.IncludeHostContext {
		t.Fatalf("example config: context found=%v include_host_context=%v", found, cfg.LLM.IncludeHostContext)
	}
}

// ---------------------------------------------------------------- Part B

func TestReviewErgonomicsGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runReviewErgonomicsGate(t, st) })
	}
}

func runReviewErgonomicsGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newHCEnv(t, st)
	base := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	bigEvidence := func(i int) string {
		b, _ := json.Marshal(map[string]any{"source": "correlator", "signature": fmt.Sprintf("seed %d", i), "blob": strings.Repeat("e", 3000)})
		return string(b)
	}
	// 150 active reviews over ws-1/ws-2 with large evidence, plus IDS reviews and terminal ones.
	var all []*store.ReviewItemRecord
	seed := func(host, target string, port int, reasons []string, risk int, evidence string, at time.Time, _ int) *store.ReviewItemRecord {
		t.Helper()
		_, it, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-p", HostID: host, TargetType: "raw_ip", Target: target,
			L4Proto: "tcp", DstPort: port, TriggerReasons: reasons, RiskScore: risk, EvidenceDigest: "d-" + target, EvidenceJSON: evidence,
			CreatedAt: at, UpdatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, it)
		return it
	}
	for i := 0; i < 150; i++ {
		host := "ws-1"
		if i%3 == 0 {
			host = "ws-2"
		}
		seed(host, fmt.Sprintf("198.51.100.%d", i+1), 443, []string{"raw_ip"}, []int{20, 50, 80}[i%3], bigEvidence(i), base.Add(time.Duration(i)*time.Second), 1)
	}
	// IDS reviews: two with explicit evidence sid, one via legacy "SID:" signature, on two hosts.
	ids1 := seed("ws-1", "203.0.113.10", 443, []string{"ids_alert"}, 80, `{"source":"suricata","signature":"ET POLICY one","sid":2100001}`, base, 3)
	seed("ws-2", "203.0.113.11", 443, []string{"ids_alert", "raw_ip"}, 90, `{"source":"suricata","signature":"ET POLICY one","sid":2100001}`, base, 2)
	// Re-raised twice: the active review absorbs the repeats (occurrence_count 3).
	for i := 0; i < 3; i++ {
		seed("ws-2", "203.0.113.12", 8443, []string{"ids_alert"}, 50, `{"source":"suricata","signature":"SID:2100002 ET legacy two"}`, base, 1)
	}
	// Terminal reviews.
	for i, status := range []string{"approved", "denied", "suppressed"} {
		it := seed("ws-1", fmt.Sprintf("192.0.2.%d", 200+i), 443, []string{"new_domain"}, 30, `{}`, base, 1)
		if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
			return tx.ResolveReview(ctx, "net-p", it.ID, it.Version, it.EvidenceDigest, status, "manual", "", "test", base)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// An IDS review via ingest records the SID in evidence.
	ev := []protocol.TelemetryEvent{{Kind: protocol.EventKindExternalSignal, EventID: "ids-ingest-1", SensorInstanceID: "suricata-p", SensorRunID: "run-1",
		ObservedAt: time.Now().UTC(), Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: "192.0.2.23", DstIP: "203.0.113.77",
			DstPort: 443, L4Proto: "tcp", Indicator: "203.0.113.77", Severity: "high", SignatureOrScenario: "ET TROJAN metadata sid",
			Metadata: map[string]string{"sid": "2100003"}}}}
	hash, _ := protocol.ComputeEventsHash(ev)
	agent := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
	if _, err := e.cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-hc", BatchSeq: 1,
		PayloadSHA256: hash, SentAt: time.Now().UTC(), Events: ev}); err != nil {
		t.Fatal(err)
	}
	ingested, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-p"}, Target: "203.0.113.77"})
	if err != nil || len(ingested) != 1 {
		t.Fatalf("ingested IDS review: %v %v", ingested, err)
	}
	if sid, _ := store.ReviewEvidenceSID(ingested[0].EvidenceJSON); sid != 2100003 {
		t.Fatalf("ingested IDS evidence must carry sid: %s", ingested[0].EvidenceJSON)
	}
	const activeTotal = 150 + 3 + 1

	// --- status validation + aliases
	for _, st := range []string{"pending", "open", "active", "PENDING"} {
		m := e.mustMCP(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "status": st, "limit": 5})
		if m["total_count"] != float64(activeTotal) || m["count"] != float64(5) {
			t.Fatalf("status=%s: total=%v count=%v", st, m["total_count"], m["count"])
		}
	}
	for st, want := range map[string]float64{"needs_human": activeTotal, "approved": 1, "resolved": 3, "closed": 3, "triaged": 0, "": activeTotal + 3} {
		m := e.mustMCP(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "status": st, "limit": 1})
		if m["total_count"] != want {
			t.Fatalf("status=%q total=%v want %v", st, m["total_count"], want)
		}
	}
	if _, errObj := e.mcpResult(t, "reader-secret", "list_review_items", map[string]any{"status": "bogus"}); errObj == nil ||
		errObj["code"] != float64(-32602) || !strings.Contains(errObj["message"].(string), "unknown review status") {
		t.Fatalf("invalid status must be rejected: %v", errObj)
	}

	// --- large non-compact page is trimmed to the budget instead of failing
	m := e.mustMCP(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "status": "open", "limit": 200, "compact": false})
	items, _ := m["items"].([]any)
	if m["truncated"] != true || m["next_cursor"] == nil || len(items) == 0 || len(items) >= 200 || m["compact"] != false {
		t.Fatalf("non-compact trimming: truncated=%v count=%d", m["truncated"], len(items))
	}
	if _, ok := items[0].(map[string]any)["evidence_json"]; !ok {
		t.Fatal("non-compact rows must include evidence_json")
	}
	raw := callMCPRaw(t, e.srv.URL+"/mcp", "reader-secret", "tools/call", map[string]any{"name": "list_review_items",
		"arguments": map[string]any{"network_id": "net-p", "status": "open", "limit": 200, "compact": false}})
	if b, _ := json.Marshal(raw); len(b) > 64*1024 {
		t.Fatalf("response exceeds 64 KiB: %d", len(b))
	}

	// --- compact (default) cursor walk: stable, complete, no duplicates, correct order
	walk := func(order string, limit int) []map[string]any {
		t.Helper()
		var got []map[string]any
		cursor := ""
		for pages := 0; pages < 100; pages++ {
			args := map[string]any{"network_id": "net-p", "status": "open", "limit": limit, "order": order}
			if cursor != "" {
				args["cursor"] = cursor
			}
			m := e.mustMCP(t, "reader-secret", "list_review_items", args)
			if m["compact"] != true || m["total_count"] != float64(activeTotal) {
				t.Fatalf("page meta: %v", m)
			}
			for _, x := range m["items"].([]any) {
				row := x.(map[string]any)
				if _, has := row["evidence_json"]; has {
					t.Fatal("compact rows must omit evidence_json")
				}
				if row["evidence_digest"] == nil || row["risk_score"] == nil || row["target"] == nil || row["host_id"] == nil {
					t.Fatalf("compact row missing key fields: %v", row)
				}
				got = append(got, row)
			}
			next, _ := m["next_cursor"].(string)
			if next == "" {
				return got
			}
			cursor = next
		}
		t.Fatal("cursor walk did not terminate")
		return nil
	}
	for _, order := range []string{"risk", "newest"} {
		got := walk(order, 200)
		seen := map[string]bool{}
		for _, r := range got {
			id := r["id"].(string)
			if seen[id] {
				t.Fatalf("order=%s duplicate id %s", order, id)
			}
			seen[id] = true
		}
		if len(got) != activeTotal {
			t.Fatalf("order=%s walked %d items, want %d", order, len(got), activeTotal)
		}
		sorted := sort.SliceIsSorted(got, func(i, j int) bool {
			a, b := got[i], got[j]
			if order == "newest" {
				if a["created_at"] != b["created_at"] {
					return parseTS(a["created_at"]).After(parseTS(b["created_at"]))
				}
				return a["id"].(string) > b["id"].(string)
			}
			if a["risk_score"] != b["risk_score"] {
				return a["risk_score"].(float64) > b["risk_score"].(float64)
			}
			if a["updated_at"] != b["updated_at"] {
				return parseTS(a["updated_at"]).After(parseTS(b["updated_at"]))
			}
			return a["id"].(string) > b["id"].(string)
		})
		if !sorted {
			t.Fatalf("order=%s pages are not in keyset order", order)
		}
	}
	if small := walk("risk", 7); len(small) != activeTotal {
		t.Fatalf("small-page walk: %d", len(small))
	}
	first := e.mustMCP(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "status": "open", "limit": 3})
	if _, errObj := e.mcpResult(t, "reader-secret", "list_review_items", map[string]any{"network_id": "net-p", "status": "approved", "cursor": first["next_cursor"]}); errObj == nil {
		t.Fatal("cursor reuse with different filters must be rejected")
	}
	if _, errObj := e.mcpResult(t, "reader-secret", "list_review_items", map[string]any{"cursor": "!!not-a-cursor"}); errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("malformed cursor: %v", errObj)
	}

	// --- summarize_reviews: exact counts
	s := e.mustMCP(t, "reader-secret", "summarize_reviews", map[string]any{"network_id": "net-p"})
	byStatus := s["by_status"].(map[string]any)
	if s["total"] != float64(activeTotal) || byStatus["needs_human"] != float64(activeTotal) || s["host_count"] != float64(2) {
		t.Fatalf("summary totals: %v", s)
	}
	hosts := s["by_host"].([]any)
	counts := map[string]float64{}
	for _, x := range hosts {
		hr := x.(map[string]any)
		counts[hr["host_id"].(string)] = hr["count"].(float64)
		if hr["display_name"] == "" || hr["role"] != "workstation" {
			t.Fatalf("by_host lookup: %v", hr)
		}
	}
	if counts["ws-1"]+counts["ws-2"] != activeTotal || counts["ws-1"] != 101 || counts["ws-2"] != 53 {
		t.Fatalf("by_host counts: %v", counts)
	}
	reasons := map[string]float64{}
	for _, x := range s["by_trigger_reason"].([]any) {
		rr := x.(map[string]any)
		reasons[rr["trigger_reason"].(string)] = rr["count"].(float64)
	}
	if reasons["raw_ip"] != 151 || reasons["ids_alert"] != 4 {
		t.Fatalf("by_trigger_reason: %v", reasons)
	}
	sids := map[float64]map[string]any{}
	for _, x := range s["by_ids_sid"].([]any) {
		sr := x.(map[string]any)
		sids[sr["sid"].(float64)] = sr
	}
	if r := sids[2100001]; r == nil || r["count"] != float64(2) || r["host_count"] != float64(2) || r["total_occurrences"] != float64(2) || r["signature"] != "ET POLICY one" {
		t.Fatalf("by_ids_sid 2100001: %v", sids)
	}
	if r := sids[2100002]; r == nil || r["count"] != float64(1) || r["total_occurrences"] != float64(3) {
		t.Fatalf("by_ids_sid legacy SID: prefix: %v", sids)
	}
	if r := sids[2100003]; r == nil || r["count"] != float64(1) {
		t.Fatalf("by_ids_sid ingested: %v", sids)
	}
	sAll := e.mustMCP(t, "reader-secret", "summarize_reviews", map[string]any{"network_id": "net-p", "status": "all", "top_n": 1})
	if sAll["total"] != float64(activeTotal+3) || len(sAll["by_host"].([]any)) != 1 || sAll["by_status"].(map[string]any)["denied"] != float64(1) {
		t.Fatalf("summary status=all top_n=1: %v", sAll)
	}
	if sr := e.mustMCP(t, "reader-secret", "summarize_reviews", map[string]any{"status": "resolved", "host_id": "ws-1"}); sr["total"] != float64(3) {
		t.Fatalf("summary resolved ws-1 (single-network default): %v", sr)
	}
	if _, errObj := e.mcpResult(t, "reader-secret", "summarize_reviews", map[string]any{"network_id": "net-p", "status": "nope"}); errObj == nil || errObj["code"] != float64(-32602) {
		t.Fatalf("summary invalid status: %v", errObj)
	}
	if _, errObj := e.mcpResult(t, "admin-q-secret", "summarize_reviews", map[string]any{"network_id": "net-p"}); errObj == nil || errObj["code"] != float64(-32003) {
		t.Fatalf("summary out of scope: %v", errObj)
	}

	// --- correlated external_signals in get_review_detail
	at := ids1.CreatedAt
	sig := func(id, indicator, domain string, port int, obs time.Time) {
		t.Helper()
		rawSum, _ := json.Marshal(map[string]any{"dst_ip": indicator, "dst_port": port, "l4_proto": "tcp"})
		if _, err := st.InsertExternalSignal(ctx, store.ExternalSignalRecord{AgentID: "gw-p", SensorInstanceID: "s-corr", SensorRunID: "r", SourceEventID: id,
			NetworkID: "net-p", HostID: "ws-1", Source: "suricata", SignalType: "ids_alert", Indicator: indicator, Domain: domain, Severity: "high",
			SignatureOrScenario: "SID:1 " + id, RawSummaryJSON: string(rawSum), ObservedAt: obs}); err != nil {
			t.Fatal(err)
		}
	}
	sig("match-target", "203.0.113.10", "", 443, at.Add(time.Minute))
	sig("unrelated", "198.51.100.250", "", 9999, at.Add(2*time.Minute))
	sig("same-port", "198.51.100.251", "", 443, at.Add(3*time.Minute))
	sig("too-old", "203.0.113.10", "", 443, at.Add(-2*time.Hour))
	d := e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": ids1.ID})
	ds := d["external_signals"].([]any)
	if d["external_signals_match"] != "target" || len(ds) != 1 || ds[0].(map[string]any)["source_event_id"] != "match-target" {
		t.Fatalf("target-correlated signals: match=%v %v", d["external_signals_match"], ds)
	}
	portReview := seed("ws-1", "198.51.100.199", 9999, []string{"raw_ip"}, 40, `{}`, at, 1)
	d = e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": portReview.ID})
	ds = d["external_signals"].([]any)
	if d["external_signals_match"] != "port" || len(ds) != 1 || ds[0].(map[string]any)["source_event_id"] != "unrelated" {
		t.Fatalf("port-correlated signals: match=%v %v", d["external_signals_match"], ds)
	}
	noneReview := seed("ws-1", "198.51.100.198", 5353, []string{"raw_ip"}, 40, `{}`, at, 1)
	d = e.mustMCP(t, "reader-secret", "get_review_detail", map[string]any{"review_item_id": noneReview.ID})
	if d["external_signals_match"] != "none" || len(d["external_signals"].([]any)) != 0 {
		t.Fatalf("uncorrelated review must not dump host-wide signals: %v", d["external_signals"])
	}
	// The REST review detail carries the same correlation.
	code, _, rd := e.hc.do("GET", "reader-secret", "/api/v1/reviews/"+ids1.ID, "", nil)
	if code != 200 || rd["external_signals_match"] != "target" || len(rd["external_signals"].([]any)) != 1 {
		t.Fatalf("REST review detail correlation: %d %v", code, rd["external_signals_match"])
	}
}

func parseTS(v any) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, v.(string))
	return t
}

// ---------------------------------------------------------------- migration 0007 -> 0008

func TestHostContextMigrationUpgrade(t *testing.T) {
	ctx := context.Background()
	pre := []string{"0001_init.sql", "0002_phase2.sql", "0003_storage_opt.sql", "0004_inventory.sql", "0004_signal_domain.sql",
		"0005_signal_suppressions.sql", "0006_external_decisions.sql", "0007_dynamic_triage.sql"}
	verify := func(t *testing.T, st store.Store) {
		t.Helper()
		for i := 0; i < 2; i++ {
			if err := st.Migrate(ctx); err != nil {
				t.Fatalf("Migrate 0007 -> 0008 (pass %d): %v", i, err)
			}
		}
		h, err := st.GetHost(ctx, "net-1", "legacy-1")
		if err != nil || h.Notes != "legacy note" || h.ContextVersion != 0 || string(h.Context) != "{}" || h.ContextUpdatedAt != nil {
			t.Fatalf("legacy host after 0008: %+v %v", h, err)
		}
		now := time.Now().UTC()
		var ok bool
		if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
			var err error
			ok, err = tx.SetHostContext(ctx, "net-1", "legacy-1", `{"summary":"upgraded"}`, false, "", 0, "test", now)
			return err
		}); err != nil || !ok {
			t.Fatalf("SetHostContext post-upgrade: ok=%v %v", ok, err)
		}
		h, _ = st.GetHost(ctx, "net-1", "legacy-1")
		if h.ContextVersion != 1 || h.Notes != "legacy note" || ctxField(h).Summary != "upgraded" || h.ContextUpdatedBy != "test" || h.ContextUpdatedAt == nil {
			t.Fatalf("post-upgrade context write: %+v", h)
		}
		// Re-seeding the same host must keep runtime context and notes.
		if err := st.UpsertHost(ctx, store.HostRecord{ID: "legacy-1", NetworkID: "net-1", DisplayName: "Legacy", Role: "server", Mode: "observe",
			Notes: "yaml", Context: json.RawMessage(`{"summary":"yaml"}`)}); err != nil {
			t.Fatal(err)
		}
		if h, _ = st.GetHost(ctx, "net-1", "legacy-1"); ctxField(h).Summary != "upgraded" || h.Notes != "legacy note" {
			t.Fatalf("seed after upgrade overwrote runtime context: %+v", h)
		}
		items, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-1"}, Statuses: []string{"needs_human"}, Order: store.ReviewOrderNewest})
		if err != nil || len(items) != 1 {
			t.Fatalf("legacy review after upgrade: %v %v", items, err)
		}
		if n, err := st.CountReviewItems(ctx, store.ReviewQuery{NetworkIDs: []string{"net-1"}}); err != nil || n != 1 {
			t.Fatalf("count after upgrade: %d %v", n, err)
		}
		sum, err := st.SummarizeReviews(ctx, store.ReviewSummaryQuery{NetworkID: "net-1"})
		if err != nil || sum.Total != 1 || sum.ByStatus["needs_human"] != 1 {
			t.Fatalf("summary after upgrade: %+v %v", sum, err)
		}
	}
	legacyHost := `INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at)
		VALUES ('legacy-1', 'net-1', 'Legacy', 'server', 'observe', %s, 'suggest_only', 'legacy note', %s, %s)`
	legacyReview := `INSERT INTO review_items (id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at)
		VALUES ('rev-legacy', 'net-1', 'legacy-1', 'raw_ip', '198.51.100.9', 'tcp', 443, '["raw_ip"]', 'needs_human', 50, 1, 'd', '{}', 1, %s, %s)`

	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "v030.db")
		raw, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
			t.Fatal(err)
		}
		for _, name := range pre {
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
		ts := store.FormatTime(time.Now().UTC())
		if _, err := raw.Exec(fmt.Sprintf(legacyHost, "0", "?", "?"), ts, ts); err != nil {
			t.Fatalf("legacy host: %v", err)
		}
		if _, err := raw.Exec(fmt.Sprintf(legacyReview, "?", "?"), ts, ts); err != nil {
			t.Fatalf("legacy review: %v", err)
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
		schema := "exitward_mig8_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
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
		for _, name := range pre {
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
		now := time.Now().UTC()
		if _, err := conn.Exec(ctx, fmt.Sprintf(legacyHost, "FALSE", "$1", "$2"), now, now); err != nil {
			t.Fatalf("legacy host: %v", err)
		}
		if _, err := conn.Exec(ctx, fmt.Sprintf(legacyReview, "$1", "$2"), now, now); err != nil {
			t.Fatalf("legacy review: %v", err)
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
