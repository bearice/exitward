package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// TestConsoleJSSyntax validates the embedded console script with node when available.
func TestConsoleJSSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS syntax check")
	}
	out, err := exec.Command(node, "--check", filepath.Join("web", "app.js")).CombinedOutput()
	if err != nil {
		t.Fatalf("node --check internal/web/app.js: %v\n%s", err, out)
	}
}

// TestConsoleHostContextForm runs the headless Host Context editor regression
// (structured rows, target_type round-trip, "|" in strings, notes omission).
func TestConsoleHostContextForm(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping console form test")
	}
	out, err := exec.Command(node, filepath.Join("web", "hostctx_form_test.mjs")).CombinedOutput()
	if err != nil {
		t.Fatalf("node internal/web/hostctx_form_test.mjs: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "hostctx form: ok") {
		t.Fatalf("unexpected form test output: %s", out)
	}
}

// TestConsoleSystemStatsSidebar runs the headless Issue #27 regression
// (Overview egress_24h chart + System card, fallback, sidebar collapse).
func TestConsoleSystemStatsSidebar(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping console system stats test")
	}
	out, err := exec.Command(node, filepath.Join("web", "system_stats_sidebar_test.mjs")).CombinedOutput()
	if err != nil {
		t.Fatalf("node internal/web/system_stats_sidebar_test.mjs: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "system_stats_sidebar_test: ok") {
		t.Fatalf("unexpected system stats UI test output: %s", out)
	}
}

// TestConsoleReviewGroupsUI runs the headless group_by Console regression
// (grouped Review Inbox: query contract, Expand, stale-render abort, Filter,
// Dismiss group… with cap note, dry-run and 428; Hosts Group by Role).
func TestConsoleReviewGroupsUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping console group_by test")
	}
	out, err := exec.Command(node, filepath.Join("web", "review_groups_ui_test.mjs")).CombinedOutput()
	if err != nil {
		t.Fatalf("node internal/web/review_groups_ui_test.mjs: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "review groups ui: ok") {
		t.Fatalf("unexpected group_by UI test output: %s", out)
	}
}

// TestConsoleE2E drives every Phase 2 + bulk-dismiss REST/UI contract the
// console depends on against a live httptest.Server (embedded assets included).
func TestConsoleE2E(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runConsoleE2E(t, st) })
	}
}

func runConsoleE2E(t *testing.T, st store.Store) {
	ctx := context.Background()
	cfg := phase2Config()
	cfg.APITokens = append(cfg.APITokens,
		config.APITokenConfig{ID: "tok-triage", Principal: "triager", Token: "triage-secret", NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "triage"}},
		config.APITokenConfig{ID: "tok-q", Principal: "q-admin", Token: "q-admin-secret", NetworkIDs: []string{"net-q"},
			Capabilities: []string{"read", "triage", "policy_admin"}})
	cfg.Networks = append(cfg.Networks, config.NetworkConfig{ID: "net-q", Name: "Other Segment", LocalCIDRs: []string{"2001:db8:2::/64"}})
	cfg.StaticHosts = append(cfg.StaticHosts, config.StaticHostConfig{ID: "q-1", NetworkID: "net-q", DisplayName: "Other Host",
		Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"2001:db8:2::10"}})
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
	// Service clock: real time until pinned (PostgreSQL stamps review
	// updated_at with the wall clock, so older_than_sec is exercised by
	// moving the service clock rather than backdating rows).
	var pinned atomic.Pointer[time.Time]
	svc.SetClock(func() time.Time {
		if p := pinned.Load(); p != nil {
			return *p
		}
		return time.Now().UTC()
	})
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	apiSrv := api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc)
	srv := httptest.NewServer(apiSrv.Handler())
	defer srv.Close()
	hc := supHTTP{t: t, url: srv.URL}

	now := time.Now().UTC()
	old := now.Add(-2 * time.Hour)
	seed := func(net, host, ttype, target string, reasons []string, risk int, updated time.Time) *store.ReviewItemRecord {
		t.Helper()
		_, item, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: net, HostID: host, TargetType: ttype, Target: target,
			L4Proto: "tcp", DstPort: 443, TriggerReasons: reasons, Status: "needs_human", RiskScore: risk,
			EvidenceDigest: "d-" + host + target, EvidenceJSON: `{"seed":true}`, CreatedAt: updated, UpdatedAt: updated})
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	reviewStatus := func(net, id string) (string, string) {
		t.Helper()
		d, err := st.GetReviewDetail(ctx, []string{net}, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.Item.Status, d.Item.Resolution
	}
	bulkAudits := func() []store.PolicyAuditRecord {
		t.Helper()
		all, err := st.ListAuditLog(ctx, []string{"net-p"}, 500)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.PolicyAuditRecord
		for _, a := range all {
			if a.Action == policy.OpBulkDismissReviews {
				out = append(out, a)
			}
		}
		return out
	}
	get := func(path string) (int, http.Header, string) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}

	// ---------------------------------------------------------- embedded console assets
	code, hdr, html := get("/")
	if code != http.StatusOK || !strings.Contains(html, `<script src="app.js">`) || !strings.Contains(html, "Review Inbox") {
		t.Fatalf("GET /: %d %q", code, html[:min(len(html), 200)])
	}
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "script-src 'self'") || hdr.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("console security headers missing: %v", hdr)
	}
	code, hdr, js := get("/app.js")
	if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "javascript") {
		t.Fatalf("GET /app.js: %d %s", code, hdr.Get("Content-Type"))
	}
	for _, needle := range []string{"/api/v1/reviews/bulk-dismiss", "dry_run: true", "Dismiss selected", "Dismiss matching filter", "expected_count",
		"/api/v1/reviews/groups", "Dismiss group…", "Group by Role", "Domain (eTLD+1)", "Host × SID"} {
		if !strings.Contains(js, needle) {
			t.Fatalf("served app.js missing %q", needle)
		}
	}
	if node, err := exec.LookPath("node"); err == nil {
		p := filepath.Join(t.TempDir(), "app.js")
		if err := os.WriteFile(p, []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", p).CombinedOutput(); err != nil {
			t.Fatalf("served app.js fails node --check: %v\n%s", err, out)
		}
	}
	if code, _, _ := get("/app.css"); code != http.StatusOK {
		t.Fatalf("GET /app.css: %d", code)
	}

	// ---------------------------------------------------------- whoami
	code, _, me := hc.do(http.MethodGet, "triage-secret", "/api/v1/whoami", "", nil)
	feats, _ := me["features"].(map[string]any)
	if code != http.StatusOK || feats["bulk_review_dismiss"] != true || feats["policy_writes"] != true {
		t.Fatalf("whoami: %d %v", code, me)
	}
	if code, _, _ := hc.do(http.MethodGet, "bogus-token", "/api/v1/whoami", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("whoami bogus token: want 401, got %d", code)
	}

	// ---------------------------------------------------------- Phase 2 review/policy flows
	approveRev := seed("net-p", "ws-1", "domain", "approve.example.org", []string{"first_seen"}, 40, now)
	tempRev := seed("net-p", "ws-1", "domain", "temp.example.org", []string{"first_seen"}, 40, now)
	denyRev := seed("net-p", "ws-1", "domain", "deny.example.org", []string{"ti_hit"}, 90, now)
	protRev := seed("net-p", "srv-1", "domain", "prot.example.org", []string{"first_seen"}, 40, now)
	resolve := func(token string, it *store.ReviewItemRecord, action string, extra map[string]any) (int, map[string]any) {
		t.Helper()
		body := map[string]any{"action": action, "expected_version": it.Version, "expected_evidence_digest": it.EvidenceDigest, "reason": "e2e"}
		for k, v := range extra {
			body[k] = v
		}
		code, _, out := hc.do(http.MethodPost, token, "/api/v1/reviews/"+it.ID+"/resolve", "", body)
		return code, out
	}
	code, out := resolve("admin-secret", approveRev, policy.ResolveApprove, nil)
	if code != http.StatusOK || out["review_status"] != "approved" || out["rule_id"] == "" {
		t.Fatalf("approve: %d %v", code, out)
	}
	approvedRule, _ := out["rule_id"].(string)
	if code, out := resolve("granter-secret", tempRev, policy.ResolveApproveTemp, map[string]any{"ttl_sec": 3600}); code != http.StatusOK || out["review_status"] != "approved" {
		t.Fatalf("grant_temp: %d %v", code, out)
	}
	if code, _ := resolve("granter-secret", denyRev, policy.ResolveDeny, nil); code != http.StatusForbidden {
		t.Fatalf("granter deny: want 403, got %d", code)
	}
	if code, out := resolve("admin-secret", denyRev, policy.ResolveDeny, nil); code != http.StatusOK || out["review_status"] != "denied" {
		t.Fatalf("deny: %d %v", code, out)
	}
	if code, _, out := hc.do(http.MethodDelete, "admin-secret", "/api/v1/policies/"+approvedRule+"?network_id=net-p", "", map[string]any{"reason": "e2e revoke"}); code != http.StatusOK || out["policy_changed"] != true {
		t.Fatalf("revoke: %d %v", code, out)
	}
	code, out = resolve("admin-secret", protRev, policy.ResolveApprove, nil)
	if code != http.StatusPreconditionRequired || out["code"] != "confirmation_required" {
		t.Fatalf("protected approve: want 428, got %d %v", code, out)
	}
	pv, _ := out["preview"].(map[string]any)
	if code, out := resolve("admin-secret", protRev, policy.ResolveApprove, map[string]any{"confirmation_token": pv["confirmation_token"]}); code != http.StatusOK || out["review_status"] != "approved" {
		t.Fatalf("protected approve commit: %d %v", code, out)
	}
	if code, _, out := hc.do(http.MethodPost, "admin-secret", "/api/v1/hosts/net-p/ws-1/mode", "", map[string]any{"mode": "observe", "reason": "e2e"}); code != http.StatusOK || out["operation"] != "set_host_mode" || out["policy_changed"] != true {
		t.Fatalf("host mode toggle: %d %v", code, out)
	}
	if code, _, _ := hc.do(http.MethodPost, "granter-secret", "/api/v1/hosts/net-p/ws-1/mode", "", map[string]any{"mode": "warn", "reason": "e2e"}); code != http.StatusForbidden {
		t.Fatalf("granter host mode: want 403, got %d", code)
	}
	code, _, revResp := hc.do(http.MethodGet, "reader-secret", "/api/v1/revisions/latest?network_id=net-p", "", nil)
	revRaw, _ := json.Marshal(revResp["revision"])
	var rev store.PolicyRevisionRecord
	if err := json.Unmarshal(revRaw, &rev); code != http.StatusOK || err != nil || rev.Revision == 0 || revResp["key_id"] != signer.KeyID() {
		t.Fatalf("latest revision: %d %v", code, revResp)
	}
	if _, err := protocol.VerifyPolicySnapshot(signer.PublicKey(), []byte(rev.PayloadJSON), rev.SHA256, rev.SignatureEd25519); err != nil {
		t.Fatalf("signed revision badge does not verify: %v", err)
	}

	// ---------------------------------------------------------- bulk dismiss
	var oldDomain []*store.ReviewItemRecord
	for _, n := range []string{"n1", "n2", "n3"} {
		oldDomain = append(oldDomain, seed("net-p", "ws-1", "domain", n+".noise.example.org", []string{"first_seen"}, 20, old))
	}
	cutoff := time.Now().UTC().Add(time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	freshDomain := seed("net-p", "ws-1", "domain", "fresh.noise.example.org", []string{"first_seen"}, 20, time.Now().UTC())
	// older_than_sec=3600 now selects exactly the reviews updated before cutoff.
	clock := cutoff.Add(time.Hour)
	pinned.Store(&clock)
	rawA := seed("net-p", "ws-1", "raw_ip", "198.51.100.7", []string{"raw_ip"}, 60, now)
	rawB := seed("net-p", "ws-1", "raw_ip", "198.51.100.8", []string{"raw_ip"}, 60, now)
	protNoise := seed("net-p", "srv-1", "domain", "noise.srv.example.org", []string{"first_seen"}, 10, now)
	otherNet := seed("net-q", "q-1", "domain", "q.example.org", []string{"first_seen"}, 10, now)

	type pstate struct {
		rules int
		rev   int64
		sv    int64
	}
	snap := func() pstate {
		t.Helper()
		rules, err := st.ListPolicyRules(ctx, []string{"net-p"}, "", "")
		if err != nil {
			t.Fatal(err)
		}
		var r int64
		if lr, err := st.GetLatestRevision(ctx, "net-p"); err == nil {
			r = lr.Revision
		}
		sv, _ := st.GetNetworkStateVersion(ctx, "net-p")
		return pstate{len(rules), r, sv}
	}
	before := snap()
	const bulkPath = "/api/v1/reviews/bulk-dismiss"
	filterBody := map[string]any{"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1", "target_type": "domain", "older_than_sec": 3600}, "reason": "known noise"}

	// Read-only and cross-network callers: 403. MCP tool hidden from read-only.
	if code, _, out := hc.do(http.MethodPost, "reader-secret", bulkPath, "", filterBody); code != http.StatusForbidden {
		t.Fatalf("reader bulk: want 403, got %d %v", code, out)
	}
	cross := map[string]any{"network_id": "net-q", "confirm_all_in_network": true, "reason": "x"}
	if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "", cross); code != http.StatusForbidden {
		t.Fatalf("cross-network bulk: want 403, got %d %v", code, out)
	}
	toolNames := func(token string) map[string]bool {
		res, _ := callMCPRaw(t, srv.URL+"/mcp", token, "tools/list", map[string]any{})["result"].(map[string]any)
		names := map[string]bool{}
		for _, tl := range res["tools"].([]any) {
			names[tl.(map[string]any)["name"].(string)] = true
		}
		return names
	}
	if toolNames("reader-secret")["bulk_dismiss_reviews"] || !toolNames("triage-secret")["bulk_dismiss_reviews"] {
		t.Fatal("bulk_dismiss_reviews MCP visibility wrong")
	}
	if out := callMCPRaw(t, srv.URL+"/mcp", "reader-secret", "tools/call", map[string]any{"name": "bulk_dismiss_reviews",
		"arguments": map[string]any{"network_id": "net-p", "confirm_all_in_network": true, "reason": "x"}}); out["error"] == nil {
		t.Fatalf("reader MCP bulk must fail: %v", out)
	}

	// Validation: empty filter, mixed modes, caps.
	for name, body := range map[string]map[string]any{
		"empty filter":  {"network_id": "net-p", "reason": "x"},
		"empty object":  {"network_id": "net-p", "filter": map[string]any{}, "reason": "x"},
		"mixed modes":   {"network_id": "net-p", "review_ids": []string{rawA.ID}, "filter": map[string]any{"host_id": "ws-1"}, "reason": "x"},
		"limit cap":     {"network_id": "net-p", "confirm_all_in_network": true, "limit": 501, "reason": "x"},
		"bad type":      {"network_id": "net-p", "filter": map[string]any{"target_type": "url"}, "reason": "x"},
		"no reason":     {"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1"}},
		"allow smuggle": {"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1"}, "action": "approve", "reason": "x"},
	} {
		if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "", body); code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d %v", name, code, out)
		}
	}
	tooMany := make([]string, policy.BulkDismissMaxIDs+1)
	for i := range tooMany {
		tooMany[i] = store.NewID()
	}
	if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "", map[string]any{"network_id": "net-p", "review_ids": tooMany, "reason": "x"}); code != http.StatusBadRequest {
		t.Fatalf("too many ids: want 400, got %d %v", code, out)
	}

	// Dry run: exact count + samples, zero writes.
	auditsBefore := len(bulkAudits())
	dry := map[string]any{"dry_run": true}
	for k, v := range filterBody {
		dry[k] = v
	}
	delete(dry, "reason")
	code, _, out = hc.do(http.MethodPost, "triage-secret", bulkPath, "", dry)
	if code != http.StatusOK || out["dry_run"] != true || out["matched_count"] != float64(3) || out["selected_count"] != float64(3) ||
		len(out["sample_ids"].([]any)) != 3 || out["requires_confirmation"] != false {
		t.Fatalf("dry run: %d %v", code, out)
	}
	for _, it := range oldDomain {
		if s, _ := reviewStatus("net-p", it.ID); s != "needs_human" {
			t.Fatalf("dry run mutated review %s: %s", it.ID, s)
		}
	}
	if len(bulkAudits()) != auditsBefore {
		t.Fatal("dry run wrote an audit entry")
	}

	// expected_count drift guard: 409.
	stale := map[string]any{"expected_count": 2}
	for k, v := range filterBody {
		stale[k] = v
	}
	if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "", stale); code != http.StatusConflict || out["code"] != "stale_review" {
		t.Fatalf("expected_count mismatch: want 409, got %d %v", code, out)
	}

	// Execute with idempotency, then replay and conflict.
	exec1 := map[string]any{"expected_count": 3}
	for k, v := range filterBody {
		exec1[k] = v
	}
	code, _, first := hc.do(http.MethodPost, "triage-secret", bulkPath, "bulk-1", exec1)
	if code != http.StatusOK || first["dismissed_count"] != float64(3) || first["policy_changed"] != false || first["audit_id"] == "" {
		t.Fatalf("bulk execute: %d %v", code, first)
	}
	for _, it := range oldDomain {
		if s, r := reviewStatus("net-p", it.ID); s != "suppressed" || r != policy.ResolveDismiss {
			t.Fatalf("review %s after bulk: %s/%s", it.ID, s, r)
		}
	}
	if s, _ := reviewStatus("net-p", freshDomain.ID); s != "needs_human" {
		t.Fatalf("older_than_sec not honored: fresh review is %s", s)
	}
	code, h2, replay := hc.do(http.MethodPost, "triage-secret", bulkPath, "bulk-1", exec1)
	if code != http.StatusOK || h2.Get("Idempotent-Replayed") != "true" || replay["audit_id"] != first["audit_id"] || replay["replayed"] != true {
		t.Fatalf("bulk replay: %d %v %v", code, h2, replay)
	}
	changed := map[string]any{"network_id": "net-p", "filter": map[string]any{"host_id": "ws-1"}, "reason": "different"}
	if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "bulk-1", changed); code != http.StatusConflict || out["code"] != "idempotency_conflict" {
		t.Fatalf("bulk idempotency conflict: want 409, got %d %v", code, out)
	}
	audits := bulkAudits()
	if len(audits) != auditsBefore+1 {
		t.Fatalf("want exactly one new bulk audit entry, got %d", len(audits)-auditsBefore)
	}
	var nv map[string]any
	_ = json.Unmarshal([]byte(audits[0].NewValueJSON), &nv)
	if audits[0].ActorID == "" || audits[0].Reason != "known noise" || nv["dismissed_count"] != float64(3) || nv["selection"] == nil {
		t.Fatalf("bulk audit entry: %+v %v", audits[0], nv)
	}

	// Explicit ids (via MCP, triage token): other-network id is skipped, never touched.
	res := callMCPTool(t, srv.URL+"/mcp", "triage-secret", "bulk_dismiss_reviews", map[string]any{"network_id": "net-p",
		"review_ids": []string{rawA.ID, rawB.ID, otherNet.ID, rawA.ID}, "reason": "raw ip noise", "idempotency_key": "mcp-bulk-1"})
	if !strings.Contains(res, `\"dismissed_count\":2`) || !strings.Contains(res, otherNet.ID) {
		t.Fatalf("MCP id-mode bulk: %s", res)
	}
	if s, _ := reviewStatus("net-q", otherNet.ID); s != "needs_human" {
		t.Fatalf("cross-network review was touched: %s", s)
	}
	if s, _ := reviewStatus("net-p", rawB.ID); s != "suppressed" {
		t.Fatalf("raw ip review not dismissed: %s", s)
	}

	// Protected host: dry run flags it, execute without token -> 428, then commit.
	protBody := map[string]any{"network_id": "net-p", "filter": map[string]any{"host_id": "srv-1"}, "reason": "srv noise"}
	code, _, pdry := hc.do(http.MethodPost, "admin-secret", bulkPath, "", map[string]any{"network_id": "net-p", "filter": map[string]any{"host_id": "srv-1"}, "dry_run": true})
	if code != http.StatusOK || pdry["requires_confirmation"] != true || pdry["confirmation_token"] == "" {
		t.Fatalf("protected dry run: %d %v", code, pdry)
	}
	code, _, out = hc.do(http.MethodPost, "admin-secret", bulkPath, "", protBody)
	if code != http.StatusPreconditionRequired || out["code"] != "confirmation_required" {
		t.Fatalf("protected bulk: want 428, got %d %v", code, out)
	}
	if s, _ := reviewStatus("net-p", protNoise.ID); s != "needs_human" {
		t.Fatalf("428 path mutated protected review: %s", s)
	}
	// A token issued to another principal is refused.
	wrong := map[string]any{"confirmation_token": pdry["confirmation_token"]}
	for k, v := range protBody {
		wrong[k] = v
	}
	if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "", wrong); code != http.StatusConflict || out["code"] != "confirmation_invalid" {
		t.Fatalf("foreign confirmation token: want 409, got %d %v", code, out)
	}
	if code, _, out := hc.do(http.MethodPost, "admin-secret", bulkPath, "", wrong); code != http.StatusOK || out["dismissed_count"] != float64(1) {
		t.Fatalf("protected bulk commit with dry-run token: %d %v", code, out)
	}

	// Policy is untouched by every bulk action.
	if after := snap(); after != before {
		t.Fatalf("bulk dismiss changed policy state: before %+v after %+v", before, after)
	}
	// Nothing left to dismiss for a narrow filter -> 404.
	if code, _, out := hc.do(http.MethodPost, "triage-secret", bulkPath, "", map[string]any{"network_id": "net-p",
		"filter": map[string]any{"host_id": "srv-1"}, "reason": "again"}); code != http.StatusNotFound {
		t.Fatalf("empty selection: want 404, got %d %v", code, out)
	}
	// The inbox filter used by the console honors target_type.
	code, _, list := hc.do(http.MethodGet, "reader-secret", "/api/v1/reviews?network_id=net-p&target_type=raw_ip", "", nil)
	items, _ := list["items"].([]any)
	if code != http.StatusOK || len(items) != 2 {
		t.Fatalf("reviews?target_type=raw_ip: %d %d items", code, len(items))
	}
	for _, it := range items {
		if it.(map[string]any)["target_type"] != "raw_ip" {
			t.Fatalf("target_type filter leaked %v", it)
		}
	}
}

// TestConsoleHostDeleteUI runs the headless Delete Host Console regression
// (impact preview, typed confirmation, DELETE with token, 409 handling) and
// the review-drawer blank l4_proto round-trip (Issue #15).
func TestConsoleHostDeleteUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping console delete-host test")
	}
	out, err := exec.Command(node, filepath.Join("web", "host_delete_ui_test.mjs")).CombinedOutput()
	if err != nil {
		t.Fatalf("node internal/web/host_delete_ui_test.mjs: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "host delete ui: ok") {
		t.Fatalf("unexpected delete-host UI test output: %s", out)
	}
}

// TestConsoleUIPolish runs the headless Issue #29 regression (Review drawer
// origin / direction / last occurrence / resolved domains, Host Detail glance
// card, Suppress signature_prefix, Flow Exemption dst_cidrs).
func TestConsoleUIPolish(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping console UI polish test")
	}
	out, err := exec.Command(node, filepath.Join("web", "ui_polish_test.mjs")).CombinedOutput()
	if err != nil {
		t.Fatalf("node internal/web/ui_polish_test.mjs: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ui polish: ok") {
		t.Fatalf("unexpected UI polish test output: %s", out)
	}
}
