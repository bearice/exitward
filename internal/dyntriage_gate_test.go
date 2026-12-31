package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	edge "github.com/bearice/exitward/internal/agent"
	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// dynEnv is a full server stack (correlator + policy + REST + MCP) on one store.
type dynEnv struct {
	st    store.Store
	cfg   *config.ServerConfig
	auth  *authz.Authorizer
	cor   *correlator.Engine
	svc   *policy.Service
	srv   *httptest.Server
	hc    supHTTP
	clock atomic.Pointer[time.Time]
	seq   int64
	now   time.Time
}

func dynConfig() *config.ServerConfig {
	cfg := phase2Config()
	cfg.Networks = append(cfg.Networks, config.NetworkConfig{ID: "net-q", Name: "Other Segment", LocalCIDRs: []string{"2001:db8:2::/64"}})
	cfg.StaticHosts = append(cfg.StaticHosts,
		config.StaticHostConfig{ID: "ws-2", NetworkID: "net-p", DisplayName: "Workstation 2", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.23"}},
		config.StaticHostConfig{ID: "q-1", NetworkID: "net-q", DisplayName: "Other Host", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"2001:db8:2::10"}})
	cfg.Agents = append(cfg.Agents, config.AgentCredConfig{ID: "gw-q", NetworkID: "net-q", Name: "GW Q", Role: "ingest_only", Token: "agent-q-secret"})
	cfg.APITokens = append(cfg.APITokens,
		config.APITokenConfig{ID: "tok-triage", Principal: "triager", Token: "triage-secret", NetworkIDs: []string{"net-p"}, Capabilities: []string{"read", "triage"}},
		config.APITokenConfig{ID: "tok-admin-q", Principal: "admin-q", Token: "admin-q-secret", NetworkIDs: []string{"net-q"}, Capabilities: []string{"read", "policy_admin"}})
	// YAML defaults the DB settings fall back to.
	cfg.Triage.SuppressQUICNoSNI = true
	cfg.Triage.Beacon.MinSamples = 12
	return cfg
}

func newDynEnv(t *testing.T, st store.Store) *dynEnv {
	t.Helper()
	cfg := dynConfig()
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

func (e *dynEnv) advance(d time.Duration) {
	n := e.clock.Load().Add(d)
	e.clock.Store(&n)
}

func (e *dynEnv) send(t *testing.T, events ...protocol.TelemetryEvent) {
	t.Helper()
	e.seq++
	hash, err := protocol.ComputeEventsHash(events)
	if err != nil {
		t.Fatal(err)
	}
	agent := &authz.AgentPrincipal{AgentID: "gw-p", NetworkID: "net-p", Name: "GW P", Role: "ingest_only"}
	if _, err := e.cor.ProcessBatch(context.Background(), agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-dyn",
		BatchSeq: e.seq, PayloadSHA256: hash, SentAt: e.now, Events: events}); err != nil {
		t.Fatalf("ProcessBatch seq=%d: %v", e.seq, err)
	}
}

func (e *dynEnv) flow(id, src, dst, proto string, srcPort, dstPort int) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: id, SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: id, ObservedAt: e.now,
		Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: srcPort, DstIP: dst, DstPort: dstPort, L4Proto: proto, BytesOut: 1200, BytesIn: 900, DurationSec: 5,
			StartedAt: e.now, EndedAt: e.now, State: "closed"}}
}

func (e *dynEnv) reviewsFor(t *testing.T, host, target string) []store.ReviewItemRecord {
	t.Helper()
	items, err := e.st.ListReviewItems(context.Background(), store.ReviewQuery{NetworkIDs: []string{"net-p"}, HostID: host, Target: target, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func (e *dynEnv) baselineExists(t *testing.T, host, target, proto string, port int) bool {
	t.Helper()
	ok, err := e.st.BaselineExists(context.Background(), "net-p", host, "raw_ip", target, proto, port)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

type policySnap struct {
	rules    int
	revision int64
	sv       int64
}

func (e *dynEnv) policySnapshot(t *testing.T) policySnap {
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

func (e *dynEnv) auditActions(t *testing.T) map[string]int {
	t.Helper()
	logs, err := e.st.ListAuditLog(context.Background(), []string{"net-p"}, 200)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, l := range logs {
		out[l.Action]++
	}
	return out
}

// confirm completes a 428 two-step confirmation and returns the final response.
func (e *dynEnv) confirm(t *testing.T, method, token, path string, body map[string]any, wantStatus int) map[string]any {
	t.Helper()
	code, _, out := e.hc.do(method, token, path, "", body)
	if code != http.StatusPreconditionRequired || out["code"] != "confirmation_required" {
		t.Fatalf("%s %s: want 428 confirmation_required, got %d %v", method, path, code, out)
	}
	pv, _ := out["preview"].(map[string]any)
	tok, _ := pv["confirmation_token"].(string)
	if tok == "" || pv["policy_changed"] != false {
		t.Fatalf("bad preview %v", pv)
	}
	b := map[string]any{}
	for k, v := range body {
		b[k] = v
	}
	b["confirmation_token"] = tok
	code, _, out = e.hc.do(method, token, path, "", b)
	if code != wantStatus {
		t.Fatalf("%s %s confirmed: want %d, got %d %v", method, path, wantStatus, code, out)
	}
	// The one-time nonce cannot be replayed.
	if code2, _, out2 := e.hc.do(method, token, path, "", b); code2 != http.StatusConflict && code2 != http.StatusNotFound {
		t.Fatalf("confirmation token replay: want 409/404, got %d %v", code2, out2)
	}
	return out
}

func objID(t *testing.T, res map[string]any, key string) string {
	t.Helper()
	o, _ := res[key].(map[string]any)
	id, _ := o["id"].(string)
	if id == "" {
		t.Fatalf("no %s.id in %v", key, res)
	}
	return id
}

// ---------------------------------------------------------------- flow exemptions

func TestFlowExemptionGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runFlowExemptionGate(t, st) })
	}
}

func runFlowExemptionGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newDynEnv(t, st)
	adminP, _ := e.auth.AuthenticateAPI("admin-secret", time.Now().UTC())
	if _, err := e.svc.Apply(ctx, adminP, policy.Request{Operation: policy.OpUpsertRule, NetworkID: "net-p",
		Rule: hostRule("ws-1", "deny", "known-bad.example.org", 443), Reason: "seed"}); err != nil {
		t.Fatal(err)
	}
	before := e.policySnapshot(t)

	// Baseline behaviour: an unexplained high-port UDP raw-IP flow raises a review.
	e.send(t, e.flow("f-pre", "192.0.2.21", "198.51.100.50", "udp", 40000, 30400))
	if len(e.reviewsFor(t, "ws-1", "198.51.100.50")) != 1 {
		t.Fatal("pre-exemption raw_ip flow should raise a review")
	}

	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-1", "proto": "udp",
			"dst_port_ranges": []string{"30300-30599"}, "reason": "game client P2P"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}

	// RBAC: read-only and triage tokens are refused; out-of-scope network is refused.
	for _, tok := range []string{"reader-secret", "triage-secret"} {
		if code, _, out := e.hc.do("POST", tok, "/api/v1/exemptions", "", body(nil)); code != http.StatusForbidden {
			t.Fatalf("%s create: want 403, got %d %v", tok, code, out)
		}
	}
	if code, _, out := e.hc.do("POST", "admin-q-secret", "/api/v1/exemptions", "", body(nil)); code != http.StatusForbidden {
		t.Fatalf("cross-network admin create: want 403, got %d %v", code, out)
	}
	// Validation: a DB exemption must narrow by port; ranges must be sane; host must exist.
	for i, bad := range []map[string]any{
		body(map[string]any{"dst_port_ranges": []string{}}),
		body(map[string]any{"dst_port_ranges": []string{"0-65535"}}),
		body(map[string]any{"dst_port_ranges": []string{"900-100"}}),
		body(map[string]any{"proto": "sctp"}),
		body(map[string]any{"scope_type": "role", "scope_id": "pirate"}),
		body(map[string]any{"scope_type": "network", "scope_id": "net-q"}),
		body(map[string]any{"reason": ""}),
	} {
		if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", bad); code != http.StatusBadRequest {
			t.Fatalf("bad exemption %d: want 400, got %d %v", i, code, out)
		}
	}
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", body(map[string]any{"scope_id": "nope"})); code != http.StatusNotFound {
		t.Fatalf("unknown host: want 404, got %d %v", code, out)
	}

	// Create (idempotent).
	code, _, created := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "idem-ex-1", body(nil))
	if code != http.StatusCreated || created["policy_changed"] != false {
		t.Fatalf("create exemption: %d %v", code, created)
	}
	exID := objID(t, created, "flow_exemption")
	code, hdr, replay := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "idem-ex-1", body(nil))
	if code != http.StatusOK || hdr.Get("Idempotent-Replayed") != "true" || objID(t, replay, "flow_exemption") != exID {
		t.Fatalf("idempotent replay: %d %v", code, replay)
	}
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "idem-ex-1", body(map[string]any{"reason": "different"})); code != http.StatusConflict {
		t.Fatalf("idempotency key reuse with different body: want 409, got %d %v", code, out)
	}

	// Hot application: the next batch sees the exemption (no restart), with
	// skip_baseline defaulting to true -> no review and no baseline.
	e.send(t, e.flow("f-ex-1", "192.0.2.21", "198.51.100.51", "udp", 40000, 30401))
	if n := len(e.reviewsFor(t, "ws-1", "198.51.100.51")); n != 0 {
		t.Fatalf("exempt flow raised %d reviews", n)
	}
	if e.baselineExists(t, "ws-1", "198.51.100.51", "udp", 30401) {
		t.Fatal("skip_baseline exemption must not baseline")
	}
	// Scope is strict: same flow from ws-2 is not exempt.
	e.send(t, e.flow("f-ex-2", "192.0.2.23", "198.51.100.52", "udp", 40000, 30402))
	if len(e.reviewsFor(t, "ws-2", "198.51.100.52")) != 1 {
		t.Fatal("host-scoped exemption leaked to another host")
	}
	// Port outside the range is not exempt.
	e.send(t, e.flow("f-ex-3", "192.0.2.21", "198.51.100.53", "udp", 40000, 30600))
	if len(e.reviewsFor(t, "ws-1", "198.51.100.53")) != 1 {
		t.Fatal("exemption matched a port outside its range")
	}

	// skip_baseline=false records the baseline but never raises a review.
	code, _, rec := e.hc.do("POST", "admin-secret", "/api/v1/exemptions", "", map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-2",
		"proto": "tcp", "dst_ports": []int{8333}, "skip_baseline": false, "reason": "node"})
	if code != http.StatusCreated {
		t.Fatalf("create baseline-recording exemption: %d %v", code, rec)
	}
	e.send(t, e.flow("f-ex-4", "192.0.2.23", "198.51.100.54", "tcp", 50000, 8333))
	if len(e.reviewsFor(t, "ws-2", "198.51.100.54")) != 0 || !e.baselineExists(t, "ws-2", "198.51.100.54", "tcp", 8333) {
		t.Fatal("skip_baseline=false exemption should baseline without review")
	}

	// Protected scopes require the Phase 2 HMAC two-step confirmation.
	protected := e.confirm(t, "POST", "admin-secret", "/api/v1/exemptions", map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "srv-1",
		"proto": "udp", "dst_ports": []int{5353}, "reason": "mdns"}, http.StatusCreated)
	protID := objID(t, protected, "flow_exemption")
	e.confirm(t, "POST", "admin-secret", "/api/v1/exemptions", map[string]any{"network_id": "net-p", "scope_type": "network",
		"proto": "udp", "dst_ports": []int{1900}, "reason": "ssdp"}, http.StatusCreated)
	e.confirm(t, "POST", "admin-secret", "/api/v1/exemptions", map[string]any{"network_id": "net-p", "scope_type": "role", "scope_id": "iot",
		"proto": "udp", "dst_ports": []int{6667}, "reason": "iot cloud"}, http.StatusCreated)
	// Role scope of a protected host's role is indirect impact: also confirmed.
	e.confirm(t, "POST", "admin-secret", "/api/v1/exemptions", map[string]any{"network_id": "net-p", "scope_type": "role", "scope_id": "server",
		"proto": "tcp", "dst_ports": []int{9100}, "reason": "exporter"}, http.StatusCreated)
	// Network scope applies to every host in the network on the next batch.
	e.send(t, e.flow("f-net", "192.0.2.23", "198.51.100.55", "udp", 40000, 1900))
	if len(e.reviewsFor(t, "ws-2", "198.51.100.55")) != 0 {
		t.Fatal("network-scoped exemption not applied")
	}

	// Listing: host filter, inactive toggle; reader can list.
	code, _, list := e.hc.do("GET", "reader-secret", "/api/v1/exemptions?network_id=net-p&host_id=ws-1", "", nil)
	if code != http.StatusOK || len(list["exemptions"].([]any)) != 1 {
		t.Fatalf("list host exemptions: %d %v", code, list)
	}
	if code, _, out := e.hc.do("GET", "reader-secret", "/api/v1/exemptions?network_id=net-q", "", nil); code != http.StatusForbidden {
		t.Fatalf("list out-of-scope network: want 403, got %d %v", code, out)
	}

	// Revoke: reader refused (403 before existence probe), protected needs confirmation.
	if code, _, out := e.hc.do("DELETE", "reader-secret", "/api/v1/exemptions/"+exID, "", nil); code != http.StatusForbidden {
		t.Fatalf("reader revoke: want 403, got %d %v", code, out)
	}
	if code, _, out := e.hc.do("DELETE", "admin-q-secret", "/api/v1/exemptions/"+exID, "", nil); code != http.StatusNotFound {
		t.Fatalf("cross-network revoke must not find the exemption: got %d %v", code, out)
	}
	code, _, revoked := e.hc.do("DELETE", "admin-secret", "/api/v1/exemptions/"+exID, "", map[string]any{"reason": "game uninstalled"})
	if code != http.StatusOK {
		t.Fatalf("revoke: %d %v", code, revoked)
	}
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/exemptions/"+exID+"/revoke", "", map[string]any{"network_id": "net-p"}); code != http.StatusNotFound {
		t.Fatalf("double revoke: want 404, got %d %v", code, out)
	}
	e.confirm(t, "POST", "admin-secret", "/api/v1/exemptions/"+protID+"/revoke", map[string]any{"network_id": "net-p", "reason": "done"}, http.StatusOK)
	// Revocation applies to the next batch.
	e.send(t, e.flow("f-post", "192.0.2.21", "198.51.100.56", "udp", 40000, 30405))
	if len(e.reviewsFor(t, "ws-1", "198.51.100.56")) != 1 {
		t.Fatal("revoked exemption still applied")
	}

	// Expiry reaper: no-op when nothing elapsed, then revokes exactly the elapsed one.
	if n, err := e.svc.ReapExpiredFlowExemptions(ctx); err != nil || n != 0 {
		t.Fatalf("reaper with nothing elapsed: n=%d err=%v", n, err)
	}
	p := e.principalFor(t, "admin-secret")
	ttl, err := e.svc.CreateFlowExemption(ctx, p, policy.TriageRequest{NetworkID: "net-p", Reason: "temporary",
		Exemption: &dyntriage.ExemptionSpec{ScopeType: "host", ScopeID: "ws-2", Proto: "udp", DstPorts: []int{27015}, TTLSec: 60}})
	if err != nil || ttl.FlowExemption.ExpiresAt == nil {
		t.Fatalf("ttl exemption: %+v %v", ttl, err)
	}
	e.advance(2 * time.Minute)
	if n, err := e.svc.ReapExpiredFlowExemptions(ctx); err != nil || n != 1 {
		t.Fatalf("reaper: n=%d err=%v", n, err)
	}
	if n, _ := e.svc.ReapExpiredFlowExemptions(ctx); n != 0 {
		t.Fatalf("second reap n=%d", n)
	}
	got, err := st.GetFlowExemption(ctx, "net-p", ttl.FlowExemption.ID)
	if err != nil || got.RevokedAt == nil || got.RevokedBy != "expiry-reaper" {
		t.Fatalf("expired exemption: %+v %v", got, err)
	}
	code, _, all := e.hc.do("GET", "admin-secret", "/api/v1/exemptions?network_id=net-p&include_inactive=true", "", nil)
	if code != http.StatusOK || len(all["exemptions"].([]any)) != 7 {
		t.Fatalf("include_inactive list: %d %d", code, len(all["exemptions"].([]any)))
	}

	acts := e.auditActions(t)
	if acts[policy.OpCreateFlowExemption] != 7 || acts[policy.OpRevokeFlowExemption] != 2 || acts["expire_flow_exemptions"] != 1 {
		t.Fatalf("audit actions: %v", acts)
	}
	if after := e.policySnapshot(t); after != before {
		t.Fatalf("flow exemption lifecycle touched egress policy: before %+v after %+v", before, after)
	}

	// MCP: write tools hidden from read-only tokens; admin can list and create.
	toolNames := func(token string) []string {
		out := callMCPRaw(t, e.srv.URL+"/mcp", token, "tools/list", map[string]any{})
		res, _ := out["result"].(map[string]any)
		var names []string
		for _, tl := range res["tools"].([]any) {
			names = append(names, tl.(map[string]any)["name"].(string))
		}
		return names
	}
	readerTools, adminTools := toolNames("reader-secret"), toolNames("admin-secret")
	for _, n := range []string{"create_flow_exemption", "revoke_flow_exemption", "update_triage_settings", "create_agent_alert_filter", "revoke_agent_alert_filter"} {
		if contains(readerTools, n) {
			t.Fatalf("read-only token sees write tool %s", n)
		}
		if !contains(adminTools, n) {
			t.Fatalf("admin token missing tool %s", n)
		}
	}
	for _, n := range []string{"list_flow_exemptions", "get_triage_settings", "list_agent_alert_filters"} {
		if !contains(readerTools, n) {
			t.Fatalf("reader missing %s", n)
		}
	}
	if out := callMCPTool(t, e.srv.URL+"/mcp", "reader-secret", "list_flow_exemptions", map[string]any{"network_id": "net-p"}); !strings.Contains(out, "ws-2") {
		t.Fatalf("mcp list_flow_exemptions: %s", out)
	}
	if out := callMCPTool(t, e.srv.URL+"/mcp", "admin-secret", "create_flow_exemption", map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-2",
		"proto": "udp", "src_ports": []int{4929}, "reason": "mcp"}); !strings.Contains(out, "create flow exemption") {
		t.Fatalf("mcp create_flow_exemption: %s", out)
	}
	if out := callMCPRaw(t, e.srv.URL+"/mcp", "reader-secret", "tools/call", map[string]any{"name": "create_flow_exemption",
		"arguments": map[string]any{"network_id": "net-p", "scope_type": "host", "scope_id": "ws-2", "proto": "udp", "src_ports": []int{4929}, "reason": "x"}}); out["error"] == nil {
		t.Fatalf("reader mcp create must fail: %v", out)
	}
	if after := e.policySnapshot(t); after != before {
		t.Fatalf("MCP exemption touched egress policy")
	}
}

func (e *dynEnv) principalFor(t *testing.T, token string) *authz.Principal {
	t.Helper()
	p, err := e.auth.AuthenticateAPI(token, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------------------------------------------------------------- merge + GC

func TestFlowExemptionMergeAndGCGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			e := newDynEnv(t, st)
			p := e.principalFor(t, "admin-secret")
			now := time.Now().UTC()
			old := now.AddDate(0, 0, -30)
			for _, id := range []string{"mac-02005e0000aa", "unknown-keep-exempt", "unknown-gc-bare"} {
				if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: "net-p", CreatedAt: old, UpdatedAt: old}); err != nil {
					t.Fatal(err)
				}
			}
			mk := func(host string, port int) string {
				t.Helper()
				res, err := e.svc.CreateFlowExemption(ctx, p, policy.TriageRequest{NetworkID: "net-p", Reason: "p2p",
					Exemption: &dyntriage.ExemptionSpec{ScopeType: "host", ScopeID: host, Proto: "udp", DstPorts: []int{port}}})
				if err != nil {
					t.Fatal(err)
				}
				return res.FlowExemption.ID
			}
			mergedID := mk("mac-02005e0000aa", 3478)
			keepID := mk("unknown-keep-exempt", 3479)

			// Orphan GC must keep an otherwise-unreferenced host that owns an exemption.
			stats, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.GetHost(ctx, "net-p", "unknown-gc-bare"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("bare orphan should be collected (stats %+v): %v", stats, err)
			}
			for _, id := range []string{"unknown-keep-exempt", "mac-02005e0000aa"} {
				if _, err := st.GetHost(ctx, "net-p", id); err != nil {
					t.Fatalf("%s owns a flow exemption and must survive GC: %v", id, err)
				}
			}
			if r, err := st.GetFlowExemption(ctx, "net-p", keepID); err != nil || r.ScopeID != "unknown-keep-exempt" {
				t.Fatalf("kept exemption: %+v %v", r, err)
			}

			// Merge: the host-scoped exemption follows the merge target.
			var ms store.MergeHostStats
			if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				var err error
				ms, err = tx.MergeHost(ctx, "net-p", "mac-02005e0000aa", "ws-2", now)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if ms.ExemptionsMoved != 1 || !ms.SourceHostDelete {
				t.Fatalf("merge stats: %+v", ms)
			}
			r, err := st.GetFlowExemption(ctx, "net-p", mergedID)
			if err != nil || r.ScopeID != "ws-2" || r.ScopeType != "host" {
				t.Fatalf("exemption after merge: %+v %v", r, err)
			}
			items, err := st.ListFlowExemptions(ctx, store.FlowExemptionQuery{NetworkIDs: []string{"net-p"}, HostID: "ws-2"})
			if err != nil || len(items) != 1 || items[0].ID != mergedID {
				t.Fatalf("host listing after merge: %+v %v", items, err)
			}
			// And the correlator now applies it to the merge target.
			e.send(t, e.flow("f-merged", "192.0.2.23", "198.51.100.60", "udp", 40000, 3478))
			if len(e.reviewsFor(t, "ws-2", "198.51.100.60")) != 0 {
				t.Fatal("merged exemption not applied to target host")
			}
		})
	}
}

// ---------------------------------------------------------------- per-batch query budget

type dynCountingStore struct {
	store.Store
	exemptCalls   atomic.Int32
	settingsCalls atomic.Int32
}

func (c *dynCountingStore) ListActiveFlowExemptions(ctx context.Context, networkID string, now time.Time) ([]store.FlowExemptionRecord, error) {
	c.exemptCalls.Add(1)
	return c.Store.ListActiveFlowExemptions(ctx, networkID, now)
}

func (c *dynCountingStore) GetNetworkTriageSettings(ctx context.Context, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	c.settingsCalls.Add(1)
	return c.Store.GetNetworkTriageSettings(ctx, networkID)
}

// TestDynamicTriageBatchQueryBudget proves exemptions and triage settings
// cost at most one query each per ingest batch (no per-event N+1).
func TestDynamicTriageBatchQueryBudget(t *testing.T) {
	for _, base := range openTestStores(t) {
		t.Run(base.Driver(), func(t *testing.T) {
			ctx := context.Background()
			st := &dynCountingStore{Store: base}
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
					id := prefix + string(rune('a'+i))
					evs = append(evs, protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: id, SensorInstanceID: "s", SensorRunID: "r", SensorFlowID: id, ObservedAt: now,
						Flow: &protocol.FlowSummary{SrcIP: "192.0.2.21", SrcPort: 40000 + i, DstIP: "198.51.100." + itoa(100+i), DstPort: 30400, L4Proto: "udp",
							BytesOut: 100, BytesIn: 100, DurationSec: 1, StartedAt: now, EndedAt: now, State: "closed"}})
				}
				hash, _ := protocol.ComputeEventsHash(evs)
				if _, err := cor.ProcessBatch(ctx, agent, &protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "ep-dyn-burst", BatchSeq: seq,
					PayloadSHA256: hash, SentAt: now, Events: evs}); err != nil {
					t.Fatal(err)
				}
			}
			burst(1, "b1-")
			if e, s := st.exemptCalls.Load(), st.settingsCalls.Load(); e != 1 || s != 1 {
				t.Fatalf("batch 1: %d exemption / %d settings queries, want 1/1", e, s)
			}
			burst(2, "b2-")
			if e, s := st.exemptCalls.Load(), st.settingsCalls.Load(); e != 2 || s != 2 {
				t.Fatalf("batch 2: %d exemption / %d settings queries, want 2/2", e, s)
			}
		})
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// ---------------------------------------------------------------- triage settings

func TestTriageSettingsGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runTriageSettingsGate(t, st) })
	}
}

func runTriageSettingsGate(t *testing.T, st store.Store) {
	e := newDynEnv(t, st)
	before := e.policySnapshot(t)
	settings := func(token, net string) (int, map[string]any) {
		code, _, out := e.hc.do("GET", token, "/api/v1/networks/"+net+"/triage-settings", "", nil)
		v, _ := out["triage_settings"].(map[string]any)
		return code, v
	}

	// No DB row: clean YAML fallback.
	code, v := settings("reader-secret", "net-p")
	if code != http.StatusOK || v["source"] != "yaml" {
		t.Fatalf("initial settings: %d %v", code, v)
	}
	eff := v["effective"].(map[string]any)
	if eff["suppress_quic_no_sni"] != true || eff["beacon"].(map[string]any)["min_samples"] != float64(12) || eff["beacon"].(map[string]any)["max_cv"] != 0.15 {
		t.Fatalf("YAML defaults not reflected: %v", eff)
	}
	if code, _ := settings("reader-secret", "net-q"); code != http.StatusForbidden {
		t.Fatalf("out-of-scope settings read: want 403, got %d", code)
	}

	// Before any override, raw-IP udp/123 raises a review (no low-risk ports in YAML).
	e.send(t, e.flow("ntp-pre", "192.0.2.21", "198.51.100.70", "udp", 50000, 123))
	if len(e.reviewsFor(t, "ws-1", "198.51.100.70")) != 1 {
		t.Fatal("pre-override udp/123 should raise a raw_ip review")
	}

	put := func(token string, body map[string]any, idem string) (int, map[string]any) {
		code, _, out := e.hc.do("PUT", token, "/api/v1/networks/net-p/triage-settings", idem, body)
		return code, out
	}
	good := map[string]any{"settings": map[string]any{
		"raw_ip_low_risk_ports": []map[string]any{{"proto": "UDP", "dst_port": 123}},
		"suppress_quic_no_sni":  false,
		"beacon":                map[string]any{"score_threshold": 0.9, "enabled": true},
	}, "reason": "ntp pool + quic visibility"}
	for _, tok := range []string{"reader-secret", "triage-secret", "admin-q-secret"} {
		if code, out := put(tok, good, ""); code != http.StatusForbidden {
			t.Fatalf("%s PUT: want 403, got %d %v", tok, code, out)
		}
	}
	for i, bad := range []map[string]any{
		{"settings": map[string]any{"beacon": map[string]any{"score_threshold": 2}}, "reason": "x"},
		{"settings": map[string]any{"beacon": map[string]any{"min_samples": 1}}, "reason": "x"},
		{"settings": map[string]any{"raw_ip_low_risk_ports": []map[string]any{{"proto": "tcp", "dst_port": 70000}}}, "reason": "x"},
		{"settings": map[string]any{"raw_ip_low_risk_ports": []map[string]any{{"proto": "gre", "dst_port": 1}}}, "reason": "x"},
		{"settings": map[string]any{"suppress_quic_no_sni": true}, "reason": ""},
		{"reason": "missing settings"},
	} {
		if code, out := put("admin-secret", bad, ""); code != http.StatusBadRequest {
			t.Fatalf("bad settings %d: want 400, got %d %v", i, code, out)
		}
	}
	if code, out := put("admin-secret", map[string]any{"settings": map[string]any{"unknown_knob": true}, "reason": "x"}, ""); code != http.StatusBadRequest {
		t.Fatalf("unknown field: want 400, got %d %v", code, out)
	}
	code, res := put("admin-secret", good, "idem-ts-1")
	if code != http.StatusOK || res["policy_changed"] != false {
		t.Fatalf("PUT settings: %d %v", code, res)
	}
	if code, out := put("admin-secret", good, "idem-ts-1"); code != http.StatusOK || out["replayed"] != true {
		t.Fatalf("idempotent PUT replay: %d %v", code, out)
	}
	code, v = settings("reader-secret", "net-p")
	eff = v["effective"].(map[string]any)
	def := v["defaults"].(map[string]any)
	if code != http.StatusOK || v["source"] != "db" || v["updated_by"] == "" || eff["suppress_quic_no_sni"] != false || def["suppress_quic_no_sni"] != true ||
		eff["beacon"].(map[string]any)["score_threshold"] != 0.9 || eff["beacon"].(map[string]any)["min_samples"] != float64(12) {
		t.Fatalf("settings after PUT: %v", v)
	}

	// Live: the next batch uses the new low-risk port (baseline, no review).
	e.send(t, e.flow("ntp-post", "192.0.2.21", "198.51.100.71", "udp", 50000, 123))
	if len(e.reviewsFor(t, "ws-1", "198.51.100.71")) != 0 || !e.baselineExists(t, "ws-1", "198.51.100.71", "udp", 123) {
		t.Fatal("DB low-risk port override not applied live")
	}
	// Another network keeps its YAML behaviour.
	if code, v := settings("admin-q-secret", "net-q"); code != http.StatusOK || v["source"] != "yaml" {
		t.Fatalf("net-q must stay on YAML defaults: %d %v", code, v)
	}

	// An empty document reverts every field to YAML.
	if code, out := put("admin-secret", map[string]any{"settings": map[string]any{}, "reason": "revert"}, ""); code != http.StatusOK {
		t.Fatalf("revert: %d %v", code, out)
	}
	code, v = settings("reader-secret", "net-p")
	if code != http.StatusOK || v["effective"].(map[string]any)["suppress_quic_no_sni"] != true {
		t.Fatalf("revert did not restore YAML defaults: %v", v)
	}
	e.send(t, e.flow("ntp-revert", "192.0.2.21", "198.51.100.72", "udp", 50000, 123))
	if len(e.reviewsFor(t, "ws-1", "198.51.100.72")) != 1 {
		t.Fatal("reverted settings still treat udp/123 as low risk")
	}

	// MCP round trip.
	if out := callMCPTool(t, e.srv.URL+"/mcp", "admin-secret", "update_triage_settings", map[string]any{"network_id": "net-p",
		"settings": map[string]any{"review_first_seen_in_observe": true}, "reason": "mcp"}); !strings.Contains(out, "review_first_seen_in_observe") {
		t.Fatalf("mcp update_triage_settings: %s", out)
	}
	if out := callMCPTool(t, e.srv.URL+"/mcp", "reader-secret", "get_triage_settings", map[string]any{"network_id": "net-p"}); !strings.Contains(out, `\"review_first_seen_in_observe\":true`) &&
		!strings.Contains(out, `"review_first_seen_in_observe":true`) {
		t.Fatalf("mcp get_triage_settings: %s", out)
	}

	if acts := e.auditActions(t); acts[policy.OpUpdateTriageSettings] != 3 {
		t.Fatalf("audit update_triage_settings = %d, want 3 (%v)", acts[policy.OpUpdateTriageSettings], acts)
	}
	if after := e.policySnapshot(t); after != before {
		t.Fatalf("triage settings touched egress policy: before %+v after %+v", before, after)
	}
}

// ---------------------------------------------------------------- agent alert filters

func TestAgentAlertFilterGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runAgentAlertFilterGate(t, st) })
	}
}

func runAgentAlertFilterGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newDynEnv(t, st)
	before := e.policySnapshot(t)
	narrow := map[string]any{"network_id": "net-p", "name": "noisy-ws1", "action": "drop", "sid": 2013028,
		"src_cidrs": []string{"192.0.2.21/32"}, "dst_ports": []int{443}, "l4_proto": "tcp", "reason": "known benign on ws-1"}

	for _, tok := range []string{"reader-secret", "triage-secret", "admin-q-secret"} {
		if code, _, out := e.hc.do("POST", tok, "/api/v1/agent-filters", "", narrow); code != http.StatusForbidden {
			t.Fatalf("%s create filter: want 403, got %d %v", tok, code, out)
		}
	}
	for i, bad := range []map[string]any{
		{"network_id": "net-p", "action": "drop", "src_cidrs": []string{"192.0.2.21/32"}, "reason": "too broad"},
		{"network_id": "net-p", "action": "drop", "sid": 1, "window_sec": 30, "src_cidrs": []string{"192.0.2.21/32"}, "reason": "window on drop"},
		{"network_id": "net-p", "action": "mute", "sid": 1, "reason": "bad action"},
		{"network_id": "net-p", "action": "drop", "domain_suffix": "com", "reason": "tld"},
		{"network_id": "net-p", "action": "drop", "sid": 1, "src_cidrs": []string{"not-a-cidr"}, "reason": "cidr"},
		{"network_id": "net-p", "action": "drop", "sid": 1, "l4_proto": "sctp", "src_cidrs": []string{"192.0.2.21/32"}, "reason": "proto"},
		{"network_id": "net-p", "action": "drop", "sid": 1, "src_cidrs": []string{"192.0.2.21/32"}},
	} {
		if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/agent-filters", "", bad); code != http.StatusBadRequest {
			t.Fatalf("bad filter %d: want 400, got %d %v", i, code, out)
		}
	}
	code, _, created := e.hc.do("POST", "admin-secret", "/api/v1/agent-filters", "idem-af-1", narrow)
	if code != http.StatusCreated {
		t.Fatalf("create narrow filter: %d %v", code, created)
	}
	narrowID := objID(t, created, "alert_filter")
	if code, hdr, _ := e.hc.do("POST", "admin-secret", "/api/v1/agent-filters", "idem-af-1", narrow); code != http.StatusOK || hdr.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("filter idempotent replay: %d", code)
	}
	// Broad (network-wide) filters need two-step confirmation.
	broad := e.confirm(t, "POST", "admin-secret", "/api/v1/agent-filters", map[string]any{"network_id": "net-p", "name": "scan-bursts", "action": "coalesce",
		"sid": 2013029, "window_sec": 120, "reason": "coalesce scanner noise"}, http.StatusCreated)
	broadID := objID(t, broad, "alert_filter")

	code, _, list := e.hc.do("GET", "reader-secret", "/api/v1/agent-filters?network_id=net-p", "", nil)
	if code != http.StatusOK || len(list["filters"].([]any)) != 2 {
		t.Fatalf("list filters: %d %v", code, list)
	}

	// Agent pull: agent bearer token only, strictly scoped to the agent's network.
	pull := func(token, inm string) (int, http.Header, protocol.AlertControlSnapshot) {
		req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/agent/alert-control", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var snap protocol.AlertControlSnapshot
		_ = json.NewDecoder(resp.Body).Decode(&snap)
		return resp.StatusCode, resp.Header, snap
	}
	for _, tok := range []string{"", "nope", "admin-secret", "reader-secret"} {
		if code, _, _ := pull(tok, ""); code != http.StatusUnauthorized {
			t.Fatalf("agent pull with %q: want 401, got %d", tok, code)
		}
	}
	code, hdr, snap := pull("agent-p-secret", "")
	if code != http.StatusOK || snap.NetworkID != "net-p" || len(snap.Filters) != 2 || snap.SHA256 != protocol.AlertFiltersDigest(snap.Filters) ||
		hdr.Get("ETag") != snap.ETag || snap.Filters[0].ID != narrowID || snap.Filters[1].ID != broadID {
		t.Fatalf("agent pull: %d %+v", code, snap)
	}
	if code, _, again := pull("agent-p-secret", ""); code != http.StatusOK || again.SHA256 != snap.SHA256 {
		t.Fatal("agent pull digest not deterministic")
	}
	if code, _, _ := pull("agent-p-secret", snap.ETag); code != http.StatusNotModified {
		t.Fatalf("If-None-Match: want 304, got %d", code)
	}
	if code, _, q := pull("agent-q-secret", ""); code != http.StatusOK || q.NetworkID != "net-q" || len(q.Filters) != 0 {
		t.Fatalf("net-q agent must not see net-p filters: %d %+v", code, q)
	}

	// Agent hot reload: static YAML rules stay first, server rules are merged
	// in without restart, and a revocation is picked up on the next sync.
	ctl, err := edge.NewAlertController(config.AlertControlConfig{MaxCoalesceKeys: 64, Filters: []config.AlertFilterRule{
		{Name: "static-drop", Reason: "static yaml", Action: "drop", SID: 2100498},
	}})
	if err != nil {
		t.Fatal(err)
	}
	alert := func(sid, src string) protocol.TelemetryEvent {
		return protocol.TelemetryEvent{Kind: protocol.EventKindExternalSignal, EventID: "a-" + sid + src, ObservedAt: time.Now().UTC(),
			Signal: &protocol.ExternalSignal{Source: "suricata", SignalType: "ids_alert", SrcIP: src, DstIP: "198.51.100.80", DstPort: 443, L4Proto: "tcp",
				Severity: "high", SignatureOrScenario: "SID:" + sid + " ET test", Metadata: map[string]string{"sid": sid}}}
	}
	if out := ctl.Filter([]protocol.TelemetryEvent{alert("2013028", "192.0.2.21")}); len(out) != 1 {
		t.Fatal("before sync the server filter must not apply")
	}
	syncer := edge.NewAlertSyncer(http.DefaultClient, e.srv.URL, "agent-p-secret", ctl)
	if changed, err := syncer.SyncOnce(ctx); err != nil || !changed || ctl.ServerFilterCount() != 2 || syncer.SHA256() != snap.SHA256 {
		t.Fatalf("first sync: changed=%v err=%v server=%d", changed, err, ctl.ServerFilterCount())
	}
	if out := ctl.Filter([]protocol.TelemetryEvent{alert("2013028", "192.0.2.21"), alert("2013028", "192.0.2.23"), alert("2100498", "192.0.2.23")}); len(out) != 1 ||
		out[0].Signal.SrcIP != "192.0.2.23" || out[0].Signal.SignatureOrScenario != "SID:2013028 ET test" {
		t.Fatalf("after sync: want only the out-of-scope alert kept, got %+v", out)
	}
	labels := []string{}
	for _, r := range ctl.Snapshot().Rules {
		labels = append(labels, r.Label)
	}
	if len(labels) != 3 || labels[0] != "static-drop" || labels[1] != "server:noisy-ws1" || labels[2] != "server:scan-bursts" {
		t.Fatalf("merged rule order: %v", labels)
	}
	if changed, err := syncer.SyncOnce(ctx); err != nil || changed {
		t.Fatalf("unchanged sync: changed=%v err=%v", changed, err)
	}

	// Revoke: narrow needs no confirmation; broad needs it.
	if code, _, out := e.hc.do("DELETE", "reader-secret", "/api/v1/agent-filters/"+narrowID, "", nil); code != http.StatusForbidden {
		t.Fatalf("reader revoke filter: want 403, got %d %v", code, out)
	}
	if code, _, out := e.hc.do("DELETE", "admin-secret", "/api/v1/agent-filters/"+narrowID, "", map[string]any{"reason": "fixed upstream"}); code != http.StatusOK {
		t.Fatalf("revoke narrow filter: %d %v", code, out)
	}
	if changed, err := syncer.SyncOnce(ctx); err != nil || !changed || ctl.ServerFilterCount() != 1 {
		t.Fatalf("sync after revoke: changed=%v err=%v server=%d", changed, err, ctl.ServerFilterCount())
	}
	if out := ctl.Filter([]protocol.TelemetryEvent{alert("2013028", "192.0.2.21")}); len(out) != 1 {
		t.Fatal("revoked server filter still applied after hot reload")
	}
	e.confirm(t, "POST", "admin-secret", "/api/v1/agent-filters/"+broadID+"/revoke", map[string]any{"network_id": "net-p", "reason": "scanner gone"}, http.StatusOK)
	if changed, err := syncer.SyncOnce(ctx); err != nil || !changed || ctl.ServerFilterCount() != 0 {
		t.Fatalf("sync after second revoke: changed=%v err=%v", changed, err)
	}
	if out := ctl.Filter([]protocol.TelemetryEvent{alert("2100498", "192.0.2.21")}); len(out) != 0 {
		t.Fatal("static YAML filter lost after server rules were cleared")
	}
	if code, _, out := e.hc.do("GET", "admin-secret", "/api/v1/agent-filters?network_id=net-p&include_inactive=true", "", nil); code != http.StatusOK || len(out["filters"].([]any)) != 2 {
		t.Fatalf("inactive filters listing: %d %v", code, out)
	}

	acts := e.auditActions(t)
	if acts[policy.OpCreateAgentAlertFilter] != 2 || acts[policy.OpRevokeAgentAlertFilter] != 2 {
		t.Fatalf("filter audit: %v", acts)
	}
	if after := e.policySnapshot(t); after != before {
		t.Fatalf("agent filters touched egress policy: before %+v after %+v", before, after)
	}
}

// TestAgentAlertSyncRejectsInvalidServerRules keeps the previous rules when a
// pushed rule set fails validation or its digest does not match.
func TestAgentAlertSyncRejectsInvalidServerRules(t *testing.T) {
	payload := protocol.AlertControlSnapshot{NetworkID: "net-p", Filters: []protocol.AlertControlFilter{
		{ID: "f1", Name: "ok", Reason: "r", Action: "drop", SID: 7},
	}}
	payload.SHA256 = protocol.AlertFiltersDigest(payload.Filters)
	payload.ETag = `"` + payload.SHA256 + `"`
	var serve atomic.Pointer[protocol.AlertControlSnapshot]
	serve.Store(&payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer agent-secret" || r.URL.Path != "/api/v1/agent/alert-control" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("ETag", serve.Load().ETag)
		_ = json.NewEncoder(w).Encode(serve.Load())
	}))
	defer srv.Close()
	ctl, err := edge.NewAlertController(config.AlertControlConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if ctl.Enabled() {
		t.Fatal("empty controller should start disabled")
	}
	s := edge.NewAlertSyncer(srv.Client(), srv.URL+"/", "agent-secret", ctl)
	if changed, err := s.SyncOnce(context.Background()); err != nil || !changed || !ctl.Enabled() {
		t.Fatalf("valid sync: %v %v enabled=%v", changed, err, ctl.Enabled())
	}
	bad := protocol.AlertControlSnapshot{NetworkID: "net-p", Filters: []protocol.AlertControlFilter{{ID: "f2", Reason: "r", Action: "drop"}}}
	bad.SHA256 = protocol.AlertFiltersDigest(bad.Filters)
	bad.ETag = `"` + bad.SHA256 + `"`
	serve.Store(&bad)
	if _, err := s.SyncOnce(context.Background()); err == nil || ctl.ServerFilterCount() != 1 {
		t.Fatalf("too-broad pushed rule must be rejected and old rules kept: err=%v count=%d", err, ctl.ServerFilterCount())
	}
	tampered := payload
	tampered.Filters = []protocol.AlertControlFilter{{ID: "f3", Reason: "r", Action: "drop", SID: 9}}
	serve.Store(&tampered)
	if _, err := s.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("digest mismatch must be rejected: %v", err)
	}
}

// ---------------------------------------------------------------- static_hosts seed ownership

func TestSeedStaticInventoryRespectsRuntimeOwnership(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) {
			ctx := context.Background()
			cfg := phase2Config()
			cfg.StaticHosts = append(cfg.StaticHosts,
				config.StaticHostConfig{ID: "ws-lock", NetworkID: "net-p", DisplayName: "Lock Me", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.31"}},
				config.StaticHostConfig{ID: "ws-free", NetworkID: "net-p", DisplayName: "Free Host", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.32"}})
			if err := correlator.New(st, cfg).SeedStaticInventory(ctx); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				if err := tx.SetHostProfile(ctx, "net-p", "ws-1", "Operator Name", "server", "operator notes", false, "test", now); err != nil {
					return err
				}
				return tx.SetHostPosture(ctx, "net-p", "ws-lock", "observe", true, "none", "", now)
			}); err != nil {
				t.Fatal(err)
			}

			// YAML changes every field of every host, then the server restarts.
			cfg2 := phase2Config()
			cfg2.StaticHosts = nil
			for _, id := range []string{"ws-1", "ws-lock", "ws-free"} {
				ip := map[string]string{"ws-1": "192.0.2.21", "ws-lock": "192.0.2.31", "ws-free": "192.0.2.32"}[id]
				cfg2.StaticHosts = append(cfg2.StaticHosts, config.StaticHostConfig{ID: id, NetworkID: "net-p", DisplayName: "YAML " + id, Role: "iot",
					Mode: "enforce_whitelist", Protected: false, AgentAutonomy: "auto_low_risk", Notes: "yaml notes", IPs: []string{ip}})
			}
			for i := 0; i < 2; i++ {
				if err := correlator.New(st, cfg2).SeedStaticInventory(ctx); err != nil {
					t.Fatal(err)
				}
			}
			get := func(id string) *store.HostRecord {
				t.Helper()
				h, err := st.GetHost(ctx, "net-p", id)
				if err != nil {
					t.Fatal(err)
				}
				return h
			}
			// Operator-renamed host (name_source=operator): every runtime field survives.
			if h := get("ws-1"); h.DisplayName != "Operator Name" || h.Role != "server" || h.Notes != "operator notes" || h.Mode != "warn" ||
				h.AgentAutonomy != "suggest_only" || h.NameSource != "operator" {
				t.Fatalf("operator-owned host overwritten by YAML seed: %+v", h)
			}
			// Operator-locked posture (mode_locked): every runtime field survives.
			if h := get("ws-lock"); h.Mode != "observe" || !h.Protected || h.AgentAutonomy != "none" || h.DisplayName != "Lock Me" || h.Role != "workstation" {
				t.Fatalf("mode-locked host overwritten by YAML seed: %+v", h)
			}
			// Untouched host still follows YAML.
			if h := get("ws-free"); h.DisplayName != "YAML ws-free" || h.Role != "iot" || h.Mode != "enforce_whitelist" || h.AgentAutonomy != "auto_low_risk" || h.Notes != "yaml notes" {
				t.Fatalf("config-owned host did not follow YAML: %+v", h)
			}
		})
	}
}
