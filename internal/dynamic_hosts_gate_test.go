package integration_test

// Issue #13 release gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// dynamic, DB-managed host inventory. static_hosts seeds hosts / IPs / MACs /
// CIDRs, then a restart with static_hosts: [] keeps everything (and live
// attribution); update_host works on formerly-static hosts (role mobile,
// protected toggle with 428 confirmation, shared notes CAS); create_host and
// set_host_bindings apply on the next ingest batch, reject conflicts, and
// MergeHost / orphan GC respect CIDR bindings. MCP -32010 messages carry the
// confirmation token and preview_policy_diff issues working tokens for
// merge_host / update_host / create_host / set_host_bindings. Also the
// 0009 -> 0010 upgrade on PostgreSQL (SQLite: internal/store/sqlite).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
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

const dhNet = "net-p"

func dynHostsConfig(withStatic bool) *config.ServerConfig {
	cfg := dynConfig()
	for i := range cfg.Networks {
		if cfg.Networks[i].ID == dhNet {
			cfg.Networks[i].LocalCIDRs = append(cfg.Networks[i].LocalCIDRs, "198.18.0.0/15")
		}
	}
	cfg.StaticHosts = []config.StaticHostConfig{
		{ID: "ws-1", NetworkID: dhNet, DisplayName: "Workstation", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only",
			IPs: []string{"192.0.2.21"}, MAC: "02:00:5e:00:00:21", MACs: []string{"02:00:5e:00:00:22"}},
		{ID: "srv-1", NetworkID: dhNet, DisplayName: "Protected Server", Role: "server", Mode: "observe", Protected: true, AgentAutonomy: "suggest_only",
			IPs: []string{"192.0.2.22"}},
		{ID: "pods", NetworkID: dhNet, DisplayName: "Pod network", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only",
			CIDRs: []string{"198.18.0.0/16"}, Context: &hostctx.Context{Summary: "Kubernetes pods"}},
		{ID: "batch", NetworkID: dhNet, DisplayName: "Batch pods", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only",
			CIDRs: []string{"198.18.128.0/17"}},
		{ID: "q-1", NetworkID: "net-q", DisplayName: "Other Host", Role: "workstation", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"2001:db8:2::10"}},
	}
	if !withStatic {
		cfg.StaticHosts = []config.StaticHostConfig{}
	}
	return cfg
}

func newDynHostsEnv(t *testing.T, st store.Store, cfg *config.ServerConfig, clock time.Time) *dynEnv {
	t.Helper()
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
	e := &dynEnv{st: st, cfg: cfg, auth: auth, cor: cor, svc: svc, now: clock}
	e.clock.Store(&clock)
	svc.SetClock(func() time.Time { return *e.clock.Load() })
	mcpSrv := mcp.NewServer(st, auth, cfg.TrustedOrigins).WithPolicy(svc)
	e.srv = httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc).Handler())
	t.Cleanup(e.srv.Close)
	e.hc = supHTTP{t: t, url: e.srv.URL}
	return e
}

// flowAt is a raw-IP UDP flow observed at `at` (after the policy clock, so
// bindings created "now" already cover it).
func (e *dynEnv) flowAt(id, src, dst string, at time.Time) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindFlowSummary, EventID: id, SensorInstanceID: "s1", SensorRunID: "r1", SensorFlowID: id, ObservedAt: at,
		Flow: &protocol.FlowSummary{SrcIP: src, SrcPort: 40000, DstIP: dst, DstPort: 30400, L4Proto: "udp", BytesOut: 1200, BytesIn: 900, DurationSec: 5,
			StartedAt: at, EndedAt: at, State: "closed"}}
}

// owner returns the single host that got the raw_ip review for dst.
func (e *dynEnv) owner(t *testing.T, dst string) string {
	t.Helper()
	items, err := e.st.ListReviewItems(context.Background(), store.ReviewQuery{NetworkIDs: []string{dhNet}, Target: dst, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("reviews for %s: %d, want 1", dst, len(items))
	}
	return items[0].HostID
}

// confirm2 completes a REST 428 two-step flow (policy may change).
func (e *dynEnv) confirm2(t *testing.T, method, token, path string, body map[string]any, wantStatus int) map[string]any {
	t.Helper()
	code, _, out := e.hc.do(method, token, path, "", body)
	if code != http.StatusPreconditionRequired || out["code"] != "confirmation_required" {
		t.Fatalf("%s %s: want 428 confirmation_required, got %d %v", method, path, code, out)
	}
	pv, _ := out["preview"].(map[string]any)
	tok, _ := pv["confirmation_token"].(string)
	if tok == "" || pv["requires_confirmation"] != true {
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
	return out
}

func (e *dynEnv) mcpCall(t *testing.T, token, tool string, args map[string]any) (map[string]any, map[string]any) {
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
		t.Fatalf("%s: decode %q: %v", tool, text, err)
	}
	if res["isError"] == true {
		return nil, map[string]any{"message": text}
	}
	return m, nil
}

var tokenInMessage = regexp.MustCompile(`confirmation_token=(\S+) expires_at=(\S+) operation_digest=([0-9a-f]+)`)

// mcpConfirm calls tool, expects -32010 whose MESSAGE carries the token
// (matching error.data), and completes it with the token parsed from the text.
func (e *dynEnv) mcpConfirm(t *testing.T, token, tool string, args map[string]any) map[string]any {
	t.Helper()
	_, errObj := e.mcpCall(t, token, tool, args)
	if errObj == nil || errObj["code"] != float64(-32010) {
		t.Fatalf("%s: want -32010, got %v", tool, errObj)
	}
	msg, _ := errObj["message"].(string)
	m := tokenInMessage.FindStringSubmatch(msg)
	if m == nil {
		t.Fatalf("%s: -32010 message lacks confirmation_token/expires_at/operation_digest: %q", tool, msg)
	}
	data, _ := errObj["data"].(map[string]any)
	if data["confirmation_token"] != m[1] || data["operation_digest"] != m[3] {
		t.Fatalf("%s: message token/digest differ from error.data: %q vs %v", tool, msg, data)
	}
	if _, err := time.Parse(time.RFC3339, m[2]); err != nil {
		t.Fatalf("%s: expires_at %q: %v", tool, m[2], err)
	}
	b := map[string]any{}
	for k, v := range args {
		b[k] = v
	}
	b["confirmation_token"] = m[1]
	res, errObj := e.mcpCall(t, token, tool, b)
	if errObj != nil {
		t.Fatalf("%s confirmed with message token: %v", tool, errObj)
	}
	return res
}

type hostSnap struct {
	DisplayName, Role, Notes, Context string
	Protected                         bool
	StaticIPs, MACs, CIDRs            string
}

func snapHosts(t *testing.T, st store.Store, ids ...string) map[string]hostSnap {
	t.Helper()
	out := map[string]hostSnap{}
	for _, id := range ids {
		h, err := st.GetHostSummary(context.Background(), dhNet, id)
		if err != nil {
			t.Fatalf("host %s: %v", id, err)
		}
		out[id] = hostSnap{DisplayName: h.DisplayName, Role: h.Role, Notes: h.Notes, Context: string(h.Context), Protected: h.Protected,
			StaticIPs: strings.Join(h.StaticIPs, ","), MACs: strings.Join(h.MACs, ","), CIDRs: strings.Join(h.CIDRs, ",")}
	}
	return out
}

func TestDynamicHostsGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runDynamicHostsGate(t, st) })
	}
}

func runDynamicHostsGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	clock := time.Now().UTC().Truncate(time.Second)
	ts := func(tm time.Time) string { return tm.UTC().Format(time.RFC3339Nano) }

	// ---------------------------------------------------------------- seed from YAML
	e := newDynHostsEnv(t, st, dynHostsConfig(true), clock)
	cidrs, err := st.ListHostCIDRBindings(ctx, dhNet)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, b := range cidrs {
		if b.Source != store.BindingSourceStatic {
			t.Fatalf("seeded cidr source %q", b.Source)
		}
		got = append(got, b.HostID+"="+b.CIDR)
	}
	sort.Strings(got)
	if strings.Join(got, " ") != "batch=198.18.128.0/17 pods=198.18.0.0/16" {
		t.Fatalf("seeded cidr bindings: %v", got)
	}
	for _, m := range []string{"02:00:5e:00:00:21", "02:00:5e:00:00:22"} {
		if id, err := st.LookupMACAlias(ctx, dhNet, m); err != nil || id != "ws-1" {
			t.Fatalf("seeded mac alias %s -> %q (%v)", m, id, err)
		}
	}
	if hs, _ := st.GetHostSummary(ctx, dhNet, "pods"); hs == nil || strings.Join(hs.CIDRs, ",") != "198.18.0.0/16" {
		t.Fatalf("GET pods cidrs: %+v", hs)
	}
	code, _, out := e.hc.do("GET", "reader-secret", "/api/v1/hosts/"+dhNet+"/ws-1", "", nil)
	hostJSON, _ := out["host"].(map[string]any)
	if code != 200 || fmt.Sprint(hostJSON["static_ips"]) != "[192.0.2.21]" || fmt.Sprint(hostJSON["macs"]) != "[02:00:5e:00:00:21 02:00:5e:00:00:22]" {
		t.Fatalf("GET ws-1 bindings: %d %v", code, hostJSON)
	}

	// ---------------------------------------------------------------- update_host on formerly-static hosts
	ws1, _ := st.GetHost(ctx, dhNet, "ws-1")
	e.advance(time.Second)
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/ws-1/profile", "",
		map[string]any{"role": "mobile", "notes": "operator phone", "expected_updated_at": ts(ws1.UpdatedAt), "reason": "re-role"}); code != 200 {
		t.Fatalf("update_host on static-seeded ws-1: %d %v", code, out)
	}
	ws1b, _ := st.GetHost(ctx, dhNet, "ws-1")
	if ws1b.Role != "mobile" || ws1b.NameSource != "operator" || ws1b.Notes != "operator phone" || ws1b.ContextVersion != ws1.ContextVersion+1 {
		t.Fatalf("ws-1 after update: %+v", ws1b)
	}
	// Shared notes CAS (Issue #11): a context edit with the pre-edit version is stale.
	if code, _, out := e.hc.do("PUT", "triage-secret", "/api/v1/hosts/"+dhNet+"/ws-1/context", "",
		map[string]any{"context": map[string]any{"summary": "stale"}, "expected_context_version": ws1.ContextVersion, "reason": "stale"}); code != http.StatusConflict {
		t.Fatalf("stale context write after profile notes: %d %v", code, out)
	}
	// A stale expected_updated_at is refused.
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/ws-1/profile", "",
		map[string]any{"display_name": "x", "expected_updated_at": ts(ws1.UpdatedAt)}); code != http.StatusConflict || out["code"] != "stale_host" {
		t.Fatalf("stale profile edit: %d %v", code, out)
	}
	if code, _, out := e.hc.do("POST", "reader-secret", "/api/v1/hosts/"+dhNet+"/ws-1/profile", "", map[string]any{"role": "server"}); code != http.StatusForbidden {
		t.Fatalf("reader profile edit: %d %v", code, out)
	}
	// Editing a protected host (even only its name) and unprotecting it need confirmation.
	e.advance(time.Second)
	e.confirm2(t, "POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/srv-1/profile", map[string]any{"display_name": "Vault Server", "reason": "rename"}, http.StatusOK)
	e.advance(time.Second)
	e.confirm2(t, "POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/srv-1/profile", map[string]any{"protected": false, "reason": "decommission"}, http.StatusOK)
	if h, _ := st.GetHost(ctx, dhNet, "srv-1"); h.Protected || h.DisplayName != "Vault Server" || h.NameSource != "operator" {
		t.Fatalf("srv-1 after confirmed edits: %+v", h)
	}
	// Unprotected now: a plain edit needs no confirmation; protecting needs one.
	e.advance(time.Second)
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/srv-1/profile", "", map[string]any{"notes": "spare"}); code != 200 {
		t.Fatalf("unprotected edit: %d %v", code, out)
	}
	e.advance(time.Second)
	e.confirm2(t, "POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/srv-1/profile", map[string]any{"protected": true, "reason": "re-protect"}, http.StatusOK)

	before := snapHosts(t, st, "ws-1", "srv-1", "pods", "batch")

	// ---------------------------------------------------------------- restart with static_hosts: []
	e.srv.Close()
	e = newDynHostsEnv(t, st, dynHostsConfig(false), clock.Add(time.Minute))
	after := snapHosts(t, st, "ws-1", "srv-1", "pods", "batch")
	for id, b := range before {
		if after[id] != b {
			t.Fatalf("host %s changed across restart with static_hosts: []:\nbefore %+v\nafter  %+v", id, b, after[id])
		}
	}
	if !after["srv-1"].Protected || after["ws-1"].Role != "mobile" || after["pods"].CIDRs != "198.18.0.0/16" || !strings.Contains(after["pods"].Context, "Kubernetes pods") {
		t.Fatalf("post-restart state: %+v", after)
	}
	t1 := clock.Add(2 * time.Minute)
	e.send(t,
		e.flowAt("r-ws", "192.0.2.21", "203.0.113.1", t1),
		e.flowAt("r-pods", "198.18.5.5", "203.0.113.2", t1),
		e.flowAt("r-batch", "198.18.200.5", "203.0.113.3", t1),
		bindingEv(t1, "192.0.2.99", "02:00:5e:00:00:22", "dhcp-name", false))
	for dst, want := range map[string]string{"203.0.113.1": "ws-1", "203.0.113.2": "pods", "203.0.113.3": "batch"} {
		if got := e.owner(t, dst); got != want {
			t.Fatalf("flow to %s attributed to %s, want %s", dst, got, want)
		}
	}
	if h, err := st.ResolveHostAt(ctx, dhNet, "192.0.2.99", t1.Add(time.Second)); err != nil || h.ID != "ws-1" {
		t.Fatalf("seeded MAC binding after static_hosts emptied: %+v %v", h, err)
	}
	if _, err := st.GetHost(ctx, dhNet, correlator.MACHostID("02:00:5e:00:00:22")); err == nil {
		t.Fatal("owned MAC fanned out into a mac-* host")
	}

	// ---------------------------------------------------------------- create_host
	createBody := func(extra map[string]any) map[string]any {
		b := map[string]any{"network_id": dhNet, "host_id": "k8s-new", "display_name": "New pods", "role": "container", "cidrs": []string{"198.19.7.9/16"}, "reason": "new cluster"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	e.send(t, e.flowAt("c-pre", "198.19.1.1", "203.0.113.10", t1))
	if got := e.owner(t, "203.0.113.10"); !strings.HasPrefix(got, "unknown-") {
		t.Fatalf("pre-create flow owner %s", got)
	}
	for name, c := range map[string]struct {
		body map[string]any
		code int
	}{
		"dup cidr":     {createBody(map[string]any{"cidrs": []string{"198.18.0.0/16"}}), http.StatusConflict},
		"nested cidr":  {createBody(map[string]any{"cidrs": []string{"198.18.64.0/18"}}), http.StatusConflict},
		"owned ip":     {createBody(map[string]any{"cidrs": nil, "ips": []string{"192.0.2.21"}}), http.StatusConflict},
		"owned mac":    {createBody(map[string]any{"cidrs": nil, "macs": []string{"02-00-5E-00-00-21"}}), http.StatusConflict},
		"dup id":       {createBody(map[string]any{"host_id": "pods", "cidrs": nil}), http.StatusConflict},
		"reserved id":  {createBody(map[string]any{"host_id": "mac-abc", "cidrs": nil}), http.StatusBadRequest},
		"bad id":       {createBody(map[string]any{"host_id": "a/b", "cidrs": nil}), http.StatusBadRequest},
		"bad cidr":     {createBody(map[string]any{"cidrs": []string{"198.19.0.0/99"}}), http.StatusBadRequest},
		"bad role":     {createBody(map[string]any{"role": "phone"}), http.StatusBadRequest},
		"bad mac":      {createBody(map[string]any{"cidrs": nil, "macs": []string{"01:00:5e:00:00:01"}}), http.StatusBadRequest},
		"reader token": {createBody(nil), http.StatusForbidden},
	} {
		tok := "admin-secret"
		if name == "reader token" {
			tok = "reader-secret"
		}
		if code, _, out := e.hc.do("POST", tok, "/api/v1/hosts", "", c.body); code != c.code {
			t.Fatalf("create %s: want %d, got %d %v", name, c.code, code, out)
		}
	}
	code, hdr, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts", "idem-create-1", createBody(nil))
	if code != http.StatusCreated || out["host_id"] != "k8s-new" || out["policy_changed"] != true {
		t.Fatalf("create_host: %d %v", code, out)
	}
	if code, hdr, out = e.hc.do("POST", "admin-secret", "/api/v1/hosts", "idem-create-1", createBody(nil)); code != 200 || hdr.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("create_host replay: %d %v", code, out)
	}
	if h, err := st.GetHostSummary(ctx, dhNet, "k8s-new"); err != nil || h.NameSource != "operator" || h.Role != "container" || h.Mode != "observe" ||
		strings.Join(h.CIDRs, ",") != "198.19.0.0/16" {
		t.Fatalf("created host: %+v %v", h, err)
	}
	// Takes effect on the very next batch, no restart.
	e.send(t, e.flowAt("c-post", "198.19.1.1", "203.0.113.11", t1))
	if got := e.owner(t, "203.0.113.11"); got != "k8s-new" {
		t.Fatalf("post-create flow owner %s, want k8s-new", got)
	}
	// Protected creation needs confirmation.
	e.confirm2(t, "POST", "admin-secret", "/api/v1/hosts", map[string]any{"network_id": dhNet, "host_id": "vault", "display_name": "Vault", "role": "server",
		"protected": true, "ips": []string{"192.0.2.80"}, "reason": "vault"}, http.StatusCreated)

	// MCP create_host (role mobile, static IP + MAC).
	res, errObj := e.mcpCall(t, "admin-secret", "create_host", map[string]any{"network_id": dhNet, "host_id": "phone-9", "role": "mobile",
		"ips": []string{"192.0.2.60"}, "macs": []string{"02:00:5e:00:00:60"}, "notes": "staff phone", "reason": "mcp create"})
	if errObj != nil || res["host_id"] != "phone-9" {
		t.Fatalf("MCP create_host: %v %v", res, errObj)
	}
	if h, _ := st.GetHostSummary(ctx, dhNet, "phone-9"); h == nil || h.Role != "mobile" || h.ContextVersion != 1 ||
		strings.Join(h.StaticIPs, ",") != "192.0.2.60" || strings.Join(h.MACs, ",") != "02:00:5e:00:00:60" {
		t.Fatalf("MCP-created host: %+v", h)
	}
	t2 := e.clock.Load().Add(time.Minute)
	e.send(t, e.flowAt("p-1", "192.0.2.60", "203.0.113.20", t2))
	if got := e.owner(t, "203.0.113.20"); got != "phone-9" {
		t.Fatalf("static IP of created host: owner %s", got)
	}

	// ---------------------------------------------------------------- set_host_bindings
	bpath := func(id string) string { return "/api/v1/hosts/" + dhNet + "/" + id + "/bindings" }
	// Narrow k8s-new to a /17: the upper half falls back to unknown-* on the next batch.
	e.advance(time.Second)
	if code, _, out := e.hc.do("PUT", "admin-secret", bpath("k8s-new"), "", map[string]any{"cidrs": []string{"198.19.0.0/17"}, "reason": "shrink"}); code != 200 || out["policy_changed"] != false {
		t.Fatalf("set cidrs: %d %v", code, out)
	}
	e.send(t, e.flowAt("b-lo", "198.19.1.2", "203.0.113.30", t2), e.flowAt("b-hi", "198.19.200.1", "203.0.113.31", t2))
	if lo, hi := e.owner(t, "203.0.113.30"), e.owner(t, "203.0.113.31"); lo != "k8s-new" || !strings.HasPrefix(hi, "unknown-") {
		t.Fatalf("after shrink: lo=%s hi=%s", lo, hi)
	}
	// Take over a provisional unknown-* address; MACs omitted stay; [] clears.
	e.send(t, e.flowAt("u-70", "192.0.2.70", "203.0.113.40", t2))
	if got := e.owner(t, "203.0.113.40"); got != "unknown-192_0_2_70" {
		t.Fatalf("provisional owner %s", got)
	}
	ph, _ := st.GetHost(ctx, dhNet, "phone-9")
	e.advance(time.Second)
	if code, _, out := e.hc.do("PUT", "admin-secret", bpath("phone-9"), "idem-b-1", map[string]any{"ips": []string{"192.0.2.60", "192.0.2.70"},
		"expected_updated_at": ts(ph.UpdatedAt), "reason": "second nic"}); code != 200 {
		t.Fatalf("set ips: %d %v", code, out)
	}
	if h, _ := st.GetHostSummary(ctx, dhNet, "phone-9"); strings.Join(h.StaticIPs, ",") != "192.0.2.60,192.0.2.70" || strings.Join(h.MACs, ",") != "02:00:5e:00:00:60" {
		t.Fatalf("phone-9 after set ips: %+v", h)
	}
	t3 := e.clock.Load().Add(time.Minute)
	e.send(t, e.flowAt("u-70b", "192.0.2.70", "203.0.113.41", t3))
	if got := e.owner(t, "203.0.113.41"); got != "phone-9" {
		t.Fatalf("taken-over IP owner %s", got)
	}
	if code, _, out := e.hc.do("PUT", "admin-secret", bpath("phone-9"), "", map[string]any{"macs": []string{}, "expected_updated_at": ts(ph.UpdatedAt)}); code != http.StatusConflict || out["code"] != "stale_host" {
		t.Fatalf("stale bindings edit: %d %v", code, out)
	}
	e.advance(time.Second)
	if code, _, out := e.hc.do("PUT", "admin-secret", bpath("phone-9"), "", map[string]any{"macs": []string{}}); code != 200 {
		t.Fatalf("clear macs: %d %v", code, out)
	}
	if h, _ := st.GetHostSummary(ctx, dhNet, "phone-9"); len(h.MACs) != 0 || len(h.StaticIPs) != 2 {
		t.Fatalf("phone-9 after clearing macs: %+v", h)
	}
	for name, body := range map[string]map[string]any{
		"ip of another host":     {"ips": []string{"192.0.2.60"}},
		"cidr overlapping pods":  {"cidrs": []string{"198.18.1.0/24"}},
		"mac of another host":    {"macs": []string{"02:00:5e:00:00:22"}},
		"empty request":          {},
		"invalid ip":             {"ips": []string{"999.1.1.1"}},
		"reader cannot set bind": nil,
	} {
		tok, wantCode := "admin-secret", http.StatusConflict
		switch name {
		case "empty request", "invalid ip":
			wantCode = http.StatusBadRequest
		case "reader cannot set bind":
			tok, wantCode, body = "reader-secret", http.StatusForbidden, map[string]any{"ips": []string{}}
		}
		if code, _, out := e.hc.do("PUT", tok, bpath("k8s-new"), "", body); code != wantCode {
			t.Fatalf("set bindings %s: want %d, got %d %v", name, wantCode, code, out)
		}
	}
	// Released IP: phone-9 drops .70, which is no longer attributed to it.
	e.advance(time.Second)
	if code, _, out := e.hc.do("PUT", "admin-secret", bpath("phone-9"), "", map[string]any{"ips": []string{"192.0.2.60"}}); code != 200 {
		t.Fatalf("release ip: %d %v", code, out)
	}
	t4 := e.clock.Load().Add(time.Minute)
	e.send(t, e.flowAt("u-70c", "192.0.2.70", "203.0.113.42", t4))
	if got := e.owner(t, "203.0.113.42"); got == "phone-9" {
		t.Fatal("released IP still attributed to phone-9")
	}
	// Protected host bindings need confirmation (REST).
	e.advance(time.Second)
	e.confirm2(t, "PUT", "admin-secret", bpath("vault"), map[string]any{"ips": []string{"192.0.2.80", "192.0.2.81"}, "reason": "vault nic"}, http.StatusOK)

	// MergeHost moves CIDR bindings; orphan GC keeps CIDR-owning hosts.
	e.send(t, bindingEv(t4, "192.0.2.150", "02:00:5e:10:01:50", "", false))
	macHost := correlator.MACHostID("02:00:5e:10:01:50")
	e.advance(time.Second)
	if code, _, out := e.hc.do("PUT", "admin-secret", bpath(macHost), "", map[string]any{"cidrs": []string{"2001:db8:1:0:8000::/80"}}); code != 200 {
		t.Fatalf("cidr on mac host: %d %v", code, out)
	}
	e.advance(time.Second)
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts/"+dhNet+"/"+macHost+"/merge", "", map[string]any{"target_host_id": "k8s-new"}); code != 200 {
		t.Fatalf("merge: %d %v", code, out)
	} else if m, _ := out["merge"].(map[string]any); m["cidr_bindings_moved"] != float64(1) {
		t.Fatalf("merge stats: %v", out)
	}
	if h, _ := st.GetHostSummary(ctx, dhNet, "k8s-new"); strings.Join(h.CIDRs, ",") != "198.19.0.0/17,2001:db8:1:0:8000::/80" {
		t.Fatalf("k8s-new cidrs after merge: %v", h.CIDRs)
	}
	old := time.Now().UTC().AddDate(0, 0, -30)
	for _, id := range []string{"unknown-gc-cidr", "unknown-gc-bare"} {
		if _, err := st.EnsureObservedHost(ctx, store.HostRecord{ID: id, NetworkID: dhNet, CreatedAt: old, UpdatedAt: old}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SeedHostCIDRBinding(ctx, store.HostCIDRBinding{NetworkID: dhNet, CIDR: "2001:db8:1:0:9000::/80", HostID: "unknown-gc-cidr", Source: store.BindingSourceOperator, CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PruneRetention(ctx, config.RetentionConfig{FlowDays: 14}, 0, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetHost(ctx, dhNet, "unknown-gc-bare"); err == nil {
		t.Fatal("control orphan was not collected")
	}
	if _, err := st.GetHost(ctx, dhNet, "unknown-gc-cidr"); err != nil {
		t.Fatalf("CIDR-owning orphan was collected: %v", err)
	}

	// ---------------------------------------------------------------- MCP confirmation ergonomics
	// -32010 messages carry the token; the agent completes the flow from text alone.
	e.advance(time.Second)
	e.mcpConfirm(t, "admin-secret", "update_host", map[string]any{"network_id": dhNet, "host_id": "vault", "display_name": "Vault 2", "reason": "mcp rename"})
	e.advance(time.Second)
	e.mcpConfirm(t, "admin-secret", "set_host_bindings", map[string]any{"network_id": dhNet, "host_id": "vault", "macs": []string{"02:00:5e:00:00:80"}, "reason": "mcp mac"})
	if h, _ := st.GetHostSummary(ctx, dhNet, "vault"); h.DisplayName != "Vault 2" || strings.Join(h.MACs, ",") != "02:00:5e:00:00:80" {
		t.Fatalf("vault after MCP confirmations: %+v", h)
	}
	// update_host with protected=false via MCP (role mobile) also confirms.
	e.advance(time.Second)
	e.mcpConfirm(t, "admin-secret", "update_host", map[string]any{"network_id": dhNet, "host_id": "srv-1", "role": "mobile", "protected": false, "reason": "repurpose"})
	if h, _ := st.GetHost(ctx, dhNet, "srv-1"); h.Protected || h.Role != "mobile" {
		t.Fatalf("srv-1 after MCP unprotect: %+v", h)
	}

	// preview_policy_diff issues working tokens for host operations.
	previewThen := func(op string, previewArgs map[string]any, tool string, toolArgs map[string]any) map[string]any {
		t.Helper()
		e.advance(time.Second)
		args := map[string]any{"operation": op, "network_id": dhNet}
		for k, v := range previewArgs {
			args[k] = v
		}
		pv, errObj := e.mcpCall(t, "admin-secret", "preview_policy_diff", args) // tokens bind to the previewing principal
		if errObj != nil {
			t.Fatalf("preview %s: %v", op, errObj)
		}
		tok, _ := pv["confirmation_token"].(string)
		if pv["requires_confirmation"] != true || tok == "" || pv["operation_digest"] == "" || pv["confirmation_expires_at"] == nil || pv["summary"] == "" {
			t.Fatalf("preview %s: %v", op, pv)
		}
		b := map[string]any{"network_id": dhNet, "confirmation_token": tok}
		for k, v := range toolArgs {
			b[k] = v
		}
		_, errObj = e.mcpCall(t, "admin-secret", tool, b)
		if errObj != nil {
			t.Fatalf("%s with preview token: %v", tool, errObj)
		}
		return pv
	}
	e.send(t, bindingEv(t4, "192.0.2.151", "02:00:5e:10:01:51", "", false))
	src := correlator.MACHostID("02:00:5e:10:01:51")
	pv := previewThen(policy.OpMergeHost, map[string]any{"merge": map[string]any{"source_host_id": src, "target_host_id": "vault"}, "reason": "fold"},
		"merge_host", map[string]any{"source_host_id": src, "target_host_id": "vault", "reason": "fold"})
	if fmt.Sprint(pv["protected_hosts"]) != "[vault]" {
		t.Fatalf("merge preview protected_hosts: %v", pv["protected_hosts"])
	}
	if _, err := st.GetHost(ctx, dhNet, src); err == nil {
		t.Fatal("merge via preview token did not delete the source")
	}
	previewThen(policy.OpUpdateHost, map[string]any{"profile": map[string]any{"host_id": "vault", "notes": "hsm"}, "reason": "n"},
		"update_host", map[string]any{"host_id": "vault", "notes": "hsm", "reason": "n"})
	previewThen(policy.OpSetHostBindings, map[string]any{"bindings": map[string]any{"host_id": "vault", "cidrs": []string{"198.19.128.0/24"}}},
		"set_host_bindings", map[string]any{"host_id": "vault", "cidrs": []string{"198.19.128.0/24"}})
	previewThen(policy.OpCreateHost, map[string]any{"create": map[string]any{"host_id": "hsm-2", "protected": true, "role": "infra"}},
		"create_host", map[string]any{"host_id": "hsm-2", "protected": true, "role": "infra"})
	if h, _ := st.GetHostSummary(ctx, dhNet, "vault"); h.Notes != "hsm" {
		t.Fatalf("vault after previewed update: %+v", h)
	}
	if h, err := st.GetHost(ctx, dhNet, "hsm-2"); err != nil || !h.Protected {
		t.Fatalf("hsm-2 after previewed create: %+v %v", h, err)
	}
	// Preview refuses conflicting bindings outright (no token for a doomed op).
	if _, errObj := e.mcpCall(t, "reader-secret", "preview_policy_diff", map[string]any{"operation": policy.OpSetHostBindings, "network_id": dhNet,
		"bindings": map[string]any{"host_id": "hsm-2", "ips": []string{"192.0.2.60"}}}); errObj == nil || errObj["code"] != float64(-32009) {
		t.Fatalf("conflicting preview: %v", errObj)
	}
	// REST preview supports the host operations too.
	if code, _, out := e.hc.do("POST", "reader-secret", "/api/v1/policies/preview", "", map[string]any{"operation": policy.OpUpdateHost, "network_id": dhNet,
		"profile": map[string]any{"host_id": "hsm-2", "role": "server"}}); code != 200 || out["requires_confirmation"] != true || out["confirmation_token"] == "" {
		t.Fatalf("REST preview update_host: %d %v", code, out)
	}

	// Audit trail.
	logs, err := st.ListAuditLog(ctx, []string{dhNet}, 500)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, l := range logs {
		counts[l.Action]++
	}
	if counts[policy.OpCreateHost] < 4 || counts[policy.OpSetHostBindings] < 7 || counts[policy.OpUpdateHost] < 7 {
		t.Fatalf("audit counts: %v", counts)
	}
}

// TestDynamicHostsMigrationPostgres upgrades a populated 0009 PostgreSQL
// schema to 0010: hosts / bindings / aliases survive, existing aliases become
// source=merge, and host_cidr_bindings cascades with its host.
func TestDynamicHostsMigrationPostgres(t *testing.T) {
	pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	schema := "exitward_mig10_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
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
	entries, err := store.MigrationsFS.ReadDir("migrations/postgres")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if name >= "0010" {
			continue
		}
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
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, s := range []string{
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, name_source, context_json, context_version)
		 VALUES ('ws-1', 'net-a', 'WS', 'mobile', 'warn', TRUE, 'none', 'n', $1, $1, 'operator', '{"summary":"x"}', 2)`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('b1', 'net-a', '192.0.2.10', 'ws-1', '', 'static_inventory', $1)`,
		`INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at) VALUES ('net-a', '02:00:5e:00:00:02', 'ws-1', $1)`,
	} {
		if _, err := conn.Exec(ctx, s, at); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0009 -> 0010: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	var src string
	if err := conn.QueryRow(ctx, `SELECT source FROM host_mac_aliases WHERE mac = '02:00:5e:00:00:02'`).Scan(&src); err != nil || src != "merge" {
		t.Fatalf("pre-existing alias source %q (%v)", src, err)
	}
	h, err := st.GetHostSummary(ctx, "net-a", "ws-1")
	if err != nil || h.Role != "mobile" || !h.Protected || h.ContextVersion != 2 || strings.Join(h.StaticIPs, ",") != "192.0.2.10" || len(h.MACs) != 0 {
		t.Fatalf("host after 0010: %+v %v", h, err)
	}
	if err := st.SeedHostCIDRBinding(ctx, store.HostCIDRBinding{NetworkID: "net-a", CIDR: "198.18.0.0/16", HostID: "ws-1", Source: store.BindingSourceStatic, CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO host_cidr_bindings (network_id, cidr, host_id, created_at) VALUES ('net-a', '198.19.0.0/16', 'nope', now())`); err == nil {
		t.Fatal("host_cidr_bindings accepted a dangling host")
	}
	if _, err := conn.Exec(ctx, `INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source) VALUES ('net-a', '02:00:5e:00:00:03', 'ws-1', now(), 'bogus')`); err == nil {
		t.Fatal("host_mac_aliases accepted an invalid source")
	}
	if _, err := conn.Exec(ctx, `DELETE FROM hosts WHERE id = 'ws-1'`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM host_cidr_bindings`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cidr bindings after host delete: %d %v", n, err)
	}
}
