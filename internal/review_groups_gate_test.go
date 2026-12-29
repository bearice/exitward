package integration_test

// Issue #14 release gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// GroupReviews across all nine group_by dimensions against an independent
// oracle, drill-down exactness (every bucket's review_count equals the
// ListReviewItems / GET /api/v1/reviews / list_review_items drill-down
// count and ids), filters, sorts + deterministic tie-breakers, paging,
// strict parameter validation (REST 400 / MCP -32602), network scoping,
// GET /api/v1/reviews/summary, route precedence against /reviews/{id}, and
// the MCP 64 KiB envelope trimming of group_reviews.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

func TestReviewGroupsGate(t *testing.T) {
	for _, st := range openTestStores(t) {
		t.Run(st.Driver(), func(t *testing.T) { runReviewGroupsGate(t, st) })
	}
}

// rgSeed is one seeded review with its independently known bucket values.
type rgSeed struct {
	net, host, ttype, target, proto string
	port                            int
	reasons                         []string
	risk                            int
	evidence                        string
	hits                            int // upserts (occurrence_count)
	resolve                         bool
	domainKey                       string // expected domain bucket
	sid                             int    // expected ids SID (when ids_alert)
	id                              string
}

type rgEnv struct {
	st   store.Store
	cor  *correlator.Engine
	srv  *httptest.Server
	hc   supHTTP
	t    *testing.T
	ctx  context.Context
	host map[string][2]string // net/host -> display name, role
}

func (e *rgEnv) get(token, path string) (int, map[string]any) {
	e.t.Helper()
	code, _, out := e.hc.do(http.MethodGet, token, path, "", nil)
	return code, out
}

func (e *rgEnv) mcp(token, tool string, args map[string]any) (map[string]any, map[string]any) {
	e.t.Helper()
	out := callMCPRaw(e.t, e.srv.URL+"/mcp", token, "tools/call", map[string]any{"name": tool, "arguments": args})
	if errObj, ok := out["error"].(map[string]any); ok {
		return nil, errObj
	}
	res, _ := out["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		e.t.Fatalf("%s: unexpected result %v", tool, out)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		e.t.Fatalf("%s: decode: %v", tool, err)
	}
	return m, nil
}

// oracleGroup is the independently computed expectation for one bucket.
type oracleGroup struct {
	ids      map[string]bool
	occ      int64
	hosts    map[string]bool
	maxRisk  int
	oldest   time.Time
	newest   time.Time
	targets  map[string]int
	filter   map[string]any
	labelSub string
}

// oracle buckets rows by dim without using store.ReviewGrouper.
func (e *rgEnv) oracle(rows []store.ReviewItemRecord, seeds map[string]*rgSeed, dim string, baseReasons []string) map[string]*oracleGroup {
	out := map[string]*oracleGroup{}
	add := func(key string, r store.ReviewItemRecord, filter map[string]any) {
		g := out[key]
		if g == nil {
			g = &oracleGroup{ids: map[string]bool{}, hosts: map[string]bool{}, targets: map[string]int{}, filter: filter, oldest: r.CreatedAt, newest: r.UpdatedAt}
			out[key] = g
		}
		g.ids[r.ID] = true
		g.occ += r.OccurrenceCount
		g.hosts[r.NetworkID+"/"+r.HostID] = true
		if r.RiskScore > g.maxRisk {
			g.maxRisk = r.RiskScore
		}
		if r.CreatedAt.Before(g.oldest) {
			g.oldest = r.CreatedAt
		}
		if r.UpdatedAt.After(g.newest) {
			g.newest = r.UpdatedAt
		}
		g.targets[r.Target]++
	}
	for _, r := range rows {
		sd := seeds[r.ID]
		if sd == nil {
			e.t.Fatalf("row %s not seeded", r.ID)
		}
		role := e.host[r.NetworkID+"/"+r.HostID][1]
		if role == "" {
			role = "unknown"
		}
		hk := r.NetworkID + "/" + r.HostID
		port := fmt.Sprintf("%s/%d", r.L4Proto, r.DstPort)
		ids := false
		for _, x := range r.TriggerReasons {
			ids = ids || x == "ids_alert"
		}
		switch dim {
		case "host":
			add("host:"+hk, r, map[string]any{"network_id": r.NetworkID, "host_id": r.HostID})
		case "role":
			add("role:"+role, r, map[string]any{"role": role})
		case "target":
			add("target:"+r.TargetType+":"+r.Target, r, map[string]any{"target_type": r.TargetType, "target": r.Target})
		case "domain":
			add("domain:"+sd.domainKey, r, map[string]any{"domains": []string{sd.domainKey}})
		case "port":
			add("port:"+port, r, map[string]any{"l4_proto": r.L4Proto, "dst_port": float64(r.DstPort)})
		case "trigger_reason":
			for _, x := range r.TriggerReasons {
				reasons := append([]string{}, baseReasons...)
				if !slices.Contains(reasons, x) {
					reasons = append(reasons, x)
				}
				add("reason:"+x, r, map[string]any{"trigger_reasons": reasons})
			}
		case "ids_sid":
			if ids {
				add("sid:"+strconv.Itoa(sd.sid), r, map[string]any{"ids_sid": float64(sd.sid)})
			}
		case "host_port":
			add("host_port:"+hk+"/"+port, r, map[string]any{"network_id": r.NetworkID, "host_id": r.HostID, "l4_proto": r.L4Proto, "dst_port": float64(r.DstPort)})
		case "host_sid":
			if ids {
				add("host_sid:"+hk+"/"+strconv.Itoa(sd.sid), r, map[string]any{"network_id": r.NetworkID, "host_id": r.HostID, "ids_sid": float64(sd.sid)})
			}
		}
	}
	return out
}

func rgConfig() *config.ServerConfig {
	cfg := dynConfig()
	cfg.StaticHosts = append(cfg.StaticHosts,
		config.StaticHostConfig{ID: "cam-1", NetworkID: "net-p", DisplayName: "Lobby Camera", Role: "iot", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.40"}},
		config.StaticHostConfig{ID: "phone-1", NetworkID: "net-p", DisplayName: "Phone", Role: "mobile", Mode: "warn", AgentAutonomy: "suggest_only", IPs: []string{"192.0.2.41"}})
	cfg.APITokens = append(cfg.APITokens,
		config.APITokenConfig{ID: "tok-both", Principal: "both", Token: "both-secret", NetworkIDs: []string{"net-p", "net-q"}, Capabilities: []string{"read"}})
	return cfg
}

func newRGEnv(t *testing.T, st store.Store) *rgEnv {
	t.Helper()
	ctx := context.Background()
	cfg := rgConfig()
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
	srv := httptest.NewServer(api.NewServer(cfg, st, auth, cor, mcpSrv).WithPolicy(svc).Handler())
	t.Cleanup(srv.Close)
	e := &rgEnv{st: st, cor: cor, srv: srv, hc: supHTTP{t: t, url: srv.URL}, t: t, ctx: ctx, host: map[string][2]string{}}
	hosts, err := st.ListHosts(ctx, []string{"net-p", "net-q"}, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		e.host[h.NetworkID+"/"+h.ID] = [2]string{h.DisplayName, h.Role}
	}

	return e
}

func runReviewGroupsGate(t *testing.T, st store.Store) {
	ctx := context.Background()
	e := newRGEnv(t, st)
	srv := e.srv

	// ------------------------------------------------------------ seed
	sidEv := func(sid int, sig string) string {
		b, _ := json.Marshal(map[string]any{"sid": sid, "signature": sig})
		return string(b)
	}
	seeds := []*rgSeed{
		{net: "net-p", host: "ws-1", ttype: "domain", target: "a.example.com", proto: "tcp", port: 443, reasons: []string{"first_seen"}, risk: 40, hits: 3, domainKey: "example.com"},
		{net: "net-p", host: "ws-1", ttype: "domain", target: "b.example.com", proto: "tcp", port: 443, reasons: []string{"first_seen", "ti_hit"}, risk: 70, hits: 1, domainKey: "example.com"},
		{net: "net-p", host: "ws-2", ttype: "domain", target: "example.com", proto: "tcp", port: 443, reasons: []string{"first_seen"}, risk: 40, hits: 2, domainKey: "example.com"},
		{net: "net-p", host: "ws-2", ttype: "domain", target: "cdn.shop.example.co.uk", proto: "tcp", port: 8443, reasons: []string{"newly_registered_domain"}, risk: 55, hits: 1, domainKey: "example.co.uk"},
		{net: "net-p", host: "srv-1", ttype: "domain", target: "x.example.co.uk", proto: "udp", port: 443, reasons: []string{"no_sni", "first_seen"}, risk: 45, hits: 4, domainKey: "example.co.uk"},
		{net: "net-p", host: "srv-1", ttype: "raw_ip", target: "198.51.100.7", proto: "tcp", port: 22, reasons: []string{"raw_ip", "ids_alert"}, risk: 85, hits: 2, domainKey: "(raw_ip)",
			evidence: sidEv(2100498, "ET POLICY ssh outbound"), sid: 2100498},
		{net: "net-p", host: "srv-1", ttype: "raw_ip", target: "198.51.100.8", proto: "tcp", port: 22, reasons: []string{"ids_alert"}, risk: 80, hits: 1, domainKey: "(raw_ip)",
			evidence: `{"signature":"SID:2100498 ET POLICY ssh outbound"}`, sid: 2100498},
		{net: "net-p", host: "cam-1", ttype: "raw_ip", target: "203.0.113.9", proto: "udp", port: 0, reasons: []string{"raw_ip", "ids_alert"}, risk: 60, hits: 5, domainKey: "(raw_ip)",
			evidence: `{"signature":"GPL unattributed thing"}`, sid: 0},
		{net: "net-p", host: "cam-1", ttype: "domain", target: "cloud.camvendor.test", proto: "tcp", port: 443, reasons: []string{"ids_alert", "beacon_suspected"}, risk: 75, hits: 1, domainKey: "camvendor.test",
			evidence: sidEv(2027865, "ET INFO beacon"), sid: 2027865},
		{net: "net-p", host: "phone-1", ttype: "domain", target: "Push.Example.COM.", proto: "tcp", port: 5223, reasons: []string{"first_seen"}, risk: 20, hits: 1, domainKey: "example.com"},
		{net: "net-p", host: "ghost-1", ttype: "domain", target: "localhost", proto: "tcp", port: 80, reasons: []string{"first_seen"}, risk: 10, hits: 1, domainKey: "localhost"},
		// resolved (terminal) reviews
		{net: "net-p", host: "ws-1", ttype: "domain", target: "old.example.com", proto: "tcp", port: 443, reasons: []string{"first_seen"}, risk: 30, hits: 1, resolve: true, domainKey: "example.com"},
		{net: "net-p", host: "srv-1", ttype: "raw_ip", target: "198.51.100.9", proto: "tcp", port: 22, reasons: []string{"ids_alert"}, risk: 90, hits: 1, resolve: true, domainKey: "(raw_ip)",
			evidence: sidEv(2100498, "ET POLICY ssh outbound"), sid: 2100498},
		// other network
		{net: "net-q", host: "q-1", ttype: "domain", target: "q.example.com", proto: "tcp", port: 443, reasons: []string{"first_seen", "ids_alert"}, risk: 50, hits: 1, domainKey: "example.com",
			evidence: sidEv(2100498, "ET POLICY ssh outbound"), sid: 2100498},
	}
	byID := map[string]*rgSeed{}
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i, sd := range seeds {
		ev := sd.evidence
		if ev == "" {
			ev = `{"seed":true}`
		}
		var item *store.ReviewItemRecord
		for h := 0; h < sd.hits; h++ {
			at := base.Add(time.Duration(i)*time.Minute + time.Duration(h)*time.Second)
			_, it, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: sd.net, HostID: sd.host, TargetType: sd.ttype, Target: sd.target,
				L4Proto: sd.proto, DstPort: sd.port, TriggerReasons: sd.reasons, Status: "needs_human", RiskScore: sd.risk,
				EvidenceDigest: store.SHA256Hex([]byte(ev)), EvidenceJSON: ev, CreatedAt: at, UpdatedAt: at})
			if err != nil {
				t.Fatalf("seed %d: %v", i, err)
			}
			item = it
		}
		sd.id = item.ID
		byID[item.ID] = sd
		if sd.resolve {
			if err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
				return tx.ResolveReview(ctx, sd.net, item.ID, item.Version, item.EvidenceDigest, "approved", "manual", "gate", "gate", time.Now().UTC())
			}); err != nil {
				t.Fatalf("resolve %d: %v", i, err)
			}
		}
	}

	allRows := func(nets []string, statuses []string) []store.ReviewItemRecord {
		t.Helper()
		var out []store.ReviewItemRecord
		after := ""
		for {
			page, err := st.ListReviewItems(ctx, store.ReviewQuery{NetworkIDs: nets, Statuses: statuses, ByID: true, AfterID: after, Limit: 200})
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, page...)
			if len(page) < 200 {
				return out
			}
			after = page[len(page)-1].ID
		}
	}

	// ------------------------------------------------------------ every dimension, open + all, against the oracle
	type variant struct {
		name     string
		token    string
		qs       string
		nets     []string
		statuses []string
		keep     func(store.ReviewItemRecord) bool
	}
	variants := []variant{
		{name: "open", token: "reader-secret", qs: "", nets: []string{"net-p"}, statuses: store.ActiveReviewStatuses},
		{name: "all", token: "reader-secret", qs: "&status=all", nets: []string{"net-p"}},
		{name: "both-nets", token: "both-secret", qs: "&status=all", nets: []string{"net-p", "net-q"}},
		{name: "minrisk-tcp", token: "reader-secret", qs: "&min_risk=45&l4_proto=tcp", nets: []string{"net-p"}, statuses: store.ActiveReviewStatuses,
			keep: func(r store.ReviewItemRecord) bool { return r.RiskScore >= 45 && r.L4Proto == "tcp" }},
		{name: "role-server", token: "reader-secret", qs: "&role=server&status=all", nets: []string{"net-p"},
			keep: func(r store.ReviewItemRecord) bool { return r.HostID == "srv-1" }},
		{name: "role-unknown", token: "reader-secret", qs: "&role=unknown", nets: []string{"net-p"}, statuses: store.ActiveReviewStatuses,
			keep: func(r store.ReviewItemRecord) bool { return r.HostID == "ghost-1" }},
		{name: "search", token: "reader-secret", qs: "&search=CAMERA", nets: []string{"net-p"}, statuses: store.ActiveReviewStatuses,
			keep: func(r store.ReviewItemRecord) bool { return r.HostID == "cam-1" }},
		{name: "reason-port", token: "reader-secret", qs: "&trigger_reason=first_seen&dst_port=443&target_type=domain", nets: []string{"net-p"}, statuses: store.ActiveReviewStatuses,
			keep: func(r store.ReviewItemRecord) bool {
				fs := false
				for _, x := range r.TriggerReasons {
					fs = fs || x == "first_seen"
				}
				return fs && r.DstPort == 443 && r.TargetType == "domain"
			}},
	}
	drillChecked := 0
	for _, v := range variants {
		rows := allRows(v.nets, v.statuses)
		if v.keep != nil {
			var kept []store.ReviewItemRecord
			for _, r := range rows {
				if v.keep(r) {
					kept = append(kept, r)
				}
			}
			rows = kept
		}
		if len(rows) == 0 {
			t.Fatalf("%s: oracle selected no rows", v.name)
		}
		for _, dim := range store.ReviewGroupDimensions {
			bq, _ := url.ParseQuery(strings.TrimPrefix(v.qs, "&"))
			want := e.oracle(rows, byID, dim, bq["trigger_reason"])
			code, res := e.get(v.token, "/api/v1/reviews/groups?group_by="+dim+"&limit=200"+v.qs)
			if code != 200 {
				t.Fatalf("%s/%s: %d %v", v.name, dim, code, res)
			}
			if int(res["total_reviews"].(float64)) != len(rows) || int(res["total_groups"].(float64)) != len(want) || res["has_more"] != false {
				t.Fatalf("%s/%s: totals %v/%v/%v, want %d reviews %d groups", v.name, dim, res["total_reviews"], res["total_groups"], res["has_more"], len(rows), len(want))
			}
			groups, _ := res["groups"].([]any)
			if len(groups) != len(want) {
				t.Fatalf("%s/%s: %d groups, want %d", v.name, dim, len(groups), len(want))
			}
			for _, raw := range groups {
				g := raw.(map[string]any)
				key := g["key"].(string)
				w := want[key]
				if w == nil {
					t.Fatalf("%s/%s: unexpected group %q", v.name, dim, key)
				}
				if int(g["review_count"].(float64)) != len(w.ids) || int64(g["total_occurrences"].(float64)) != w.occ ||
					int(g["host_count"].(float64)) != len(w.hosts) || int(g["max_risk"].(float64)) != w.maxRisk {
					t.Fatalf("%s/%s %s: got %v, want count=%d occ=%d hosts=%d max=%d", v.name, dim, key, g, len(w.ids), w.occ, len(w.hosts), w.maxRisk)
				}
				oc, _ := time.Parse(time.RFC3339Nano, g["oldest_created_at"].(string))
				nu, _ := time.Parse(time.RFC3339Nano, g["newest_updated_at"].(string))
				if !oc.Equal(w.oldest) || !nu.Equal(w.newest) {
					t.Fatalf("%s/%s %s: times %v %v want %v %v", v.name, dim, key, oc, nu, w.oldest, w.newest)
				}
				samples, _ := g["sample_targets"].([]any)
				if len(samples) == 0 || len(samples) > store.ReviewGroupSampleTargets || len(samples) > len(w.targets) {
					t.Fatalf("%s/%s %s: sample_targets %v", v.name, dim, key, samples)
				}
				for _, s := range samples {
					if w.targets[s.(string)] == 0 {
						t.Fatalf("%s/%s %s: sample %v not in group", v.name, dim, key, s)
					}
				}
				f := g["filter"].(map[string]any)
				if fmt.Sprint(f) != fmt.Sprint(w.filter) {
					t.Fatalf("%s/%s %s: filter %v want %v", v.name, dim, key, f, w.filter)
				}
				if g["label"] == "" {
					t.Fatalf("%s/%s %s: empty label", v.name, dim, key)
				}
				// Drill-down: REST list with group filter + the same base filters.
				dq := filterQuery(f)
				base, _ := url.ParseQuery(strings.TrimPrefix(v.qs, "&"))
				for k, vals := range base {
					if _, has := dq[k]; !has {
						dq[k] = vals
					}
				}
				if dq.Get("status") == "" {
					dq.Set("status", "open")
				}
				dq.Set("limit", "200")
				dq.Set("with_total", "1")
				code, list := e.get(v.token, "/api/v1/reviews?"+dq.Encode())
				if code != 200 {
					t.Fatalf("%s/%s %s drill-down: %d %v", v.name, dim, key, code, list)
				}
				items, _ := list["items"].([]any)
				if int(list["total_count"].(float64)) != len(w.ids) || len(items) != len(w.ids) {
					t.Fatalf("%s/%s %s drill-down: total=%v items=%d want %d (%s)", v.name, dim, key, list["total_count"], len(items), len(w.ids), dq.Encode())
				}
				for _, it := range items {
					if !w.ids[it.(map[string]any)["id"].(string)] {
						t.Fatalf("%s/%s %s drill-down returned foreign review %v", v.name, dim, key, it)
					}
				}
				// Same drill-down through MCP list_review_items.
				margs := mcpListArgs(dq)
				margs["limit"] = 200
				m, errObj := e.mcp(v.token, "list_review_items", margs)
				if errObj != nil || int(m["total_count"].(float64)) != len(w.ids) || int(m["count"].(float64)) != len(w.ids) {
					t.Fatalf("%s/%s %s MCP drill-down: %v %v want %d (%v)", v.name, dim, key, errObj, m["total_count"], len(w.ids), margs)
				}
				drillChecked++
			}
			// MCP group_reviews returns the same groups.
			margs := map[string]any{"group_by": dim, "limit": 200}
			base, _ := url.ParseQuery(strings.TrimPrefix(v.qs, "&"))
			for k, vals := range base {
				if n, err := strconv.Atoi(vals[0]); err == nil && (k == "dst_port" || k == "min_risk") {
					margs[k] = n
				} else {
					margs[k] = vals[0]
				}
			}
			m, errObj := e.mcp(v.token, "group_reviews", margs)
			if errObj != nil {
				t.Fatalf("%s/%s MCP: %v", v.name, dim, errObj)
			}
			rb, _ := json.Marshal(res["groups"])
			mb, _ := json.Marshal(m["groups"])
			if string(rb) != string(mb) || m["truncated"] != false || m["total_groups"] != res["total_groups"] {
				t.Fatalf("%s/%s: MCP groups differ from REST\nREST %s\nMCP  %s", v.name, dim, rb, mb)
			}
		}
	}
	if drillChecked < 100 {
		t.Fatalf("only %d drill-downs checked", drillChecked)
	}

	// ------------------------------------------------------------ specific bucket semantics
	_, dom := e.get("reader-secret", "/api/v1/reviews/groups?group_by=domain&status=all")
	keys := map[string]float64{}
	for _, g := range dom["groups"].([]any) {
		keys[g.(map[string]any)["key"].(string)] = g.(map[string]any)["review_count"].(float64)
	}
	if keys["domain:example.com"] != 5 || keys["domain:example.co.uk"] != 2 || keys["domain:(raw_ip)"] != 4 || keys["domain:localhost"] != 1 {
		t.Fatalf("domain buckets: %v", keys)
	}
	_, sids := e.get("reader-secret", "/api/v1/reviews/groups?group_by=ids_sid&status=all")
	if sids["grouped_reviews"].(float64) != 5 || sids["total_reviews"].(float64) != 13 {
		t.Fatalf("ids_sid totals: %v", sids)
	}
	for _, raw := range sids["groups"].([]any) {
		g := raw.(map[string]any)
		switch g["key"] {
		case "sid:2100498":
			if g["review_count"].(float64) != 3 || g["host_count"].(float64) != 1 || !strings.HasPrefix(g["subtitle"].(string), "ET POLICY ssh outbound") {
				t.Fatalf("sid 2100498: %v", g)
			}
		case "sid:0":
			if g["review_count"].(float64) != 1 || g["label"] != "Unattributed (no SID)" {
				t.Fatalf("sid 0: %v", g)
			}
		}
	}
	// ids_sid=0 drill-down: unattributed ids reviews only.
	if code, l := e.get("reader-secret", "/api/v1/reviews?ids_sid=0&with_total=1"); code != 200 || l["total_count"].(float64) != 1 {
		t.Fatalf("ids_sid=0: %d %v", code, l)
	}
	// domain exact-target drill-down.
	if code, l := e.get("reader-secret", "/api/v1/reviews?domain=a.example.com&with_total=1"); code != 200 || l["total_count"].(float64) != 1 {
		t.Fatalf("domain exact: %d %v", code, l)
	}
	// dst_port=0 is distinguishable from unset.
	if code, l := e.get("reader-secret", "/api/v1/reviews?dst_port=0&with_total=1"); code != 200 || l["total_count"].(float64) != 1 {
		t.Fatalf("dst_port=0: %d %v", code, l)
	}
	// Nested drill-down: a group's filter re-grouped by another dimension.
	_, nested := e.get("reader-secret", "/api/v1/reviews/groups?group_by=host&status=all&domain=example.com")
	nk := map[string]float64{}
	for _, g := range nested["groups"].([]any) {
		nk[g.(map[string]any)["key"].(string)] = g.(map[string]any)["review_count"].(float64)
	}
	if nested["total_reviews"].(float64) != 5 || nk["host:net-p/ws-1"] != 3 || nk["host:net-p/ws-2"] != 1 || nk["host:net-p/phone-1"] != 1 {
		t.Fatalf("nested domain->host: %v", nk)
	}
	_, nestedSID := e.get("reader-secret", "/api/v1/reviews/groups?group_by=port&status=all&ids_sid=2100498")
	if nestedSID["total_reviews"].(float64) != 3 || nestedSID["total_groups"].(float64) != 1 {
		t.Fatalf("nested sid->port: %v", nestedSID)
	}
	_, nestedT := e.get("reader-secret", "/api/v1/reviews/groups?group_by=host&target=localhost")
	if nestedT["total_reviews"].(float64) != 1 {
		t.Fatalf("nested target->host: %v", nestedT)
	}
	_, hostG := e.get("reader-secret", "/api/v1/reviews/groups?group_by=host")
	for _, raw := range hostG["groups"].([]any) {
		g := raw.(map[string]any)
		if g["key"] == "host:net-p/cam-1" && (g["label"] != "Lobby Camera" || !strings.Contains(g["subtitle"].(string), "iot")) {
			t.Fatalf("host label: %v", g)
		}
		if g["key"] == "host:net-p/ghost-1" && (g["label"] != "ghost-1" || !strings.Contains(g["subtitle"].(string), "unknown")) {
			t.Fatalf("ghost host label: %v", g)
		}
	}

	// ------------------------------------------------------------ sorts, determinism, paging
	for _, dim := range store.ReviewGroupDimensions {
		for _, srt := range store.ReviewGroupSorts {
			path := "/api/v1/reviews/groups?status=all&group_by=" + dim + "&sort=" + srt
			_, full := e.get("reader-secret", path+"&limit=200")
			_, again := e.get("reader-secret", path+"&limit=200")
			fb, _ := json.Marshal(full["groups"])
			ab, _ := json.Marshal(again["groups"])
			if string(fb) != string(ab) || full["sort"] != srt {
				t.Fatalf("%s/%s: nondeterministic", dim, srt)
			}
			groups := full["groups"].([]any)
			for i := 1; i < len(groups); i++ {
				a, b := groups[i-1].(map[string]any), groups[i].(map[string]any)
				metric := func(g map[string]any) float64 {
					switch srt {
					case "risk":
						return g["max_risk"].(float64)
					case "occurrences":
						return g["total_occurrences"].(float64)
					case "recent":
						tm, _ := time.Parse(time.RFC3339Nano, g["newest_updated_at"].(string))
						return float64(tm.UnixNano())
					}
					return g["review_count"].(float64)
				}
				if metric(a) < metric(b) {
					t.Fatalf("%s/%s: not sorted at %d: %v then %v", dim, srt, i, a, b)
				}
				if metric(a) == metric(b) && a["review_count"] == b["review_count"] && a["max_risk"] == b["max_risk"] &&
					a["total_occurrences"] == b["total_occurrences"] && a["newest_updated_at"] == b["newest_updated_at"] && a["key"].(string) > b["key"].(string) {
					t.Fatalf("%s/%s: tie not broken by key at %d", dim, srt, i)
				}
			}
			// paging with limit=2 reassembles the full list
			var paged []any
			for off := 0; ; off += 2 {
				_, pg := e.get("reader-secret", path+"&limit=2&offset="+strconv.Itoa(off))
				gs := pg["groups"].([]any)
				paged = append(paged, gs...)
				if pg["has_more"] != true {
					break
				}
				if len(gs) != 2 {
					t.Fatalf("%s/%s: short page with has_more", dim, srt)
				}
			}
			pb, _ := json.Marshal(paged)
			if string(pb) != string(fb) {
				t.Fatalf("%s/%s: paged groups differ", dim, srt)
			}
		}
	}
	_, def := e.get("reader-secret", "/api/v1/reviews/groups?group_by=host")
	if def["limit"].(float64) != 50 || def["sort"] != "count" || len(def["statuses"].([]any)) != 4 {
		t.Fatalf("defaults: %v", def)
	}

	// ------------------------------------------------------------ validation (REST 400)
	for _, qs := range []string{
		"", "group_by=bogus", "group_by=HOSTS", "group_by=host&sort=bogus", "group_by=host&status=bogus", "group_by=host&dst_port=abc",
		"group_by=host&dst_port=70000", "group_by=host&min_risk=x", "group_by=host&min_risk=101", "group_by=host&limit=0", "group_by=host&limit=201",
		"group_by=host&limit=x", "group_by=host&offset=-1", "group_by=host&role=bogus", "group_by=host&target_type=ip", "group_by=host&bogus=1",
		"group_by=host&search=" + strings.Repeat("x", 201), "group_by=host&ids_sid=-1", "group_by=host&ids_sid=x",
	} {
		if code, out := e.get("reader-secret", "/api/v1/reviews/groups?"+qs); code != 400 || out["error"] == nil {
			t.Fatalf("groups ?%s: want 400, got %d %v", qs, code, out)
		}
	}
	for _, qs := range []string{"dst_port=x", "ids_sid=x", "ids_sid=-1", "status=bogus", "role=nope", "dst_port=-1"} {
		if code, out := e.get("reader-secret", "/api/v1/reviews?"+qs); code != 400 {
			t.Fatalf("reviews ?%s: want 400, got %d %v", qs, code, out)
		}
	}
	for _, qs := range []string{"status=bogus", "top_n=0", "top_n=x", "bogus=1"} {
		if code, out := e.get("reader-secret", "/api/v1/reviews/summary?"+qs); code != 400 {
			t.Fatalf("summary ?%s: want 400, got %d %v", qs, code, out)
		}
	}
	// ... MCP -32602
	for _, args := range []map[string]any{
		{}, {"group_by": "bogus"}, {"group_by": "host", "sort": "bogus"}, {"group_by": "host", "status": "bogus"}, {"group_by": "host", "limit": 0},
		{"group_by": "host", "limit": 201}, {"group_by": "host", "offset": -1}, {"group_by": "host", "dst_port": "x"}, {"group_by": "host", "role": "bogus"},
		{"group_by": "host", "bogus": 1}, {"group_by": "host", "min_risk": 101},
	} {
		if _, errObj := e.mcp("reader-secret", "group_reviews", args); errObj == nil || errObj["code"] != float64(-32602) {
			t.Fatalf("group_reviews %v: want -32602, got %v", args, errObj)
		}
	}
	for _, args := range []map[string]any{{"ids_sid": -1}, {"role": "nope"}, {"dst_port": 70000}, {"target_type": "ip"}} {
		if _, errObj := e.mcp("reader-secret", "list_review_items", args); errObj == nil || errObj["code"] != float64(-32602) {
			t.Fatalf("list_review_items %v: want -32602, got %v", args, errObj)
		}
	}

	// ------------------------------------------------------------ network scoping
	if code, _ := e.get("reader-secret", "/api/v1/reviews/groups?group_by=host&network_id=net-q"); code != 403 {
		t.Fatalf("reader groups net-q: want 403, got %d", code)
	}
	if code, _ := e.get("reader-secret", "/api/v1/reviews/summary?network_id=net-q"); code != 403 {
		t.Fatalf("reader summary net-q: want 403, got %d", code)
	}
	if _, errObj := e.mcp("reader-secret", "group_reviews", map[string]any{"group_by": "host", "network_id": "net-q"}); errObj == nil || errObj["code"] != float64(-32003) {
		t.Fatalf("MCP group_reviews net-q: want -32003, got %v", errObj)
	}
	_, rp := e.get("reader-secret", "/api/v1/reviews/groups?group_by=target&status=all&search=q.example.com")
	if rp["total_reviews"].(float64) != 0 {
		t.Fatalf("reader sees net-q review: %v", rp)
	}
	_, bq := e.get("both-secret", "/api/v1/reviews/groups?group_by=host&network_id=net-q&status=all")
	if bq["total_groups"].(float64) != 1 || bq["groups"].([]any)[0].(map[string]any)["key"] != "host:net-q/q-1" {
		t.Fatalf("both-token net-q: %v", bq)
	}
	if code, _ := e.get("both-secret", "/api/v1/reviews/summary"); code != 400 {
		t.Fatalf("summary without network_id on multi-network token: want 400, got %d", code)
	}
	if code, _ := e.get("bogus-token", "/api/v1/reviews/groups?group_by=host"); code != 401 {
		t.Fatalf("groups bogus token: want 401, got %d", code)
	}

	// ------------------------------------------------------------ summary + routing precedence
	code, sum := e.get("reader-secret", "/api/v1/reviews/summary?status=all")
	if code != 200 || sum["total"].(float64) != 13 || sum["network_id"] != "net-p" || sum["ids_review_count"].(float64) != 5 || sum["unattributed_ids_reviews"].(float64) != 1 {
		t.Fatalf("summary: %d %v", code, sum)
	}
	code, sumOpen := e.get("reader-secret", "/api/v1/reviews/summary?host_id=srv-1&top_n=1")
	if code != 200 || sumOpen["total"].(float64) != 3 || len(sumOpen["by_host"].([]any)) != 1 {
		t.Fatalf("summary open srv-1: %d %v", code, sumOpen)
	}
	code, detail := e.get("reader-secret", "/api/v1/reviews/"+seeds[0].id)
	if code != 200 || detail["item"].(map[string]any)["id"] != seeds[0].id {
		t.Fatalf("GET /reviews/{id} after group routes: %d %v", code, detail)
	}
	if code, _ := e.get("reader-secret", "/api/v1/reviews/not-a-review"); code != 404 {
		t.Fatalf("GET unknown review: want 404, got %d", code)
	}
	if code, _ := e.get("reader-secret", "/api/v1/reviews"); code != 200 {
		t.Fatalf("GET /reviews: %d", code)
	}

	// ------------------------------------------------------------ MCP 64 KiB trimming
	long := strings.Repeat("z", 200)
	for i := 0; i < 200; i++ {
		target := fmt.Sprintf("h%03d.%s.example.org", i, long[:180])
		if _, _, err := st.UpsertActiveReview(ctx, store.ReviewItemRecord{NetworkID: "net-q", HostID: "q-1", TargetType: "domain", Target: target,
			L4Proto: "tcp", DstPort: 443, TriggerReasons: []string{"first_seen"}, Status: "needs_human", RiskScore: 30,
			EvidenceDigest: "d", EvidenceJSON: `{}`, CreatedAt: base, UpdatedAt: base}); err != nil {
			t.Fatal(err)
		}
	}
	raw := callMCPRaw(t, srv.URL+"/mcp", "both-secret", "tools/call", map[string]any{"name": "group_reviews", "arguments": map[string]any{"group_by": "target", "network_id": "net-q", "limit": 200}})
	if b, _ := json.Marshal(raw); len(b) > 64*1024 {
		t.Fatalf("group_reviews response exceeds 64 KiB: %d", len(b))
	}
	m, errObj := e.mcp("both-secret", "group_reviews", map[string]any{"group_by": "target", "network_id": "net-q", "limit": 200})
	if errObj != nil {
		t.Fatal(errObj)
	}
	cnt := int(m["count"].(float64))
	if m["truncated"] != true || cnt == 0 || cnt >= 200 || m["has_more"] != true || int(m["next_offset"].(float64)) != cnt || m["total_groups"].(float64) != 201 {
		t.Fatalf("group_reviews trimming: truncated=%v count=%d has_more=%v next=%v total=%v", m["truncated"], cnt, m["has_more"], m["next_offset"], m["total_groups"])
	}
	m2, errObj := e.mcp("both-secret", "group_reviews", map[string]any{"group_by": "target", "network_id": "net-q", "limit": 200, "offset": cnt})
	if errObj != nil || len(m2["groups"].([]any)) == 0 {
		t.Fatalf("group_reviews continuation: %v %v", errObj, m2)
	}
	first := m["groups"].([]any)
	if first[len(first)-1].(map[string]any)["key"] == m2["groups"].([]any)[0].(map[string]any)["key"] {
		t.Fatal("continuation repeats the last group")
	}
	// REST is not trimmed (plain JSON, limit-bounded).
	_, restQ := e.get("both-secret", "/api/v1/reviews/groups?group_by=target&network_id=net-q&limit=200")
	if len(restQ["groups"].([]any)) != 200 || restQ["has_more"] != true {
		t.Fatalf("REST group page: %d %v", len(restQ["groups"].([]any)), restQ["has_more"])
	}
	// tools/list advertises group_reviews for read tokens.
	list := callMCPRaw(t, srv.URL+"/mcp", "reader-secret", "tools/list", map[string]any{})
	names := []string{}
	for _, td := range list["result"].(map[string]any)["tools"].([]any) {
		names = append(names, td.(map[string]any)["name"].(string))
	}
	sort.Strings(names)
	if i := sort.SearchStrings(names, "group_reviews"); i >= len(names) || names[i] != "group_reviews" {
		t.Fatalf("group_reviews not listed: %v", names)
	}
}

// filterQuery maps a group's structured filter onto GET /api/v1/reviews
// parameters (lists repeat; l4_proto "" stays present = blank protocol).
func filterQuery(f map[string]any) url.Values {
	dq := url.Values{}
	names := map[string]string{"trigger_reasons": "trigger_reason", "domains": "domain"}
	for k, val := range f {
		if n, ok := names[k]; ok {
			k = n
		}
		switch x := val.(type) {
		case string:
			dq.Set(k, x)
		case float64:
			dq.Set(k, strconv.Itoa(int(x)))
		case []any:
			for _, v := range x {
				dq.Add(k, v.(string))
			}
		}
	}
	return dq
}

// mcpListArgs maps list query parameters onto list_review_items arguments.
func mcpListArgs(dq url.Values) map[string]any {
	margs := map[string]any{}
	for k, vals := range dq {
		switch k {
		case "limit", "with_total":
		case "trigger_reason":
			margs["trigger_reasons"] = vals
		case "domain":
			margs["domains"] = vals
		case "dst_port", "ids_sid", "min_risk":
			n, _ := strconv.Atoi(vals[0])
			margs[k] = n
		default:
			margs[k] = vals[0]
		}
	}
	return margs
}
