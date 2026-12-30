package integration_test

// Issue #21 release gate (SQLite + PostgreSQL via EXITWARD_TEST_PG_DSN):
// Kubernetes / K3s Pod workload identity adapter end to end — a scripted
// Kubernetes API (LIST + WATCH) drives internal/adapters/k8s against the real
// store, correlator, REST policy API and merge path.
//
//   - Watched Pod IPv4 + IPv6 traffic attributes to k8s-<ns>-<workload>
//     (overriding the cidr_map fallback); unwatched Pod IPs inside pod_cidrs
//     still fall back to cidr_map and no unknown-* host is ever created.
//   - Pod IP recycling from workload A to workload B closes A's binding at
//     B's valid_from (half-open, no overlap) and later traffic attributes to B.
//   - k8s_pod never displaces a static_inventory binding (hostNetwork Pod or a
//     regular Pod squatting on a static IP).
//   - Operator edits of a k8s-* host (display_name, role, mode, context)
//     survive later resyncs and watch events.
//   - A k8s-* host merged into another host redirects new bindings to the
//     merge target and is never re-created.
//   - Migration 0010 -> 0011 (PostgreSQL) keeps every binding and admits k8s_pod.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/adapters/k8s"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

// gateK8sAPI is a scripted Kubernetes API: LIST returns pods; each WATCH
// streams the queued lines and closes.
type gateK8sAPI struct {
	mu    sync.Mutex
	pods  []k8s.Pod
	rv    int
	lines []string
}

func (m *gateK8sAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer gate-k8s-token" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/api/v1/pods" {
		http.NotFound(w, r) // replicasets: RBAC-less fallback path
		return
	}
	if r.URL.Query().Get("watch") == "true" {
		w.WriteHeader(http.StatusOK)
		for _, l := range m.lines {
			_, _ = w.Write([]byte(l + "\n"))
		}
		m.lines = nil
		return
	}
	_ = json.NewEncoder(w).Encode(k8s.PodList{Metadata: k8s.ListMeta{ResourceVersion: fmt.Sprint(m.rv)}, Items: m.pods})
}

func (m *gateK8sAPI) event(typ string, p k8s.Pod) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rv++
	p.Metadata.ResourceVersion = fmt.Sprint(m.rv)
	b, _ := json.Marshal(p)
	m.lines = append(m.lines, fmt.Sprintf(`{"type":%q,"object":%s}`, typ, b))
	switch typ {
	case "DELETED":
		kept := m.pods[:0]
		for _, q := range m.pods {
			if q.Metadata.UID != p.Metadata.UID {
				kept = append(kept, q)
			}
		}
		m.pods = kept
	default:
		for i := range m.pods {
			if m.pods[i].Metadata.UID == p.Metadata.UID {
				m.pods[i] = p
				return
			}
		}
		m.pods = append(m.pods, p)
	}
}

func gatePod(ns, name, rsHash string, hostNet bool, ips ...string) k8s.Pod {
	var p k8s.Pod
	ctrl := true
	p.Metadata = k8s.ObjectMeta{Namespace: ns, Name: name + "-" + rsHash + "-abcde", UID: "uid/" + ns + "/" + name + "/" + strings.Join(ips, ","),
		OwnerReferences: []k8s.OwnerReference{{Kind: "ReplicaSet", Name: name + "-" + rsHash, Controller: &ctrl}}}
	p.Spec.HostNetwork = hostNet
	p.Status.Phase = "Running"
	for _, ip := range ips {
		p.Status.PodIPs = append(p.Status.PodIPs, k8s.PodIP{IP: ip})
	}
	if len(ips) > 0 {
		p.Status.PodIP = ips[0]
	}
	return p
}

var (
	webHost  = k8s.HostID("web", k8s.KindDeployment, "frontend")
	jobHost  = k8s.HostID("jobs", k8s.KindDeployment, "worker")
	edgeHost = k8s.HostID("edge", k8s.KindDeployment, "proxy")
)

const (
	podV4  = "198.18.1.10"
	podV6  = "2001:db8:1:0:42::10"
	nodeIP = "198.19.0.50"
	k8sTok = "gate-k8s-token"
	// k8sNodeMAC is node-1's NIC: un-NATted Pod traffic is forwarded with it.
	k8sNodeMAC = "02:00:5e:00:21:01"
	podNodeV4  = "198.19.0.60" // pod_cidrs address NOT covered by any cidr_map host
)

func k8sGateConfig(apiURL string) *config.ServerConfig {
	cfg := dynHostsConfig(true)
	cfg.StaticHosts = append(cfg.StaticHosts,
		config.StaticHostConfig{ID: "pods6", NetworkID: dhNet, DisplayName: "Pod network v6", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only",
			CIDRs: []string{"2001:db8:1:0:42::/80"}},
		config.StaticHostConfig{ID: "node-1", NetworkID: dhNet, DisplayName: "K3s node", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only",
			IPs: []string{nodeIP}, MACs: []string{k8sNodeMAC}})
	cfg.Kubernetes = config.KubernetesConfig{
		Enabled: true, NetworkID: dhNet, ClusterName: "gate", APIURL: apiURL, Token: k8sTok,
		PodCIDRs:          []string{"198.18.0.0/16", "198.19.0.0/24", "2001:db8:1:0:42::/80"},
		ResyncIntervalSec: 30, TimeoutSec: 5,
	}.WithDefaults()
	return cfg
}

func TestK8sPodGate(t *testing.T) {
	for _, sr := range openRawStores(t) {
		t.Run(sr.st.Driver(), func(t *testing.T) { runK8sPodGate(t, sr) })
	}
}

func runK8sPodGate(t *testing.T, sr storeWithRaw) {
	ctx := context.Background()
	st, raw := sr.st, sr.raw
	api := &gateK8sAPI{rv: 100}
	k8sSrv := httptest.NewServer(api)
	t.Cleanup(k8sSrv.Close)
	clock := time.Now().UTC().Truncate(time.Second)
	cfg := k8sGateConfig(k8sSrv.URL)
	if err := cfg.Kubernetes.Validate(map[string]struct{}{dhNet: {}}); err != nil {
		t.Fatalf("gate config: %v", err)
	}
	e := newDynHostsEnv(t, st, cfg, clock)

	w, err := k8s.New(cfg.Kubernetes, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range cfg.StaticHosts {
		if sh.NetworkID == dhNet {
			w.ReserveHostIDs(sh.ID)
		}
	}
	t0 := clock.Add(-30 * time.Minute)
	var mu sync.Mutex
	wnow := t0
	setW := func(at time.Time) { mu.Lock(); wnow = at; mu.Unlock() }
	w.SetClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return wnow })
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	resync := func(min int) {
		t.Helper()
		setW(at(min))
		if _, err := w.Resync(ctx); err != nil {
			t.Fatalf("resync @%d: %v", min, err)
		}
	}
	watch := func(min int) {
		t.Helper()
		setW(at(min))
		if _, err := w.Watch(ctx, "0", time.Now().Add(5*time.Second)); err != nil {
			t.Fatalf("watch @%d: %v", min, err)
		}
	}
	flowN := 0
	ownerOf := func(src string, min int) string {
		t.Helper()
		flowN++
		dst := fmt.Sprintf("203.0.113.%d", 100+flowN)
		id := fmt.Sprintf("k8s-f%d", flowN)
		e.send(t, e.flowAt(id, src, dst, at(min)))
		return e.owner(t, dst)
	}
	openFor := func(ip string) []string {
		return raw.col(t, `SELECT host_id || '/' || source FROM host_address_bindings WHERE network_id = ? AND ip = ? AND valid_to IS NULL ORDER BY host_id`, dhNet, ip)
	}

	// ---------------------------------------------------------------- initial LIST
	web := gatePod("web", "frontend", "6b7c9d8f5c", false, podV4, podV6)
	hostNetPod := gatePod("mon", "node-exporter", "5f6d7a8b9c", true, nodeIP)
	squatter := gatePod("tools", "squatter", "7d4b9c8xz5", false, nodeIP)
	api.mu.Lock()
	api.pods = []k8s.Pod{web, hostNetPod, squatter}
	api.mu.Unlock()
	resync(1)

	if got := openFor(podV4); strings.Join(got, ",") != webHost+"/k8s_pod" {
		t.Fatalf("open bindings for %s: %v", podV4, got)
	}
	if got := openFor(podV6); strings.Join(got, ",") != webHost+"/k8s_pod" {
		t.Fatalf("open bindings for %s: %v", podV6, got)
	}
	h, err := st.GetHost(ctx, dhNet, webHost)
	if err != nil || h.Role != "container" || h.Mode != "observe" || h.AgentAutonomy != "suggest_only" || h.NameSource != "auto" || h.DisplayName != "web/frontend" {
		t.Fatalf("k8s host: %+v %v", h, err)
	}
	if c, err := hostctx.Parse(h.Context); err != nil || c.Summary != "Kubernetes Deployment web/frontend (cluster gate)" || strings.Join(c.Tags, ",") != "k8s,kind-deployment,ns-web" {
		t.Fatalf("seed context: %s %v", h.Context, err)
	}

	// Watched Pod IPv4 + IPv6 -> k8s workload host; unwatched pod IPs -> cidr_map.
	if got := ownerOf(podV4, 2); got != webHost {
		t.Fatalf("v4 pod owner %s", got)
	}
	if got := ownerOf(podV6, 2); got != webHost {
		t.Fatalf("v6 pod owner %s", got)
	}
	if got := ownerOf("198.18.1.99", 2); got != "pods" {
		t.Fatalf("unwatched v4 owner %s, want cidr_map pods", got)
	}
	if got := ownerOf("198.18.200.7", 2); got != "batch" {
		t.Fatalf("unwatched v4 (more specific cidr_map) owner %s, want batch", got)
	}
	if got := ownerOf("2001:db8:1:0:42::99", 2); got != "pods6" {
		t.Fatalf("unwatched v6 owner %s, want pods6", got)
	}

	// hostNetwork pods and static IP squatters never displace static_inventory.
	if got := openFor(nodeIP); strings.Join(got, ",") != "node-1/static_inventory" {
		t.Fatalf("node IP bindings: %v", got)
	}
	if n := raw.count(t, `SELECT COUNT(*) FROM hosts WHERE network_id = ? AND id LIKE 'k8s-mon-%'`, dhNet); n != 0 {
		t.Fatal("hostNetwork pod created a host")
	}
	if got := ownerOf(nodeIP, 3); got != "node-1" {
		t.Fatalf("node IP owner %s", got)
	}
	if st := w.Stats(); st.SkippedPrecedence < 1 {
		t.Fatalf("squatter precedence not counted: %+v", st)
	}

	// ---------------------------------------------------------------- node MAC never steals a Pod IP
	// A Pod IP inside pod_cidrs but outside every cidr_map prefix, seen on L2
	// with the forwarding node's MAC (a named static host), must not fan out
	// into a node-1 binding that would displace the k8s_pod binding.
	edge := gatePod("edge", "proxy", "9b8c7d6f5e", false, podNodeV4)
	api.event("ADDED", edge)
	watch(3)
	e.send(t, protocol.TelemetryEvent{Kind: protocol.EventKindHostBinding, EventID: "k8s-l2-1", ObservedAt: at(4),
		HostBinding: &protocol.HostBindingObservation{IP: podNodeV4, MAC: k8sNodeMAC}})
	if got := openFor(podNodeV4); strings.Join(got, ",") != edgeHost+"/k8s_pod" {
		t.Fatalf("node MAC sighting displaced the pod binding: %v", got)
	}
	if got := ownerOf(podNodeV4, 4); got != edgeHost {
		t.Fatalf("pod behind node MAC owner %s", got)
	}

	// ---------------------------------------------------------------- Pod IP recycling A -> B
	job := gatePod("jobs", "worker", "8c9d7b6f5d", false, podV4)
	webV6only := web
	webV6only.Status.PodIPs = []k8s.PodIP{{IP: podV6}}
	webV6only.Status.PodIP = podV6
	webV6only.Metadata.UID = "uid/web/frontend/v6-replacement"
	webV6only.Metadata.Name = "frontend-6b7c9d8f5c-fghij"
	api.event("ADDED", job)       // B gets A's IPv4 before A's DELETED arrives
	api.event("ADDED", webV6only) // web replacement keeps the IPv6
	api.event("DELETED", web)     // A gone
	watch(10)
	if got := openFor(podV4); strings.Join(got, ",") != jobHost+"/k8s_pod" {
		t.Fatalf("after recycle %s: %v", podV4, got)
	}
	if got := openFor(podV6); strings.Join(got, ",") != webHost+"/k8s_pod" {
		t.Fatalf("v6 after same-workload replacement: %v", got)
	}
	// A's v4 binding closed exactly at B's valid_from; intervals disjoint.
	rows := raw.query(t, `SELECT host_id, valid_from, COALESCE(valid_to, valid_from) FROM host_address_bindings WHERE network_id = ? AND ip = ? ORDER BY valid_from`, dhNet, podV4)
	if len(rows) != 2 || rows[0][0] != webHost || rows[1][0] != jobHost || rows[0][2] != rows[1][1] {
		t.Fatalf("recycled history: %v", rows)
	}
	if got := ownerOf(podV4, 5); got != webHost {
		t.Fatalf("pre-recycle history owner %s, want %s", got, webHost)
	}
	if got := ownerOf(podV4, 11); got != jobHost {
		t.Fatalf("post-recycle owner %s, want %s", got, jobHost)
	}

	// Backdated recycling (store level, both dialects): a k8s_pod binding
	// whose valid_from precedes another workload's open k8s_pod binding of
	// the same IP drops it instead of failing with an overlap.
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: dhNet, IP: "198.18.7.7", HostID: jobHost, Source: store.SourceK8sPod, ValidFrom: at(9)}); err != nil {
		t.Fatal(err)
	}
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: dhNet, IP: "198.18.7.7", HostID: webHost, Source: store.SourceK8sPod, ValidFrom: at(8)}); err != nil {
		t.Fatalf("backdated k8s_pod recycle: %v", err)
	}
	if got := openFor("198.18.7.7"); strings.Join(got, ",") != webHost+"/k8s_pod" {
		t.Fatalf("backdated recycle: %v", got)
	}
	if n := raw.count(t, `SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND ip = ?`, dhNet, "198.18.7.7"); n != 1 {
		t.Fatalf("backdated recycle rows: %d", n)
	}

	// A k8s withdrawal never closes an operator / static binding of the same host.
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: dhNet, IP: "198.18.7.8", HostID: jobHost, Source: "static_inventory", ValidFrom: at(9)}); err != nil {
		t.Fatal(err)
	}
	if closed, err := st.CloseSourceBinding(ctx, dhNet, "198.18.7.8", jobHost, store.SourceK8sPod, at(10)); err != nil || closed {
		t.Fatalf("CloseSourceBinding touched a static binding: %v %v", closed, err)
	}
	if got := openFor("198.18.7.8"); strings.Join(got, ",") != jobHost+"/static_inventory" {
		t.Fatalf("static binding of a k8s host: %v", got)
	}

	// Operators cannot create a host in the adapter's generated id form, so a
	// workload can never adopt an operator-made host.
	if code, _, out := e.hc.do("POST", "admin-secret", "/api/v1/hosts", "", map[string]any{"network_id": dhNet,
		"host_id": k8s.HostID("web", k8s.KindDeployment, "spoof"), "display_name": "Spoof", "role": "server", "reason": "spoof"}); code != http.StatusBadRequest {
		t.Fatalf("create_host with generated k8s id form: %d %v", code, out)
	}

	// ---------------------------------------------------------------- operator edits survive resyncs
	base := "/api/v1/hosts/" + dhNet + "/" + webHost
	if code, _, out := e.hc.do("POST", "admin-secret", base+"/profile", "", map[string]any{"display_name": "Shop frontend", "role": "server", "reason": "claim"}); code != 200 {
		t.Fatalf("update_host on k8s host: %d %v", code, out)
	}
	if code, _, out := e.hc.do("POST", "admin-secret", base+"/mode", "", map[string]any{"mode": "warn", "reason": "watch it"}); code != 200 {
		t.Fatalf("set_host_mode on k8s host: %d %v", code, out)
	}
	cur, _ := st.GetHost(ctx, dhNet, webHost)
	if code, _, out := e.hc.do("PUT", "triage-secret", base+"/context", "", map[string]any{"context": map[string]any{"summary": "operator summary", "tags": []string{"shop"}},
		"expected_context_version": cur.ContextVersion, "reason": "doc"}); code != 200 {
		t.Fatalf("update_host_context on k8s host: %d %v", code, out)
	}
	edited, _ := st.GetHost(ctx, dhNet, webHost)
	resync(12)
	api.event("MODIFIED", webV6only)
	watch(13)
	resync(14)
	after, _ := st.GetHost(ctx, dhNet, webHost)
	if after.DisplayName != "Shop frontend" || after.Role != "server" || after.Mode != "warn" || string(after.Context) != string(edited.Context) ||
		after.ContextVersion != edited.ContextVersion || after.NameSource != "operator" || !strings.Contains(string(after.Context), "operator summary") {
		t.Fatalf("operator edits overwritten:\nedited %+v\nafter  %+v", edited, after)
	}
	if got := openFor(podV6); strings.Join(got, ",") != webHost+"/k8s_pod" {
		t.Fatalf("v6 after resyncs: %v", got)
	}

	// ---------------------------------------------------------------- merged k8s host redirects new bindings
	if code, _, out := e.hc.do("POST", "admin-secret", base+"/merge", "", map[string]any{"target_host_id": "ws-1", "reason": "same app"}); code != 200 {
		t.Fatalf("merge k8s host: %d %v", code, out)
	}
	if got := openFor(podV6); strings.Join(got, ",") != "ws-1/k8s_pod" {
		t.Fatalf("v6 after merge: %v", got)
	}
	newWeb := gatePod("web", "frontend", "6b7c9d8f5c", false, "198.18.1.12")
	newWeb.Metadata.UID = "uid/web/frontend/after-merge"
	api.event("ADDED", newWeb)
	watch(20)
	resync(21)
	if got := openFor("198.18.1.12"); strings.Join(got, ",") != "ws-1/k8s_pod" {
		t.Fatalf("new pod of merged workload: %v", got)
	}
	if got := openFor(podV6); strings.Join(got, ",") != "ws-1/k8s_pod" {
		t.Fatalf("v6 after post-merge resync: %v", got)
	}
	if _, err := st.GetHost(ctx, dhNet, webHost); err == nil {
		t.Fatal("merged k8s host re-created")
	}
	if got := ownerOf("198.18.1.12", 22); got != "ws-1" {
		t.Fatalf("merged workload owner %s", got)
	}

	// ---------------------------------------------------------------- deletion / resync closes stale bindings
	api.mu.Lock()
	api.pods = nil
	api.mu.Unlock()
	resync(30)
	if n := raw.count(t, `SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND source = 'k8s_pod' AND valid_to IS NULL`, dhNet); n != 0 {
		t.Fatalf("%d k8s_pod bindings left open after the cluster emptied", n)
	}
	if got := openFor(nodeIP); strings.Join(got, ",") != "node-1/static_inventory" {
		t.Fatalf("node IP after final resync: %v", got)
	}
	if got := ownerOf(podV4, 31); got != "pods" {
		t.Fatalf("pod IP after workload left: owner %s, want cidr_map pods", got)
	}
	if n := raw.count(t, `SELECT COUNT(*) FROM hosts WHERE network_id = ? AND id LIKE 'unknown-%'`, dhNet); n != 0 {
		t.Fatalf("%d unknown-* hosts created", n)
	}
}

// pgSchemaAt0010 creates a fresh schema migrated (via the embedded SQL) up
// to 0010 and returns its scoped DSN and a connection to it.
func pgSchemaAt0010(t *testing.T, pgDSN string) (string, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	schema := "exitward_mig11_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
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
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	entries, err := store.MigrationsFS.ReadDir("migrations/postgres")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if name >= "0011" {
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
	return scoped, conn
}

func pgConstraints(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	rows, err := conn.Query(context.Background(), `SELECT conname || '=' || pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conrelid = 'host_address_bindings'::regclass AND contype = 'c' ORDER BY conname`)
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
	return strings.Join(out, "\n")
}

// TestK8sPodSourceMigrationPostgres upgrades a populated PostgreSQL schema
// from 0010 to 0011_k8s_pod_source: every binding survives unchanged, k8s_pod
// inserts succeed while other unknown sources stay rejected, an unrelated
// site-specific CHECK on source survives, and a missing or duplicated
// original constraint makes the migration fail closed.
func TestK8sPodSourceMigrationPostgres(t *testing.T) {
	pgDSN := os.Getenv("EXITWARD_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("EXITWARD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	scoped, conn := pgSchemaAt0010(t, pgDSN)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, s := range []string{
		`INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, name_source)
		 VALUES ('ws-1', 'net-a', 'WS', 'workstation', 'warn', FALSE, 'none', '', $1, $1, 'config')`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('b1', 'net-a', '192.0.2.10', 'ws-1', '', 'static_inventory', $1)`,
		`INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to) VALUES ('b2', 'net-a', '192.0.2.11', 'ws-1', '02:00:5e:00:00:01', 'observed', $1::timestamptz, $1::timestamptz + interval '1 hour')`,
	} {
		if _, err := conn.Exec(ctx, s, at); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
	// A site-specific, unrelated CHECK on the same column must survive.
	if _, err := conn.Exec(ctx, `ALTER TABLE host_address_bindings ADD CONSTRAINT site_no_cidr_map CHECK (source <> 'cidr_map')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('k0', 'net-a', '10.42.0.5', 'ws-1', '', 'k8s_pod', now())`); err == nil {
		t.Fatal("k8s_pod accepted before 0011")
	}
	dump := func() string {
		rows, err := conn.Query(ctx, `SELECT id || '|' || ip || '|' || host_id || '|' || mac || '|' || source || '|' || valid_from::text || '|' || COALESCE(valid_to::text, '-') FROM host_address_bindings ORDER BY id`)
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
		return strings.Join(out, "\n")
	}
	before := dump()
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate 0010 -> 0011: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if after := dump(); after != before {
		t.Fatalf("bindings changed:\nbefore %s\nafter  %s", before, after)
	}
	cons := pgConstraints(t, conn)
	if !strings.Contains(cons, "site_no_cidr_map=CHECK ((source <> 'cidr_map'::text))") ||
		!strings.Contains(cons, "host_address_bindings_source_check=CHECK ((source = ANY (ARRAY['static_inventory'::text, 'cidr_map'::text, 'observed'::text, 'k8s_pod'::text])))") ||
		strings.Count(cons, "source = ANY") != 1 {
		t.Fatalf("constraints after 0011:\n%s", cons)
	}
	if err := st.BindHostAddress(ctx, store.AddressBinding{NetworkID: "net-a", IP: "10.42.0.5", HostID: "ws-1", Source: store.SourceK8sPod, ValidFrom: at}); err != nil {
		t.Fatalf("k8s_pod binding after 0011: %v", err)
	}
	for _, bad := range []string{"bogus", "cidr_map"} {
		if _, err := conn.Exec(ctx, `INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from) VALUES ('x-'||$1, 'net-a', '10.42.0.6', 'ws-1', '', $1, now())`, bad); err == nil {
			t.Fatalf("source %q accepted after 0011", bad)
		}
	}

	// Fail closed: the original constraint missing, or present twice.
	for name, prep := range map[string]string{
		"missing":   `ALTER TABLE host_address_bindings DROP CONSTRAINT host_address_bindings_source_check`,
		"duplicate": `ALTER TABLE host_address_bindings ADD CONSTRAINT dup_source CHECK (source IN ('static_inventory', 'cidr_map', 'observed'))`,
	} {
		t.Run(name, func(t *testing.T) {
			scoped, conn := pgSchemaAt0010(t, pgDSN)
			if _, err := conn.Exec(ctx, prep); err != nil {
				t.Fatal(err)
			}
			beforeCons := pgConstraints(t, conn)
			st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "postgres", DSN: scoped, MaxOpenConns: 2})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.Migrate(ctx); err == nil || !strings.Contains(err.Error(), "expected exactly one") {
				t.Fatalf("0011 must fail closed (%s): %v", name, err)
			}
			if got := pgConstraints(t, conn); got != beforeCons {
				t.Fatalf("failed migration changed constraints:\n%s\nvs\n%s", got, beforeCons)
			}
			var n int
			if err := conn.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = '0011_k8s_pod_source.sql'`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("0011 recorded after failure: %d %v", n, err)
			}
		})
	}
}
