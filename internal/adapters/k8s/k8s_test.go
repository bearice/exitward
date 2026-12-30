package k8s

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
)

const testNet = "net-k"

func tru() *bool { b := true; return &b }

func owner(kind, name string, controller bool) OwnerReference {
	o := OwnerReference{Kind: kind, Name: name, UID: "uid-" + name}
	if controller {
		o.Controller = tru()
	}
	return o
}

func mkPod(ns, name, phase string, owners []OwnerReference, ips ...string) Pod {
	var p Pod
	p.Metadata = ObjectMeta{Namespace: ns, Name: name, UID: "uid-" + ns + "/" + name, OwnerReferences: owners, ResourceVersion: "1"}
	p.Status.Phase = phase
	for _, ip := range ips {
		p.Status.PodIPs = append(p.Status.PodIPs, PodIP{IP: ip})
	}
	if len(ips) > 0 {
		p.Status.PodIP = ips[0]
	}
	return p
}

// ---------------------------------------------------------------- pure helpers

func TestResolveWorkload(t *testing.T) {
	rs := map[string]string{"web/frontend-6b7c9d8f5c": "frontend", "web/orphan-rs": ""}
	agg := map[string]bool{"ci": true}
	cases := []struct {
		name      string
		pod       Pod
		rs        map[string]string
		kind, wl  string
		hostID    string
		display   string
		summaryNS string
	}{
		{"deployment via rs map", mkPod("web", "frontend-6b7c9d8f5c-x2x9z", "Running", []OwnerReference{owner("ReplicaSet", "frontend-6b7c9d8f5c", true)}), rs,
			KindDeployment, "frontend", "k8s-web-frontend", "web/frontend", ""},
		{"deployment via hash strip (no rs map)", mkPod("web", "api-7d4b9c8xz5-abcde", "Running", []OwnerReference{owner("ReplicaSet", "api-7d4b9c8xz5", true)}), nil,
			KindDeployment, "api", "k8s-web-api", "web/api", ""},
		{"deployment via hex hash strip, rs not cached", mkPod("web", "api-5f6d7a8b9c-abcde", "Running", []OwnerReference{owner("ReplicaSet", "api-5f6d7a8b9c", true)}), rs,
			KindDeployment, "api", "k8s-web-api", "web/api", ""},
		{"bare replicaset from rs map", mkPod("web", "orphan-rs-q8w7e", "Running", []OwnerReference{owner("ReplicaSet", "orphan-rs", true)}), rs,
			KindReplicaSet, "orphan-rs", "k8s-web-orphan-rs", "web/orphan-rs", ""},
		{"statefulset", mkPod("db", "pg-0", "Running", []OwnerReference{owner("StatefulSet", "pg", true)}), rs,
			"StatefulSet", "pg", "k8s-db-pg", "db/pg", ""},
		{"daemonset", mkPod("mon", "node-exporter-abcde", "Running", []OwnerReference{owner("DaemonSet", "node-exporter", true)}), rs,
			"DaemonSet", "node-exporter", "k8s-mon-node-exporter", "mon/node-exporter", ""},
		{"cronjob child job", mkPod("ops", "backup-28934520-xyzab", "Running", []OwnerReference{owner("Job", "backup-28934520", true)}), rs,
			KindCronJob, "backup", "k8s-ops-backup", "ops/backup", ""},
		{"plain job", mkPod("ops", "migrate-schema-abcde", "Running", []OwnerReference{owner("Job", "migrate-schema", true)}), rs,
			KindJob, "migrate-schema", "k8s-ops-migrate-schema", "ops/migrate-schema", ""},
		{"ephemeral runner", mkPod("arc", "linux-x64-7xk2p-runner-9zq4m", "Running", []OwnerReference{owner("EphemeralRunner", "linux-x64-7xk2p-runner-9zq4m", true)}), rs,
			KindEphemeralRunnerSet, "linux-x64-7xk2p", "k8s-arc-linux-x64-7xk2p", "arc/linux-x64-7xk2p", ""},
		{"custom controller", mkPod("arc", "listener-abc", "Running", []OwnerReference{owner("AutoscalingListener", "linux-x64-listener", true)}), rs,
			"AutoscalingListener", "linux-x64-listener", "k8s-arc-linux-x64-listener", "arc/linux-x64-listener", ""},
		{"controller preferred over first owner", mkPod("db", "pg-1", "Running", []OwnerReference{owner("ConfigMap", "cm", false), owner("StatefulSet", "pg", true)}), rs,
			"StatefulSet", "pg", "k8s-db-pg", "db/pg", ""},
		{"first owner when none is controller", mkPod("db", "pg-2", "Running", []OwnerReference{owner("StatefulSet", "pg", false)}), rs,
			"StatefulSet", "pg", "k8s-db-pg", "db/pg", ""},
		{"bare pod", mkPod("default", "debug-shell", "Running", nil), rs,
			KindPod, "debug-shell", "k8s-default-debug-shell", "default/debug-shell", ""},
		{"static mirror pod", mkPod("default", "etcd-node-a", "Running", []OwnerReference{owner("Node", "node-a", true)}), rs,
			KindPod, "etcd", "k8s-default-etcd", "default/etcd", ""},
		{"namespace aggregation", mkPod("ci", "build-abc", "Running", []OwnerReference{owner("Job", "build", true)}), rs,
			KindNamespace, "*", "k8s-ci", "ci/*", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := ResolveWorkload(&c.pod, c.rs, agg)
			if w.Kind != c.kind || w.Name != c.wl || w.HostID != HostID(w.Namespace, c.kind, c.wl) || !strings.HasPrefix(w.HostID, c.hostID+"-") || w.DisplayName != c.display {
				t.Fatalf("got %+v, want kind=%s name=%s host=%s display=%s", w, c.kind, c.wl, c.hostID, c.display)
			}
		})
	}
}

var validHostID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// hid is the deterministic host ID of a workload (tests).
func hid(ns, kind, name string) string { return HostID(ns, kind, name) }

func TestHostID(t *testing.T) {
	digestForm := regexp.MustCompile(`^k8s-[a-z0-9._-]+-[0-9a-f]{12}$`)
	if got := HostID("Web_NS", KindDeployment, "Front End"); !strings.HasPrefix(got, "k8s-web_ns-front-end-") || !digestForm.MatchString(got) {
		t.Fatalf("sanitize: %q", got)
	}
	if got := HostID("ci", KindNamespace, AggregateWorkload); !strings.HasPrefix(got, "k8s-ci-") || !digestForm.MatchString(got) {
		t.Fatalf("aggregate: %q", got)
	}
	// Separator-ambiguous slugs and same-name different kinds never collide.
	ids := map[string]string{}
	for _, tu := range [][3]string{
		{"a", "StatefulSet", "b-c"}, {"a-b", "StatefulSet", "c"}, {"a-b-c", KindNamespace, AggregateWorkload},
		{"web", KindDeployment, "x"}, {"web", "StatefulSet", "x"}, {"web", "DaemonSet", "x"}, {"web", KindPod, "x"},
		{"web", KindNamespace, AggregateWorkload}, {"web-x", KindNamespace, AggregateWorkload},
	} {
		id := HostID(tu[0], tu[1], tu[2])
		if prev, dup := ids[id]; dup {
			t.Fatalf("%v and %s share host id %s", tu, prev, id)
		}
		ids[id] = fmt.Sprint(tu)
		if !digestForm.MatchString(id) || !validHostID.MatchString(id) || !config.IsK8sWorkloadHostID(id) {
			t.Fatalf("%v: invalid id %q", tu, id)
		}
		if id != HostID(tu[0], tu[1], tu[2]) {
			t.Fatal("HostID is not deterministic")
		}
	}
	// The digest is over the length-delimited tuple, not a joined string.
	if IdentityDigest("a", "b", "c") == IdentityDigest("a", "bc", "") || IdentityDigest("a/b", "c", "d") == IdentityDigest("a", "b/c", "d") {
		t.Fatal("identity digest is not length-delimited")
	}
	// Long names: <= 64 chars, slug truncated cleanly, still distinct.
	ns := "team-" + strings.Repeat("n", 50)
	a := HostID(ns, KindDeployment, "service-"+strings.Repeat("a", 60))
	b := HostID(ns, KindDeployment, "service-"+strings.Repeat("a", 59)+"b")
	if len(a) != 64 || !validHostID.MatchString(a) || !validHostID.MatchString(b) || a == b {
		t.Fatalf("long ids: %q %q", a, b)
	}
	c := HostID(strings.Repeat("x", 50), KindPod, "-"+strings.Repeat("y", 20))
	if strings.Contains(c, "--") || !validHostID.MatchString(c) {
		t.Fatalf("trim: %q", c)
	}
	// Golden value: the identity scheme must never change silently (it keys
	// host policy and history across releases).
	if got := HostID("web", KindDeployment, "frontend"); got != "k8s-web-frontend-8f2c167aedfa" {
		t.Fatalf("golden workload id changed: %q", got)
	}
	if got := HostID("ci", KindNamespace, AggregateWorkload); got != "k8s-ci-8f911731b8ec" {
		t.Fatalf("golden aggregate id changed: %q", got)
	}
}

func TestSeedContextValid(t *testing.T) {
	w := ResolveWorkload(&Pod{Metadata: ObjectMeta{Namespace: "web", Name: "p", OwnerReferences: []OwnerReference{owner("StatefulSet", "pg", true)}}}, nil, nil)
	raw := SeedContext(w, "prod-1")
	c, err := hostctx.Parse(raw)
	if err != nil {
		t.Fatalf("seed context must pass update_host_context validation: %v (%s)", err, raw)
	}
	if c.Summary != "Kubernetes StatefulSet web/pg (cluster prod-1)" || strings.Join(c.Tags, ",") != "k8s,kind-statefulset,ns-web" {
		t.Fatalf("seed: %+v", c)
	}
	long := ResolveWorkload(&Pod{Metadata: ObjectMeta{Namespace: strings.Repeat("n", 63), Name: "p"}}, nil, nil)
	if _, err := hostctx.Parse(SeedContext(long, "default")); err != nil {
		t.Fatalf("long namespace tag: %v", err)
	}
}

// ---------------------------------------------------------------- store + watcher

func openStore(t *testing.T) store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := factory.Open(ctx, config.DatabaseConfig{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "k8s.db"), SQLiteSyncMode: "FULL", MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testCfg(apiURL string) config.KubernetesConfig {
	return config.KubernetesConfig{
		Enabled: true, NetworkID: testNet, ClusterName: "test", APIURL: apiURL, Token: "test-token",
		PodCIDRs:             []string{"10.42.0.0/16", "2001:db8:42::/64"},
		NamespaceAggregation: []string{"ci"},
		ExcludeNamespaces:    []string{"kube-system"},
		ResyncIntervalSec:    30, TimeoutSec: 5,
	}
}

type watchResp struct {
	status int
	lines  []string
}

// mockAPI is a scripted Kubernetes API server.
type mockAPI struct {
	mu         sync.Mutex
	pods       []Pod
	rv         string
	rs         []ReplicaSet
	rsStatus   int // non-zero: replicasets returns this status
	listStatus int
	watches    []watchResp
	listCalls  int
	watchRVs   []string
	badAuth    int
	padBytes   int
}

func (m *mockAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		m.badAuth++
		http.Error(w, `{"kind":"Status","code":401,"reason":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/apis/apps/v1/replicasets":
		if m.rsStatus != 0 {
			http.Error(w, `{"kind":"Status","reason":"Forbidden"}`, m.rsStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(ReplicaSetList{Metadata: ListMeta{ResourceVersion: m.rv}, Items: m.rs})
	case "/api/v1/pods":
		if r.URL.Query().Get("watch") == "true" {
			m.watchRVs = append(m.watchRVs, r.URL.Query().Get("resourceVersion"))
			if r.URL.Query().Get("allowWatchBookmarks") != "true" {
				http.Error(w, "bookmarks not requested", http.StatusBadRequest)
				return
			}
			if len(m.watches) == 0 {
				w.WriteHeader(http.StatusOK) // empty stream: closes immediately
				return
			}
			resp := m.watches[0]
			m.watches = m.watches[1:]
			if resp.status != 0 {
				http.Error(w, `{"kind":"Status","code":410,"reason":"Expired"}`, resp.status)
				return
			}
			w.WriteHeader(http.StatusOK)
			for _, l := range resp.lines {
				_, _ = w.Write([]byte(l + "\n"))
				w.(http.Flusher).Flush()
			}
			return
		}
		m.listCalls++
		if m.listStatus != 0 {
			http.Error(w, "boom", m.listStatus)
			return
		}
		b, _ := json.Marshal(PodList{Metadata: ListMeta{ResourceVersion: m.rv}, Items: m.pods})
		if m.padBytes > 0 {
			b = append(b[:len(b)-1], []byte(`,"pad":"`+strings.Repeat("x", m.padBytes)+`"}`)...)
		}
		_, _ = w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

func (m *mockAPI) set(f func(m *mockAPI)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(m)
}

func ev(typ string, obj any) string {
	b, _ := json.Marshal(obj)
	return fmt.Sprintf(`{"type":%q,"object":%s}`, typ, b)
}

func withRV(p Pod, rv string) Pod { p.Metadata.ResourceVersion = rv; return p }

type env struct {
	t   *testing.T
	st  store.Store
	api *mockAPI
	srv *httptest.Server
	w   *Watcher
	sec atomic.Int64
}

func newEnv(t *testing.T, mutate func(*config.KubernetesConfig)) *env {
	t.Helper()
	e := &env{t: t, st: openStore(t), api: &mockAPI{rv: "100"}}
	e.srv = httptest.NewServer(e.api)
	t.Cleanup(e.srv.Close)
	cfg := testCfg(e.srv.URL)
	if mutate != nil {
		mutate(&cfg)
	}
	w, err := New(cfg, e.st, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	w.SetClock(func() time.Time { return base.Add(time.Duration(e.sec.Add(1)) * time.Second) })
	w.SetBackoff(5*time.Millisecond, 20*time.Millisecond)
	e.w = w
	return e
}

// active returns ip -> host of open k8s_pod bindings.
func (e *env) active() map[string]string {
	e.t.Helper()
	bs, err := e.st.ListActiveBindingsBySource(context.Background(), testNet, store.SourceK8sPod)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]string{}
	for _, b := range bs {
		if prev, dup := out[b.IP]; dup {
			e.t.Fatalf("two open bindings for %s: %s and %s", b.IP, prev, b.HostID)
		}
		out[b.IP] = b.HostID
	}
	return out
}

func (e *env) wantActive(want map[string]string) {
	e.t.Helper()
	got := e.active()
	if fmt.Sprint(sortedMap(got)) != fmt.Sprint(sortedMap(want)) {
		e.t.Fatalf("active k8s_pod bindings:\n got %v\nwant %v", sortedMap(got), sortedMap(want))
	}
}

func sortedMap(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func (e *env) resync() string {
	e.t.Helper()
	rv, err := e.w.Resync(context.Background())
	if err != nil {
		e.t.Fatalf("resync: %v", err)
	}
	return rv
}

func (e *env) watch(rv string) (string, error) {
	return e.w.Watch(context.Background(), rv, time.Now().Add(5*time.Second))
}

func deploy(name string) []OwnerReference {
	return []OwnerReference{owner("ReplicaSet", name+"-6b7c9d8f5c", true)}
}

func TestSafetyFilters(t *testing.T) {
	e := newEnv(t, nil)
	hostNet := mkPod("web", "node-agent-abcde", "Running", []OwnerReference{owner("DaemonSet", "node-agent", true)}, "10.42.0.9")
	hostNet.Spec.HostNetwork = true
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{
			hostNet,
			mkPod("web", "done-abcde", "Succeeded", []OwnerReference{owner("Job", "done", true)}, "10.42.0.10"),
			mkPod("web", "crash-abcde", "Failed", []OwnerReference{owner("Job", "crash", true)}, "10.42.0.11"),
			mkPod("kube-system", "coredns-6b7c9d8f5c-abcde", "Running", deploy("coredns"), "10.42.0.12"),
			mkPod("web", "outside-6b7c9d8f5c-abcde", "Running", deploy("outside"), "192.0.2.44", "2001:db8:99::4"),
			mkPod("web", "dual-6b7c9d8f5c-abcde", "Running", deploy("dual"), "10.42.1.5", "2001:db8:42::1:5", "10.42.1.5"),
			mkPod("web", "pending-6b7c9d8f5c-abcde", "Pending", deploy("pending")),
		}
	})
	e.resync()
	e.wantActive(map[string]string{"10.42.1.5": hid("web", KindDeployment, "dual"), "2001:db8:42::1:5": hid("web", KindDeployment, "dual")})
	for _, id := range []string{hid("web", "DaemonSet", "node-agent"), hid("web", KindJob, "done"), hid("web", KindJob, "crash"), hid("kube-system", KindDeployment, "coredns"), hid("web", KindDeployment, "outside"), hid("web", KindDeployment, "pending")} {
		if _, err := e.st.GetHost(context.Background(), testNet, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("filtered pod created host %s (err %v)", id, err)
		}
	}
	h, err := e.st.GetHost(context.Background(), testNet, hid("web", KindDeployment, "dual"))
	if err != nil || h.Role != "container" || h.Mode != "observe" || h.AgentAutonomy != "suggest_only" || h.NameSource != "auto" || h.DisplayName != "web/dual" {
		t.Fatalf("host: %+v %v", h, err)
	}
	c, _ := hostctx.Parse(h.Context)
	if c.Summary != "Kubernetes Deployment web/dual (cluster test)" || strings.Join(c.Tags, ",") != "k8s,kind-deployment,ns-web" || h.ContextVersion != 0 {
		t.Fatalf("seed context: %+v v%d", c, h.ContextVersion)
	}

	// MODIFIED -> Succeeded closes both bindings immediately.
	done := withRV(mkPod("web", "dual-6b7c9d8f5c-abcde", "Succeeded", deploy("dual"), "10.42.1.5", "2001:db8:42::1:5"), "101")
	e.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{ev("MODIFIED", done)}}} })
	if rv, err := e.watch("100"); err != nil || rv != "101" {
		t.Fatalf("watch: %q %v", rv, err)
	}
	e.wantActive(map[string]string{})
	// A pod turning hostNetwork (or failing) never re-binds.
	hn := withRV(mkPod("web", "x-6b7c9d8f5c-abcde", "Running", deploy("x"), "10.42.1.6"), "102")
	hn.Spec.HostNetwork = true
	e.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{ev("ADDED", hn)}}} })
	if _, err := e.watch("101"); err != nil {
		t.Fatal(err)
	}
	e.wantActive(map[string]string{})
}

func TestListWatchLifecycle(t *testing.T) {
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) {
		m.rs = []ReplicaSet{{Metadata: ObjectMeta{Namespace: "web", Name: "frontend-6b7c9d8f5c", OwnerReferences: []OwnerReference{owner("Deployment", "frontend", true)}}}}
		m.pods = []Pod{mkPod("web", "frontend-6b7c9d8f5c-aaaaa", "Running", deploy("frontend"), "10.42.0.5")}
	})
	if rv := e.resync(); rv != "100" {
		t.Fatalf("rv %q", rv)
	}
	if !e.w.Stats().ReplicaSetLookup {
		t.Fatal("replicaset lookup should be available")
	}
	e.wantActive(map[string]string{"10.42.0.5": hid("web", KindDeployment, "frontend")})

	pod2 := withRV(mkPod("web", "frontend-6b7c9d8f5c-bbbbb", "Running", deploy("frontend"), "10.42.0.6", "2001:db8:42::6"), "101")
	pod2mod := withRV(mkPod("web", "frontend-6b7c9d8f5c-bbbbb", "Running", deploy("frontend"), "10.42.0.7", "2001:db8:42::6"), "102")
	pod1 := withRV(mkPod("web", "frontend-6b7c9d8f5c-aaaaa", "Running", deploy("frontend"), "10.42.0.5"), "104")
	bookmark := Pod{Metadata: ObjectMeta{ResourceVersion: "103"}}
	e.api.set(func(m *mockAPI) {
		m.watches = []watchResp{{lines: []string{
			ev("ADDED", pod2), ev("MODIFIED", pod2mod), ev("BOOKMARK", bookmark), ev("DELETED", pod1),
		}}}
	})
	rv, err := e.watch("100")
	if err != nil || rv != "104" {
		t.Fatalf("watch rv=%q err=%v", rv, err)
	}
	// pod2's IPv4 changed: the old one closed immediately; pod1 deleted.
	e.wantActive(map[string]string{"10.42.0.7": hid("web", KindDeployment, "frontend"), "2001:db8:42::6": hid("web", KindDeployment, "frontend")})
	if got := e.api.watchRVs; len(got) != 1 || got[0] != "100" {
		t.Fatalf("watch resourceVersions %v", got)
	}

	// A malformed line does not end the stream.
	pod3 := withRV(mkPod("db", "pg-0", "Running", []OwnerReference{owner("StatefulSet", "pg", true)}, "10.42.3.1"), "105")
	e.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{`{"type":`, ev("ADDED", pod3)}}} })
	if rv, err = e.watch(rv); err != nil || rv != "105" {
		t.Fatalf("watch after malformed: %q %v", rv, err)
	}
	e.wantActive(map[string]string{"10.42.0.7": hid("web", KindDeployment, "frontend"), "2001:db8:42::6": hid("web", KindDeployment, "frontend"), "10.42.3.1": hid("db", "StatefulSet", "pg")})
}

func TestSameWorkloadIPReuseRefcount(t *testing.T) {
	// A replacement pod of the same workload reuses the IP before the old
	// pod's DELETED arrives: the binding must stay open.
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{mkPod("web", "api-6b7c9d8f5c-aaaaa", "Running", deploy("api"), "10.42.0.20")}
	})
	e.resync()
	newPod := withRV(mkPod("web", "api-6b7c9d8f5c-bbbbb", "Running", deploy("api"), "10.42.0.20"), "101")
	oldPod := withRV(mkPod("web", "api-6b7c9d8f5c-aaaaa", "Running", deploy("api"), "10.42.0.20"), "102")
	e.api.set(func(m *mockAPI) {
		m.watches = []watchResp{{lines: []string{ev("ADDED", newPod), ev("DELETED", oldPod)}}}
	})
	if _, err := e.watch("100"); err != nil {
		t.Fatal(err)
	}
	e.wantActive(map[string]string{"10.42.0.20": hid("web", KindDeployment, "api")})
}

func TestPodIPRecycling(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.30", "2001:db8:42::30")}
	})
	e.resync()
	// Workload B gets A's IPs before A's DELETED arrives.
	b := withRV(mkPod("jobs", "b-6b7c9d8f5c-bbbbb", "Running", deploy("b"), "10.42.0.30", "2001:db8:42::30"), "101")
	a := withRV(mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.30", "2001:db8:42::30"), "102")
	e.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{ev("ADDED", b), ev("DELETED", a)}}} })
	if _, err := e.watch("100"); err != nil {
		t.Fatal(err)
	}
	e.wantActive(map[string]string{"10.42.0.30": hid("jobs", KindDeployment, "b"), "2001:db8:42::30": hid("jobs", KindDeployment, "b")})
	// A's binding was closed (not deleted) at B's valid_from: history kept.
	at := time.Date(2026, 1, 2, 3, 4, 1, 500, time.UTC)
	if h, err := e.st.ResolveHostAt(ctx, testNet, "10.42.0.30", at); err != nil || h.ID != hid("web", KindDeployment, "a") {
		t.Fatalf("history at %v: %+v %v", at, h, err)
	}
	if h, err := e.st.ResolveHostAt(ctx, testNet, "10.42.0.30", at.Add(time.Hour)); err != nil || h.ID != hid("jobs", KindDeployment, "b") {
		t.Fatalf("now: %+v %v", h, err)
	}
	// A resync agrees with the store state (no churn).
	e.api.set(func(m *mockAPI) { m.pods = []Pod{b} })
	before := e.w.Stats()
	e.resync()
	after := e.w.Stats()
	if after.Bound != before.Bound || after.Closed != before.Closed {
		t.Fatalf("idempotent resync changed bindings: %+v -> %+v", before, after)
	}
	e.wantActive(map[string]string{"10.42.0.30": hid("jobs", KindDeployment, "b"), "2001:db8:42::30": hid("jobs", KindDeployment, "b")})
}

func TestResyncClosesStaleAndRepairs(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{
			mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.40"),
			mkPod("web", "b-6b7c9d8f5c-bbbbb", "Running", deploy("b"), "10.42.0.41"),
		}
	})
	e.resync()
	e.wantActive(map[string]string{"10.42.0.40": hid("web", KindDeployment, "a"), "10.42.0.41": hid("web", KindDeployment, "b")})
	// The DELETED event of b was missed; a binding was also lost.
	if _, err := e.st.CloseSourceBinding(ctx, testNet, "10.42.0.40", hid("web", KindDeployment, "a"), store.SourceK8sPod, time.Date(2026, 1, 2, 3, 4, 1, 500_000_000, time.UTC)); err != nil {
		t.Fatal(err)
	}
	e.api.set(func(m *mockAPI) { m.pods = m.pods[:1]; m.rv = "200" })
	if rv := e.resync(); rv != "200" {
		t.Fatalf("rv %q", rv)
	}
	e.wantActive(map[string]string{"10.42.0.40": hid("web", KindDeployment, "a")})
	if n := e.w.Stats().TrackedPods; n != 1 {
		t.Fatalf("tracked pods %d", n)
	}
	// A non-k8s binding of the same host is never closed by reconciliation.
	if err := e.st.BindHostAddress(ctx, store.AddressBinding{NetworkID: testNet, IP: "10.42.9.9", HostID: hid("web", KindDeployment, "a"), Source: "static_inventory", ValidFrom: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	e.api.set(func(m *mockAPI) { m.pods = nil })
	e.resync()
	e.wantActive(map[string]string{})
	if h, err := e.st.ResolveHostAt(ctx, testNet, "10.42.9.9", time.Now()); err != nil || h.ID != hid("web", KindDeployment, "a") {
		t.Fatalf("static binding of a k8s host closed by reconciliation: %+v %v", h, err)
	}
}

func TestPrecedenceAndOperatorEdits(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	// A static host owns 10.42.0.50 (static_inventory) and an operator host
	// owns 10.42.0.51 (named, source observed).
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, h := range []store.HostRecord{
		{ID: "node-1", NetworkID: testNet, DisplayName: "Node", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only"},
		{ID: "nas", NetworkID: testNet, DisplayName: "NAS", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only"},
	} {
		if err := e.st.UpsertHost(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.BindHostAddress(ctx, store.AddressBinding{NetworkID: testNet, IP: "10.42.0.50", HostID: "node-1", Source: "static_inventory", ValidFrom: t0}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.BindHostAddress(ctx, store.AddressBinding{NetworkID: testNet, IP: "10.42.0.51", HostID: "nas", Source: "observed", ValidFrom: t0}); err != nil {
		t.Fatal(err)
	}
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.50", "10.42.0.51", "2001:db8:42::50")}
	})
	e.resync()
	e.wantActive(map[string]string{"2001:db8:42::50": hid("web", KindDeployment, "a")})
	if st := e.w.Stats(); st.SkippedPrecedence != 2 {
		t.Fatalf("skipped precedence %d", st.SkippedPrecedence)
	}
	for ip, want := range map[string]string{"10.42.0.50": "node-1", "10.42.0.51": "nas"} {
		if h, err := e.st.ResolveHostAt(ctx, testNet, ip, time.Now()); err != nil || h.ID != want {
			t.Fatalf("%s displaced: %+v %v", ip, h, err)
		}
	}
	// Operator edits of the k8s host survive resyncs (insert-if-absent).
	if err := e.st.UpsertHost(ctx, store.HostRecord{ID: hid("web", KindDeployment, "a"), NetworkID: testNet, DisplayName: "Shop frontend", Role: "server", Mode: "warn", AgentAutonomy: "suggest_only", Notes: "owned by team x"}); err != nil {
		t.Fatal(err)
	}
	e.resync()
	h, err := e.st.GetHost(ctx, testNet, hid("web", KindDeployment, "a"))
	if err != nil || h.DisplayName != "Shop frontend" || h.Role != "server" || h.Mode != "warn" || h.Notes != "owned by team x" {
		t.Fatalf("operator edit overwritten: %+v %v", h, err)
	}
}

func TestReservedIDsFailClosed(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(c *config.KubernetesConfig) { c.NamespaceAggregation = []string{"pods", "ci"} })
	ciID := hid("ci", KindNamespace, AggregateWorkload)
	podsID := hid("pods", KindNamespace, AggregateWorkload)
	apiID := hid("web", KindDeployment, "api")
	// A static host reserves the aggregated ci id and the web/api id; a
	// cidr_map host owns the aggregated pods id. None may be adopted.
	e.w.ReserveHostIDs(ciID, apiID)
	if err := e.st.UpsertHost(ctx, store.HostRecord{ID: podsID, NetworkID: testNet, DisplayName: "Pod network", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SeedHostCIDRBinding(ctx, store.HostCIDRBinding{NetworkID: testNet, CIDR: "10.42.0.0/16", HostID: podsID, Source: "static_inventory", CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{
			mkPod("pods", "x", "Running", nil, "10.42.5.3"),
			mkPod("ci", "y", "Running", nil, "10.42.5.4"),
			mkPod("web", "api-6b7c9d8f5c-aaaaa", "Running", deploy("api"), "10.42.5.5"),
			mkPod("web", "ok-6b7c9d8f5c-aaaaa", "Running", deploy("ok"), "10.42.5.6"),
		}
	})
	e.resync()
	e.wantActive(map[string]string{"10.42.5.6": hid("web", KindDeployment, "ok")})
	if st := e.w.Stats(); st.SkippedReserved != 3 {
		t.Fatalf("skipped reserved: %+v", st)
	}
	for _, id := range []string{ciID, apiID} {
		if _, err := e.st.GetHost(ctx, testNet, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("reserved id %s created/adopted: %v", id, err)
		}
	}
	// Watch events fail closed too.
	p := withRV(mkPod("web", "api-6b7c9d8f5c-bbbbb", "Running", deploy("api"), "10.42.5.7"), "101")
	e.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{ev("ADDED", p)}}} })
	if _, err := e.watch("100"); err != nil {
		t.Fatal(err)
	}
	e.wantActive(map[string]string{"10.42.5.6": hid("web", KindDeployment, "ok")})
}

// TestHostIDsRestartSafe: host IDs depend only on each workload's own
// identity — removing a slug-collision peer and restarting the watcher on the
// same store never moves a host to another workload.
func TestHostIDsRestartSafe(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	sts := func(ns, name, ip string) Pod {
		return mkPod(ns, name+"-0", "Running", []OwnerReference{owner("StatefulSet", name, true)}, ip)
	}
	dep := func(ns, name, ip string) Pod {
		return mkPod(ns, name+"-6b7c9d8f5c-aaaaa", "Running", []OwnerReference{owner("ReplicaSet", name+"-6b7c9d8f5c", true)}, ip)
	}
	abC, aBC := hid("a-b", "StatefulSet", "c"), hid("a", "StatefulSet", "b-c")
	webDep, webSts := hid("web", KindDeployment, "x"), hid("web", "StatefulSet", "x")
	if abC == aBC || webDep == webSts {
		t.Fatalf("collisions: %s %s %s %s", abC, aBC, webDep, webSts)
	}
	all := []Pod{sts("a", "b-c", "10.42.6.1"), sts("a-b", "c", "10.42.6.2"), dep("web", "x", "10.42.6.3"), sts("web", "x", "10.42.6.4")}
	e.api.set(func(m *mockAPI) { m.pods = all })
	e.resync()
	want := map[string]string{"10.42.6.1": aBC, "10.42.6.2": abC, "10.42.6.3": webDep, "10.42.6.4": webSts}
	e.wantActive(want)

	for _, drop := range []string{"10.42.6.1", "10.42.6.3"} { // remove a/b-c, then web Deployment x
		peerless := []Pod{}
		for _, p := range all {
			if p.Status.PodIP != drop {
				peerless = append(peerless, p)
			}
		}
		// Restart: a brand-new watcher (no in-memory state) on the same store,
		// with the peer gone and pods listed in a different order.
		for i, j := 0, len(peerless)-1; i < j; i, j = i+1, j-1 {
			peerless[i], peerless[j] = peerless[j], peerless[i]
		}
		e.api.set(func(m *mockAPI) { m.pods = peerless })
		w2, err := New(testCfg(e.srv.URL), e.st, nil)
		if err != nil {
			t.Fatal(err)
		}
		w2.SetClock(e.w.now)
		e.w = w2
		e.resync()
		exp := map[string]string{}
		for ip, h := range want {
			exp[ip] = h
		}
		delete(exp, drop)
		e.wantActive(exp)
		all = peerless
		want = exp
	}
	for _, id := range []string{aBC, webDep} {
		if _, err := e.st.GetHost(ctx, testNet, id); err != nil {
			t.Fatalf("removed workload's host %s must keep its identity (not be reused): %v", id, err)
		}
	}
}

func TestMergedHostFollowed(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.60")}
	})
	e.resync()
	if err := e.st.UpsertHost(ctx, store.HostRecord{ID: "shop", NetworkID: testNet, DisplayName: "Shop", Role: "server", Mode: "observe", AgentAutonomy: "suggest_only"}); err != nil {
		t.Fatal(err)
	}
	if _, err := mergeHost(ctx, e.st, hid("web", KindDeployment, "a"), "shop"); err != nil {
		t.Fatal(err)
	}
	pod2 := withRV(mkPod("web", "a-6b7c9d8f5c-bbbbb", "Running", deploy("a"), "10.42.0.61"), "101")
	e.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{ev("ADDED", pod2)}}} })
	if _, err := e.watch("100"); err != nil {
		t.Fatal(err)
	}
	e.wantActive(map[string]string{"10.42.0.60": "shop", "10.42.0.61": "shop"})
	e.resync()
	e.wantActive(map[string]string{"10.42.0.60": "shop"}) // pod2 not in LIST
	if _, err := e.st.GetHost(ctx, testNet, hid("web", KindDeployment, "a")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("merged k8s host re-created: %v", err)
	}
}

// mergeHost merges via the store's policy transaction.
func mergeHost(ctx context.Context, st store.Store, src, dst string) (store.MergeHostStats, error) {
	var stats store.MergeHostStats
	err := st.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		var err error
		stats, err = tx.MergeHost(ctx, testNet, src, dst, time.Now().UTC())
		return err
	})
	return stats, err
}

func TestGoneRelistAndRunLoop(t *testing.T) {
	e := newEnv(t, nil)
	pod := mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.70")
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{pod}
		m.watches = []watchResp{{status: http.StatusGone}}
	})
	rv := e.resync()
	if _, err := e.watch(rv); !errors.Is(err, ErrGone) {
		t.Fatalf("410 status: %v", err)
	}
	e.api.set(func(m *mockAPI) {
		m.watches = []watchResp{{lines: []string{ev("ERROR", Status{Kind: "Status", Code: 410, Reason: "Expired"})}}}
	})
	if _, err := e.watch(rv); !errors.Is(err, ErrGone) {
		t.Fatalf("ERROR 410 event: %v", err)
	}

	// Run: LIST, watch -> 410 -> re-LIST from scratch.
	e.api.set(func(m *mockAPI) {
		m.listCalls = 0
		m.watches = []watchResp{{status: http.StatusGone}}
		m.pods = []Pod{mkPod("web", "b-6b7c9d8f5c-bbbbb", "Running", deploy("b"), "10.42.0.71")}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.w.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.api.mu.Lock()
		calls := e.api.listCalls
		e.api.mu.Unlock()
		if calls >= 2 && e.w.Stats().Relists410 >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no relist after 410: list calls %d stats %+v", calls, e.w.Stats())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on context cancel")
	}
	e.wantActive(map[string]string{"10.42.0.71": hid("web", KindDeployment, "b")})
}

func TestListErrorBackoffAndAuth(t *testing.T) {
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) { m.listStatus = http.StatusInternalServerError })
	if _, err := e.w.Resync(context.Background()); err == nil {
		t.Fatal("list 500 must fail")
	}
	var se *StatusError
	e.api.set(func(m *mockAPI) { m.listStatus = 0 })
	e2 := newEnv(t, func(c *config.KubernetesConfig) { c.Token = "wrong" })
	if _, err := e2.w.Resync(context.Background()); !errors.As(err, &se) || se.Code != 401 || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("bad token: %v", err)
	}
}

func TestReplicaSetDegrade(t *testing.T) {
	e := newEnv(t, nil)
	e.api.set(func(m *mockAPI) {
		m.rsStatus = http.StatusForbidden
		m.pods = []Pod{mkPod("web", "api-7d4b9c8xz5-abcde", "Running", []OwnerReference{owner("ReplicaSet", "api-7d4b9c8xz5", true)}, "10.42.0.80")}
	})
	e.resync()
	if e.w.Stats().ReplicaSetLookup {
		t.Fatal("rs lookup should be degraded")
	}
	e.wantActive(map[string]string{"10.42.0.80": hid("web", KindDeployment, "api")})
}

func TestMaxResponseBytes(t *testing.T) {
	e := newEnv(t, func(c *config.KubernetesConfig) { c.MaxResponseBytes = 8 << 10 })
	e.api.set(func(m *mockAPI) {
		m.pods = []Pod{mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.90")}
		m.padBytes = 8 << 10
	})
	if _, err := e.w.Resync(context.Background()); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized list: %v", err)
	}
	e.wantActive(map[string]string{})
	// Exactly at the limit is accepted (limit+1 read).
	e.api.set(func(m *mockAPI) { m.padBytes = 0 })
	e3 := newEnv(t, nil)
	e3.api.set(func(m *mockAPI) { m.pods = e.api.pods })
	b3, _ := json.Marshal(PodList{Metadata: ListMeta{ResourceVersion: "100"}, Items: e3.api.pods})
	e3.w.cfg.MaxResponseBytes = int64(len(b3))
	if _, err := e3.w.Resync(context.Background()); err != nil {
		t.Fatalf("at-limit list rejected: %v", err)
	}
	e3.w.cfg.MaxResponseBytes = int64(len(b3) - 1)
	if _, err := e3.w.Resync(context.Background()); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("limit-1: %v", err)
	}
	// An oversized single watch event is refused too.
	e3.w.cfg.MaxResponseBytes = 8 << 10
	big := withRV(mkPod("web", "big-"+strings.Repeat("x", 9<<10), "Running", nil, "10.42.0.91"), "101")
	e3.api.set(func(m *mockAPI) { m.watches = []watchResp{{lines: []string{ev("ADDED", big)}}} })
	if _, err := e3.watch("100"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized watch event: %v", err)
	}
}

func TestNoRedirects(t *testing.T) {
	var leaked atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
		_ = json.NewEncoder(w).Encode(PodList{})
	}))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer redir.Close()
	w, err := New(testCfg(redir.URL), openStore(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Resync(context.Background())
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusFound || !strings.Contains(err.Error(), "redirects are refused") {
		t.Fatalf("redirect: %v", err)
	}
	if _, err := w.Watch(context.Background(), "1", time.Now().Add(2*time.Second)); !errors.As(err, &se) || se.Code != http.StatusFound {
		t.Fatalf("watch redirect: %v", err)
	}
	if leaked.Load() != 0 {
		t.Fatal("bearer token followed a redirect")
	}
}

func TestTLSVerification(t *testing.T) {
	api := &mockAPI{rv: "7", pods: []Pod{mkPod("web", "a-6b7c9d8f5c-aaaaa", "Running", deploy("a"), "10.42.0.95")}}
	srv := httptest.NewTLSServer(api)
	defer srv.Close()
	// Untrusted (system roots): refused.
	w, err := New(testCfg(srv.URL), openStore(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Resync(context.Background()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted cert accepted: %v", err)
	}
	if api.badAuth != 0 || api.listCalls != 0 {
		t.Fatal("request reached an unverified server")
	}
	// Trusted via ca_file.
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg(srv.URL)
	cfg.CAFile = caPath
	w, err = New(cfg, openStore(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rv, err := w.Resync(context.Background()); err != nil || rv != "7" {
		t.Fatalf("trusted: %q %v", rv, err)
	}
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	st := openStore(t)
	for name, mut := range map[string]func(*config.KubernetesConfig){
		"disabled":       func(c *config.KubernetesConfig) { c.Enabled = false },
		"plain http lan": func(c *config.KubernetesConfig) { c.APIURL = "http://192.0.2.13:6443" },
		"no pod cidrs":   func(c *config.KubernetesConfig) { c.PodCIDRs = nil },
		"no token":       func(c *config.KubernetesConfig) { c.Token = "" },
	} {
		cfg := testCfg("https://192.0.2.13:6443")
		mut(&cfg)
		if _, err := New(cfg, st, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Token file is re-read on every request (rotation).
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	api := &mockAPI{rv: "1"}
	srv := httptest.NewServer(api)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	cfg.Token, cfg.TokenFile = "", tok
	w, err := New(cfg, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Resync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tok, []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Resync(context.Background()); err == nil || api.badAuth == 0 {
		t.Fatalf("token file not re-read: %v badAuth=%d", err, api.badAuth)
	}
}

func TestEligibleIPsCanonical(t *testing.T) {
	w, err := New(testCfg("https://192.0.2.13:6443"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := mkPod("web", "a", "Running", nil, "::ffff:10.42.0.1", "10.42.0.1", "2001:DB8:42::A", "fe80::1", "not-an-ip")
	got := w.eligibleIPs(&p)
	want := []netip.Addr{netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("2001:db8:42::a")}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
