package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/nfthelper"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/proxy"
)

type helperFixture struct {
	sock   string
	runner *countingRunner
	hs     *http.Server
}

func startHelper(t *testing.T, pub ed25519.PublicKey, networkID string) *helperFixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "gen")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "h.sock")
	gid, uid := 990, 991
	hcfg := &nfthelper.Config{SocketPath: sock, AllowedGID: &gid, PublicKey: base64.StdEncoding.EncodeToString(pub),
		HWMPath: filepath.Join(dir, "policy.hwm"), NetworkID: networkID, NFTPath: mustExe(t),
		LocalCIDRs: []string{"192.0.2.0/24"}, GatewayIPs: []string{"192.0.2.1"}, StrictBootstrapCIDRs: []string{"192.0.2.128/25"},
		FwmarkValue: 0x1, FwmarkMask: 0xff, Proxy: nfthelper.ProxyConfig{Enabled: true, TProxyPort: 15443, ProxyUID: &uid}}
	hcfg.ApplyDefaults()
	if err := hcfg.Validate(); err != nil {
		t.Fatal(err)
	}
	runner := &countingRunner{}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := nfthelper.NewServer(hcfg, runner, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ln, err := nfthelper.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ln = nfthelper.NewAuthListener(ln, func(net.Conn) (nfthelper.PeerCred, error) {
		return nfthelper.PeerCred{UID: 1000, GID: 990}, nil
	}, func(pc nfthelper.PeerCred) error { return nfthelper.AuthorizePeer(pc, nil, &gid) }, quiet)
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return &helperFixture{sock: sock, runner: runner, hs: hs}
}

// policyServer serves the current envelope like GET /api/v1/agent/policy.
type policyServer struct {
	mu  sync.Mutex
	env protocol.AgentPolicyEnvelope
}

func (p *policyServer) set(env protocol.AgentPolicyEnvelope) { p.mu.Lock(); p.env = env; p.mu.Unlock() }
func (p *policyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	env := p.env
	p.mu.Unlock()
	etag := "\"" + env.SHA256 + "\""
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	json.NewEncoder(w).Encode(env)
}

type lyingProxy struct{ ProxyGeneration }

func (lyingProxy) ActiveBundleSHA256() string { return "0000" }

func TestCoordinatedGenerationHandoff(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	const network = "net-gen"
	helper := startHelper(t, pub, network)
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(rev int64) protocol.AgentPolicyEnvelope {
		issued := now.Add(time.Duration(rev) * time.Second)
		return testPolicyEnvelope(t, priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-gen", NetworkID: network,
			PolicyRevision: rev, PolicyRevisionSHA256: "rev-" + string(rune('0'+rev)), StateVersion: rev, IssuedAt: issued.Format(time.RFC3339Nano),
			ValidUntil: issued.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
			Content: protocol.AgentPolicyContent{
				Hosts:           []protocol.PolicyHost{{ID: "ws-1", Role: "workstation", Mode: "enforce_whitelist"}},
				AddressBindings: []protocol.PolicyAddressBinding{{HostID: "ws-1", IP: "192.0.2.10", Source: "static"}},
				CIDRBindings:    []protocol.PolicyCIDRBinding{},
				Rules:           []protocol.PolicyRule{{ID: "r-" + string(rune('0'+rev)), ScopeType: "host", ScopeID: "ws-1", Action: "allow", MatchType: "exact_domain", Pattern: "api.example.com", L4Proto: "any", Kind: "manual"}},
				MandatoryDenies: []protocol.PolicyMandatoryDeny{}}})
	}

	ps := &policyServer{}
	ts := httptest.NewServer(ps)
	defer ts.Close()
	pcfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(pub), CachePath: filepath.Join(t.TempDir(), "cache.json"), SyncIntervalSec: 30, MaxClockSkewSec: 300}
	syncer, err := NewPolicySyncer(ts.Client(), ts.URL, "tok", pcfg)
	if err != nil {
		t.Fatal(err)
	}

	proxyCfg := config.ProxyConfig{Enabled: true, ListenV4: "127.0.0.1:0", ListenV6: "off", DNSResolvers: []string{"192.0.2.53"}}
	proxyCfg.ApplyDefaults() // port 0 (ephemeral) is test-only; Validate requires a fixed port
	tel := NewTLSProxyTelemetry("sensor-a", "run-1", 64)
	tp, err := NewTLSProxy(proxyCfg, pcfg, nil, tel)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	if err := tp.Start(ctx, &wg, proxy.ListenDirect, nil); err != nil {
		t.Fatal(err)
	}
	if err := tp.Healthy(); err != nil {
		t.Fatalf("proxy must be healthy right after Start: %v", err)
	}

	nft := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: helper.sock, TimeoutSec: 5})
	coord := NewGenerationCoordinator(nft, tp)

	// Generation 1.
	env1 := mk(1)
	ps.set(env1)
	if _, err := syncer.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	applies := helper.runner.applies()
	if err := coord.Reconcile(ctx, syncer); err != nil {
		t.Fatal(err)
	}
	st, err := nft.HelperStatus(ctx)
	if err != nil || st.BundleSHA256 != env1.SHA256 || st.Mode != "active" || tp.ActiveBundleSHA256() != env1.SHA256 {
		t.Fatalf("gen1 digests: helper=%+v proxy=%s err=%v", st, tp.ActiveBundleSHA256(), err)
	}
	if helper.runner.applies() != applies+1 {
		t.Fatal("gen1 must commit once")
	}
	if a := coord.ProxyAdapter(); a.Name != "tls_proxy" || a.Status != "ok" {
		t.Fatalf("proxy adapter %+v", a)
	}
	if a := nft.Adapter(); a.Status != "ok" {
		t.Fatalf("nft adapter %+v", a)
	}
	// Steady state: no re-stage.
	if err := coord.Reconcile(ctx, syncer); err != nil || helper.runner.applies() != applies+1 {
		t.Fatalf("steady state re-applied: %v", err)
	}

	// Generation 2 moves both together.
	env2 := mk(2)
	ps.set(env2)
	if _, err := syncer.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := coord.Reconcile(ctx, syncer); err != nil {
		t.Fatal(err)
	}
	if st, _ = nft.HelperStatus(ctx); st.BundleSHA256 != env2.SHA256 || tp.ActiveBundleSHA256() != env2.SHA256 {
		t.Fatalf("gen2 digests disagree: helper=%s proxy=%s", st.BundleSHA256, tp.ActiveBundleSHA256())
	}
	if inst, acked := nft.Revisions(); inst != 2 || acked != 2 {
		t.Fatalf("revisions %d %d", inst, acked)
	}

	// Digest mismatch: helper stages gen3 but the commit is withheld.
	env3 := mk(3)
	ps.set(env3)
	if _, err := syncer.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	applies = helper.runner.applies()
	liar := NewGenerationCoordinator(nft, lyingProxy{tp})
	if err := liar.Reconcile(ctx, syncer); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("digest mismatch must fail: %v", err)
	}
	if st, _ = nft.HelperStatus(ctx); st.BundleSHA256 != env2.SHA256 || helper.runner.applies() != applies {
		t.Fatal("helper must not commit on digest mismatch")
	}
	if a := liar.ProxyAdapter(); a.Status != "error" {
		t.Fatalf("mismatch adapter %+v", a)
	}

	// Proxy down: fail closed, helper keeps generation 2.
	tp.Close()
	if err := coord.Reconcile(ctx, syncer); err == nil || !strings.Contains(err.Error(), "tls proxy down") {
		t.Fatalf("proxy down must fail: %v", err)
	}
	if st, _ = nft.HelperStatus(ctx); st.BundleSHA256 != env2.SHA256 || helper.runner.applies() != applies {
		t.Fatal("helper must not advance while the proxy is down")
	}
	if a := coord.ProxyAdapter(); a.Status != "error" || a.LastError == "" {
		t.Fatalf("proxy down adapter %+v", a)
	}
	if a := nft.Adapter(); a.Status != "degraded" {
		t.Fatalf("nft adapter while proxy down %+v", a)
	}
	cancel()
	wg.Wait()
}

func TestCoordinatorColdStartProxyDownKeepsBootstrap(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	helper := startHelper(t, pub, "net-cold")
	now := time.Now().UTC().Truncate(time.Second)
	env := testPolicyEnvelope(t, priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw", NetworkID: "net-cold",
		PolicyRevision: 1, PolicyRevisionSHA256: "r1", StateVersion: 1, IssuedAt: now.Format(time.RFC3339Nano), ValidUntil: now.Add(time.Hour).Format(time.RFC3339Nano),
		KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{}, CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}})
	src := &staticEnvelope{}
	src.set(env)
	pcfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(pub), MaxClockSkewSec: 300}
	proxyCfg := config.ProxyConfig{Enabled: true, DNSResolvers: []string{"192.0.2.53"}}
	proxyCfg.ApplyDefaults()
	tp, err := NewTLSProxy(proxyCfg, pcfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Listener failure at startup: the proxy stays down.
	var wg sync.WaitGroup
	failListen := func(context.Context, string) (net.Listener, error) {
		return nil, &net.OpError{Op: "listen", Err: os.ErrPermission}
	}
	if err := tp.Start(context.Background(), &wg, failListen, nil); err == nil {
		t.Fatal("start must report listener failure")
	}
	nft := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: helper.sock, TimeoutSec: 5})
	coord := NewGenerationCoordinator(nft, tp)
	if err := coord.Reconcile(context.Background(), src); err == nil {
		t.Fatal("reconcile must fail with the proxy down")
	}
	st, err := nft.HelperStatus(context.Background())
	if err != nil || st.Mode != "bootstrap" || st.BundleSHA256 != "" {
		t.Fatalf("helper must stay in strict bootstrap: %+v %v", st, err)
	}
	if tp.ActiveBundleSHA256() != "" {
		t.Fatal("dead proxy must not have been handed a generation")
	}
}

func TestCoordinatorProxyOnly(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	env := testPolicyEnvelope(t, priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw", NetworkID: "n",
		PolicyRevision: 1, PolicyRevisionSHA256: "r1", StateVersion: 1, IssuedAt: now.Format(time.RFC3339Nano), ValidUntil: now.Add(time.Hour).Format(time.RFC3339Nano),
		KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{}, CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}})
	pcfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(pub), MaxClockSkewSec: 300}
	proxyCfg := config.ProxyConfig{Enabled: true, ListenV4: "127.0.0.1:0", ListenV6: "off", DNSResolvers: []string{"192.0.2.53"}}
	proxyCfg.ApplyDefaults()
	tp, err := NewTLSProxy(proxyCfg, pcfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	if err := tp.Start(ctx, &wg, proxy.ListenDirect, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); wg.Wait() }()
	src := &staticEnvelope{}
	coord := NewGenerationCoordinator(nil, tp)
	if err := coord.Reconcile(ctx, src); err == nil || coord.ProxyAdapter().Status != "degraded" {
		t.Fatalf("no policy must be degraded: %+v", coord.ProxyAdapter())
	}
	src.set(env)
	if err := coord.Reconcile(ctx, src); err != nil || tp.ActiveBundleSHA256() != env.SHA256 || coord.ProxyAdapter().Status != "ok" {
		t.Fatalf("proxy-only activation: %v %+v", err, coord.ProxyAdapter())
	}
}

func TestProxyTelemetryWireMapping(t *testing.T) {
	start := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
	allow := proxy.ConnectionRecord{ProxyConnectionID: "pc1", StartedAt: start, EndedAt: start.Add(1500 * time.Millisecond),
		ClientSrc: netip.MustParseAddrPort("192.0.2.10:50000"), OrigDst: netip.MustParseAddrPort("203.0.113.10:443"),
		ValidatedSNI: "api.example.com", ProxyEgressDst: netip.MustParseAddrPort("203.0.113.10:443"), PolicyRevision: 7, BundleSHA256: "abc",
		HostID: "ws-1", Verdict: "allow", MatchedRuleID: "r1", DialOutcome: "ok", BytesOut: 100, BytesIn: 200, DurationSec: 1.5}
	denyPriv := proxy.ConnectionRecord{ProxyConnectionID: "pc2", StartedAt: start, EndedAt: start,
		ClientSrc: netip.MustParseAddrPort("192.0.2.10:50001"), OrigDst: netip.MustParseAddrPort("10.0.0.5:443"),
		ValidatedSNI: "api.example.com", Verdict: "deny", DenyReason: "prohibited_destination", DialOutcome: "not_attempted"}
	parseFail := proxy.ConnectionRecord{ProxyConnectionID: "pc3", StartedAt: start, EndedAt: start,
		ClientSrc: netip.MustParseAddrPort("[2001:db8::10]:50002"), OrigDst: netip.MustParseAddrPort("[2001:db8::443]:443"),
		Verdict: "deny", DenyReason: "missing_sni", DialOutcome: "not_attempted"}

	q := NewTLSProxyTelemetry("sensor-a", "run-1", 7)
	q.Record(allow)
	q.Record(denyPriv)
	q.Record(parseFail) // 3+3+2 = 8 > 7: dropped whole
	if q.Pending() != 6 {
		t.Fatalf("pending %d", q.Pending())
	}
	if recs, drops := q.Stats(); recs != 3 || drops != 1 {
		t.Fatalf("stats %d %d", recs, drops)
	}
	evs := q.Drain(0)
	if q.Pending() != 0 || len(evs) != 6 {
		t.Fatal("drain")
	}
	kinds := []protocol.EventKind{evs[0].Kind, evs[1].Kind, evs[2].Kind}
	if kinds[0] != protocol.EventKindL7Observation || kinds[1] != protocol.EventKindFlowSummary || kinds[2] != protocol.EventKindExternalSignal {
		t.Fatalf("kinds %v", kinds)
	}
	for _, ev := range evs[:3] {
		if ev.SensorFlowID != "pc1" || ev.SensorInstanceID != "sensor-a:tls-proxy" || ev.CapturePoint != ProxyCapturePoint {
			t.Fatalf("linkage %+v", ev)
		}
	}
	if evs[1].Flow.BytesOut != 100 || evs[1].Flow.BytesIn != 200 || evs[1].Flow.DurationSec != 2 || evs[1].Flow.State != "closed" {
		t.Fatalf("flow %+v", evs[1].Flow)
	}
	sig := evs[2].Signal
	if sig.Metadata["provenance"] != "exitward" || !strings.HasPrefix(sig.SignatureOrScenario, "exitward/") ||
		sig.Metadata["proxy_egress_dst"] != "203.0.113.10:443" || sig.Metadata["policy_revision"] != "7" || sig.Metadata["verdict"] != "allow" ||
		sig.Indicator != "203.0.113.10" || sig.Domain != "api.example.com" {
		t.Fatalf("signal %+v", sig)
	}
	if s := evs[5].Signal; s.Indicator != "" || s.DstIP != "10.0.0.5" || s.Metadata["deny_reason"] != "prohibited_destination" {
		t.Fatalf("private deny signal %+v", s)
	}
	// Missing-SNI records carry no l7 event.
	if got := ProxyRecordEvents("s", "r", parseFail); len(got) != 2 || got[0].Kind != protocol.EventKindFlowSummary {
		t.Fatalf("parse-fail events %+v", got)
	}
	// Batches built from these events pass server-side validation with the
	// existing wire schema (no new fields: older servers re-hash cleanly).
	hash, err := protocol.ComputeEventsHash(evs)
	if err != nil {
		t.Fatal(err)
	}
	b := protocol.IngestBatch{SchemaVersion: protocol.SchemaVersionV1, BootEpoch: "e", BatchSeq: 1, Events: evs, PayloadSHA256: hash}
	raw, _ := json.Marshal(b)
	var decoded protocol.IngestBatch
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(100, 64); err != nil {
		t.Fatalf("validate: %v", err)
	}
}
