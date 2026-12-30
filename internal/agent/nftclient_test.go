package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/nfthelper"
	"github.com/bearice/exitward/internal/protocol"
)

type countingRunner struct {
	mu             sync.Mutex
	checks, applys int
}

func (r *countingRunner) Check(context.Context, []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks++
	return nil
}
func (r *countingRunner) Apply(context.Context, []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applys++
	return nil
}
func (r *countingRunner) applies() int { r.mu.Lock(); defer r.mu.Unlock(); return r.applys }

type staticEnvelope struct {
	mu  sync.Mutex
	env protocol.AgentPolicyEnvelope
	ok  bool
}

func (s *staticEnvelope) CurrentEnvelope() (protocol.AgentPolicyEnvelope, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.env, s.ok
}
func (s *staticEnvelope) set(e protocol.AgentPolicyEnvelope) {
	s.mu.Lock()
	s.env, s.ok = e, true
	s.mu.Unlock()
}

// TestNFTClientEndToEndOverUnixSocket drives the real helper server over a
// temporary peer-authenticated Unix socket.
func TestNFTClientEndToEndOverUnixSocket(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "nftc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "h.sock")
	gid := 990
	hcfg := &nfthelper.Config{SocketPath: sock, AllowedGID: &gid, PublicKey: base64.StdEncoding.EncodeToString(pub),
		HWMPath: filepath.Join(dir, "policy.hwm"), NetworkID: "net-e2e", DryRun: false, NFTPath: mustExe(t),
		LocalCIDRs: []string{"192.0.2.0/24"}, GatewayIPs: []string{"192.0.2.1"}, StrictBootstrapCIDRs: []string{"192.0.2.128/25"}}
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
	// Mocked kernel credentials (SO_PEERCRED is Linux-only; the real path is
	// covered in internal/nfthelper on Linux).
	ln = nfthelper.NewAuthListener(ln, func(net.Conn) (nfthelper.PeerCred, error) {
		return nfthelper.PeerCred{UID: 1000, GID: 990}, nil
	}, func(pc nfthelper.PeerCred) error { return nfthelper.AuthorizePeer(pc, nil, &gid) }, quiet)
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(ln)
	defer hs.Close()

	now := time.Now().UTC().Truncate(time.Second)
	mk := func(rev int64, issued time.Time) protocol.AgentPolicyEnvelope {
		return testPolicyEnvelope(t, priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-e2e", NetworkID: "net-e2e",
			PolicyRevision: rev, PolicyRevisionSHA256: "rev-" + string(rune('0'+rev)), StateVersion: rev, IssuedAt: issued.Format(time.RFC3339Nano),
			ValidUntil: issued.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
			Content: protocol.AgentPolicyContent{
				Hosts:           []protocol.PolicyHost{{ID: "ws-1", Role: "workstation", Mode: "enforce_whitelist"}},
				AddressBindings: []protocol.PolicyAddressBinding{{HostID: "ws-1", IP: "192.0.2.10", Source: "static"}},
				CIDRBindings:    []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}})
	}

	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	src := &staticEnvelope{}
	ctx := context.Background()
	if err := c.Reconcile(ctx, src); err == nil || c.Adapter().Status != "degraded" {
		t.Fatalf("no policy must be degraded: %v %+v", err, c.Adapter())
	}
	applyBase := runner.applies() // bootstrap apply at cold start
	env1 := mk(1, now)
	src.set(env1)
	if err := c.Reconcile(ctx, src); err != nil {
		t.Fatal(err)
	}
	if a := c.Adapter(); a.Name != "nft_helper" || a.Status != "ok" || a.LastError != "" {
		t.Fatalf("adapter %+v", a)
	}
	if inst, acked := c.Revisions(); inst != 1 || acked != 1 {
		t.Fatalf("revisions installed=%d acked=%d", inst, acked)
	}
	if runner.applies() != applyBase+1 {
		t.Fatal("first reconcile must apply once")
	}
	st, err := c.HelperStatus(ctx)
	if err != nil || st.Mode != "active" || st.BundleSHA256 != env1.SHA256 {
		t.Fatalf("helper status %+v %v", st, err)
	}
	// Unchanged policy: no re-push.
	if err := c.Reconcile(ctx, src); err != nil || runner.applies() != applyBase+1 {
		t.Fatalf("unchanged policy must not re-apply: %v", err)
	}
	// Newer policy is pushed.
	src.set(mk(2, now.Add(time.Second)))
	if err := c.Reconcile(ctx, src); err != nil {
		t.Fatal(err)
	}
	if inst, acked := c.Revisions(); inst != 2 || acked != 2 {
		t.Fatalf("revisions installed=%d acked=%d", inst, acked)
	}
	// A rollback relayed by a compromised agent is refused by the helper.
	src.set(env1)
	if err := c.Reconcile(ctx, src); err == nil || !strings.Contains(err.Error(), "rollback") || c.Adapter().Status != "error" {
		t.Fatalf("rollback must be refused by helper: %v %+v", err, c.Adapter())
	}
	if inst, _ := c.Revisions(); inst != 2 {
		t.Fatal("installed revision must stay at the helper's applied revision")
	}
	// Helper unreachable.
	hs.Close()
	dead := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: filepath.Join(dir, "missing.sock"), TimeoutSec: 1})
	if err := dead.Reconcile(ctx, src); err == nil || dead.Adapter().Status != "error" {
		t.Fatalf("unreachable helper must report error: %+v", dead.Adapter())
	}
}

func mustExe(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicySyncerCurrentEnvelope(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC().Truncate(time.Second)
	env := testPolicyEnvelope(t, priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw", NetworkID: "n", PolicyRevision: 1, PolicyRevisionSHA256: "r1", StateVersion: 1,
		IssuedAt: now.Format(time.RFC3339Nano), ValidUntil: now.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{}, CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}})
	cache := filepath.Join(t.TempDir(), "cache.json")
	cfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(pub), CachePath: cache, SyncIntervalSec: 30, MaxClockSkewSec: 300}
	s, err := NewPolicySyncer(http.DefaultClient, "http://127.0.0.1:1", "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.CurrentEnvelope(); ok {
		t.Fatal("no envelope before sync")
	}
	h := policyHighWater{AgentID: "gw", NetworkID: "n", PolicyRevision: 1, PolicyRevisionSHA256: "r1", StateVersion: 1, IssuedAt: now.Format(time.RFC3339Nano), BundleSHA256: env.SHA256}
	if err := savePolicyCache(cache, policyCacheFile{Envelope: env, HighWater: h}); err != nil {
		t.Fatal(err)
	}
	s.SetClock(func() time.Time { return now })
	if err := s.LoadCache(); err != nil {
		t.Fatal(err)
	}
	got, ok := s.CurrentEnvelope()
	if !ok || got.SHA256 != env.SHA256 || string(got.PayloadJSON) != string(env.PayloadJSON) {
		t.Fatal("cached envelope must be relayed byte-for-byte")
	}
	s.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	if _, ok := s.CurrentEnvelope(); ok {
		t.Fatal("expired envelope must not be relayed")
	}
}
