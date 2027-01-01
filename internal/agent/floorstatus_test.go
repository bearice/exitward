package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/gatewayhealth"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
	"github.com/bearice/exitward/internal/store"
)

func assertSyncBlocked(t *testing.T, s *PolicySyncer, path string, want ...string) {
	t.Helper()
	a := s.Status()
	if a.Status != "error" || !strings.Contains(a.Reason, path) || !strings.Contains(a.Reason, "manual reset required") {
		t.Fatalf("policy_sync must report the blocked file: %+v", a)
	}
	for _, w := range want {
		if !strings.Contains(a.Reason, w) {
			t.Fatalf("reason lacks %q: %s", w, a.Reason)
		}
	}
}

// The agent's own dual-signed floor failing to load: the reason, with the
// file and the recovery, stays in policy_sync health through later syncs
// (which used to replace it with a bare "manual reset required").
func TestPolicySyncCorruptDualFloorStaysVisible(t *testing.T) {
	f := newDualFixture(t)
	c := f.cfg("ed25519", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml})
	s := f.syncer(c, f.now.Add(time.Minute))
	f.srv.set(f.dual(4, f.now))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	floorPath := f.cache + ".hwm.mldsa65"
	if err := os.WriteFile(floorPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := f.syncer(c, f.now.Add(time.Minute))
	if err := r.LoadCache(); err == nil {
		t.Fatal("corrupt floor must fail closed")
	}
	assertSyncBlocked(t, r, floorPath, "move the file aside")
	f.srv.set(f.dual(5, f.now.Add(time.Second)))
	if _, err := r.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), floorPath) {
		t.Fatalf("sync must be refused with the reason: %v", err)
	}
	assertSyncBlocked(t, r, floorPath)
	if raw, _ := os.ReadFile(floorPath); string(raw) != "{not json" {
		t.Fatal("the agent must not overwrite a floor file that failed to load")
	}
}

// Removing the old Ed25519 key while the agent's floor is still signed by it
// names the key and says to pin it again.
func TestPolicySyncDualFloorSignedByRemovedKeyNamesKey(t *testing.T) {
	f := newDualFixture(t)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	both := f.cfg("ed25519", []ed25519.PublicKey{f.pub, newPub}, []policytest.MLKey{f.ml})
	s := f.syncer(both, f.now.Add(time.Minute))
	f.srv.set(f.dual(15, f.now))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Rolled-back server, Ed25519 key rotated under it: Ed25519-only bundles
	// from the new key.
	f.srv.set(policytest.Sign(t, f.bundle(16, 16, f.now.Add(time.Second), newPub), newPriv, nil))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{newPub}, []policytest.MLKey{f.ml}), f.now.Add(time.Minute))
	if err := r.LoadCache(); err == nil {
		t.Fatal("floor signed by a removed key must fail closed")
	}
	assertSyncBlocked(t, r, f.cache+".hwm.mldsa65", protocol.ExpectedKeyID(f.pub), "pin the key named above again",
		"mldsa65_floor_revision == applied_revision", "keep the old key pinned")
}

// Both the cache and the normal mark unusable: the reason names both files.
func TestPolicySyncCorruptCacheAndMarkNamesFiles(t *testing.T) {
	f := newDualFixture(t)
	c := f.cfg("ed25519", []ed25519.PublicKey{f.pub}, nil)
	s := f.syncer(c, f.now.Add(time.Minute))
	f.srv.set(f.legacy(3, f.now))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f.cache, f.cache + ".hwm"} {
		if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := f.syncer(c, f.now.Add(time.Minute))
	if err := r.LoadCache(); err == nil {
		t.Fatal("must fail closed")
	}
	assertSyncBlocked(t, r, f.cache+".hwm", "corrupt", "move both files aside")
}

// fakeHelper serves a fixed helper status on a unix socket and counts stages.
func fakeHelper(t *testing.T, st protocol.NFTHelperStatus) (sock string, stages *atomic.Int32) {
	t.Helper()
	dir, err := os.MkdirTemp("", "nftb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock = filepath.Join(dir, "h.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	stages = &atomic.Int32{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+protocol.NFTHelperStatusPath, func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(st) })
	mux.HandleFunc("POST "+protocol.NFTHelperStagePath, func(w http.ResponseWriter, r *http.Request) {
		stages.Add(1)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(protocol.NFTHelperError{Error: "helper refuses policy updates: " + st.BlockedReason})
	})
	hs := &http.Server{Handler: mux}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return sock, stages
}

// A blocked helper whose applied bundle is still the current one used to
// look healthy to the agent (nothing to push, empty last_error). Now the
// nft_helper adapter is an error with the helper's reason, and the gateway
// health reason shows it.
func TestNFTClientReportsBlockedHelper(t *testing.T) {
	reason := "helper dual-signed high-water mark /var/lib/h/policy.hwm.mldsa65 cannot be loaded (x); every policy update is refused until it is fixed (manual reset required). To recover, ..."
	env := protocol.AgentPolicyEnvelope{SHA256: "abc"}
	sock, stages := fakeHelper(t, protocol.NFTHelperStatus{Mode: "active", AppliedRevision: 6, BundleSHA256: "abc",
		LastError: reason, Blocked: true, BlockedReason: reason})
	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	src := &staticEnvelope{}
	src.set(env)
	err := c.Reconcile(context.Background(), src)
	a := c.Adapter()
	if err == nil || a.Status != "error" || !strings.Contains(a.LastError, reason) {
		t.Fatalf("blocked helper must be an error: %v %+v", err, a)
	}
	// A newer bundle is not pushed into a helper that refuses every update.
	src.set(protocol.AgentPolicyEnvelope{SHA256: "def"})
	_ = c.Reconcile(context.Background(), src)
	if n := stages.Load(); n != 0 {
		t.Fatalf("stages sent to a blocked helper: %d", n)
	}
	if inst, _ := c.Revisions(); inst != 6 {
		t.Fatalf("installed revision must stay the helper's: %d", inst)
	}
	h, _ := json.Marshal(protocol.AgentHealth{ReportedAt: time.Now().UTC(), AdapterStatuses: []protocol.Adapter{c.Adapter()}})
	sum := gatewayhealth.Summarize(store.AgentRecord{HealthJSON: string(h), LastHeartbeatAt: time.Now().UTC()}, time.Now().UTC())
	if sum.Status != "error" || !strings.Contains(strings.Join(sum.Reasons, "\n"), "nft_helper error: nft helper refuses policy updates: helper dual-signed high-water mark /var/lib/h/policy.hwm.mldsa65") {
		t.Fatalf("gateway health must show the blocked helper: %+v", sum)
	}
}

// Review N1: with the agent blocked too (no current policy), the helper's
// own reason is still reported, not hidden behind the agent's.
func TestNFTClientBlockedHelperShownWhenAgentHasNoPolicy(t *testing.T) {
	reason := "helper dual-signed high-water mark /x/policy.hwm.mldsa65 cannot be loaded"
	sock, stages := fakeHelper(t, protocol.NFTHelperStatus{Mode: "active", BundleSHA256: "abc", Blocked: true, BlockedReason: reason})
	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	err := c.Reconcile(context.Background(), &staticEnvelope{})
	if a := c.Adapter(); err == nil || a.Status != "error" || !strings.Contains(a.LastError, reason) || stages.Load() != 0 {
		t.Fatalf("helper reason hidden: %v %+v", err, a)
	}
}

// A v0.15.0 helper (no blocked fields) that reports last_error is still
// degraded, as before.
func TestNFTClientOldHelperLastErrorUnchanged(t *testing.T) {
	sock, _ := fakeHelper(t, protocol.NFTHelperStatus{Mode: "active", BundleSHA256: "abc", LastError: "boom"})
	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	src := &staticEnvelope{}
	src.set(protocol.AgentPolicyEnvelope{SHA256: "abc"})
	if err := c.Reconcile(context.Background(), src); err != nil || c.Adapter().Status != "degraded" || c.Adapter().LastError != "boom" {
		t.Fatalf("old helper: %v %+v", err, c.Adapter())
	}
}
