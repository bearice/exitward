package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

func testPolicyEnvelope(t *testing.T, priv ed25519.PrivateKey, b protocol.AgentPolicyBundle) protocol.AgentPolicyEnvelope {
	t.Helper()
	var err error
	b.PolicyContentSHA256, err = (protocol.PolicyContent{Hosts: b.Content.Hosts, Rules: b.Content.Rules}).ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	b.ContentSHA256, err = b.Content.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := privSign(priv, raw)
	return protocol.AgentPolicyEnvelope{PayloadJSON: raw, SHA256: sum.sha, SignatureEd25519: sum.sig}
}
func privSign(priv ed25519.PrivateKey, raw []byte) (v struct{ sha, sig string }) {
	sum := sha256.Sum256(raw)
	v.sha = hex.EncodeToString(sum[:])
	v.sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
	return
}
func TestPolicySyncRollbackEquivocationAndCache(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(rev, state int64, issued time.Time, revisionSHA string, hosts []protocol.PolicyHost) protocol.AgentPolicyEnvelope {
		return testPolicyEnvelope(t, priv, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-p", NetworkID: "net-p", PolicyRevision: rev, PolicyRevisionSHA256: revisionSHA, StateVersion: state, IssuedAt: issued.Format(time.RFC3339Nano), ValidUntil: issued.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly, Content: protocol.AgentPolicyContent{Hosts: hosts, AddressBindings: []protocol.PolicyAddressBinding{}, CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}})
	}
	var mu sync.Mutex
	current := mk(1, 1, now, "rev-one", []protocol.PolicyHost{})
	notModified := false
	var inm string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		inm = r.Header.Get("If-None-Match")
		if notModified && inm == "\""+current.SHA256+"\"" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", "\""+current.SHA256+"\"")
		_ = json.NewEncoder(w).Encode(current)
	}))
	defer srv.Close()
	cfg := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(pub), CachePath: filepath.Join(t.TempDir(), "cache.json"), SyncIntervalSec: 30, MaxClockSkewSec: 300}
	s, err := NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.SetClock(func() time.Time { return now })
	syncOK := func(want bool) {
		t.Helper()
		changed, err := s.SyncOnce(context.Background())
		if err != nil || changed != want {
			t.Fatalf("sync changed=%v err=%v want=%v", changed, err, want)
		}
	}
	reject := func(env protocol.AgentPolicyEnvelope) {
		t.Helper()
		mu.Lock()
		current = env
		mu.Unlock()
		if changed, err := s.SyncOnce(context.Background()); err == nil || changed {
			t.Fatalf("accepted rollback/equivocation: changed=%v err=%v", changed, err)
		}
	}
	syncOK(true)
	fi, err := os.Stat(cfg.CachePath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("cache perms %o", fi.Mode().Perm())
	}
	mu.Lock()
	notModified = true
	mu.Unlock()
	syncOK(false)
	mu.Lock()
	if inm == "" {
		t.Fatal("missing If-None-Match")
	}
	notModified = false
	mu.Unlock()
	reject(mk(0, 1, now.Add(time.Second), "", []protocol.PolicyHost{}))
	reject(mk(1, 0, now.Add(time.Second), "rev-one", []protocol.PolicyHost{}))
	reject(mk(1, 1, now.Add(-time.Second), "rev-one", []protocol.PolicyHost{}))
	reject(mk(1, 1, now.Add(time.Second), "rev-other", []protocol.PolicyHost{}))
	reject(mk(1, 1, now, "rev-one", []protocol.PolicyHost{{ID: "mac-02005e000001", Mode: "observe"}}))
	// A newly discovered host changes live content, but keeps the immutable
	// revision identity. A later issue time makes it a legitimate new bundle.
	mu.Lock()
	current = mk(1, 1, now.Add(time.Second), "rev-one", []protocol.PolicyHost{{ID: "mac-02005e000001", Mode: "observe"}})
	mu.Unlock()
	syncOK(true)
	restart, err := NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	restart.SetClock(func() time.Time { return now.Add(2 * time.Second) })
	if err := restart.LoadCache(); err != nil {
		t.Fatal(err)
	}
	if restart.Status().Status != "ok" {
		t.Fatal(restart.Status())
	}
	expired, err := NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	expired.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	if err := expired.LoadCache(); err == nil || expired.Status().Status != "degraded" {
		t.Fatalf("expired cache: %v %+v", err, expired.Status())
	}
	mu.Lock()
	current = mk(0, 1, now.Add(2*time.Hour), "", []protocol.PolicyHost{})
	mu.Unlock()
	if changed, err := expired.SyncOnce(context.Background()); err == nil || changed {
		t.Fatalf("expired high-water allowed rollback: %v %v", changed, err)
	}
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongCfg := cfg
	wrongCfg.PublicKey = base64.StdEncoding.EncodeToString(wrongPub)
	wrong, err := NewPolicySyncer(srv.Client(), srv.URL, "tok", wrongCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.LoadCache(); err == nil || wrong.Status().Status != "error" {
		t.Fatalf("wrong-key cache: %v %+v", err, wrong.Status())
	}
	savedBytes, err := os.ReadFile(cfg.CachePath)
	if err != nil {
		t.Fatal(err)
	}
	var saved policyCacheFile
	if err := json.Unmarshal(savedBytes, &saved); err != nil {
		t.Fatal(err)
	}
	saved.Envelope.SignatureEd25519 = "invalid"
	tamperedBytes, _ := json.Marshal(saved)
	if err := os.WriteFile(cfg.CachePath, tamperedBytes, 0600); err != nil {
		t.Fatal(err)
	}
	tampered, err := NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	tampered.SetClock(func() time.Time { return now.Add(2 * time.Second) })
	if err := tampered.LoadCache(); err == nil || tampered.Status().Status != "error" {
		t.Fatalf("signed cache tampering: %v %+v", err, tampered.Status())
	}
	mu.Lock()
	current = mk(1, 1, now.Add(time.Second), "rev-one", []protocol.PolicyHost{{ID: "mac-02005e000001", Mode: "observe"}})
	mu.Unlock()
	// The signed sidecar is still valid, so the exact bundle it pins may
	// restore the tampered cache.
	if changed, err := tampered.SyncOnce(context.Background()); err != nil || !changed {
		t.Fatalf("sidecar-pinned bundle did not restore tampered cache: %v %v", changed, err)
	}
	mu.Lock()
	current = mk(1, 1, now.Add(2*time.Second), "rev-one", []protocol.PolicyHost{{ID: "mac-02005e000001", Mode: "observe"}})
	mu.Unlock()
	if changed, err := tampered.SyncOnce(context.Background()); err != nil || !changed {
		t.Fatalf("fresh bundle did not recover cache: %v %v", changed, err)
	}
	// Cache corruption never applies a bundle.
	if err := os.WriteFile(cfg.CachePath, []byte(`{"envelope":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	bad, err := NewPolicySyncer(srv.Client(), srv.URL, "tok", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.LoadCache(); err == nil || bad.Status().Status != "error" {
		t.Fatalf("tampered cache: %v %+v", err, bad.Status())
	}
	if b, _ := bad.Snapshot(); b != nil {
		t.Fatal("tampered cache applied")
	}
}
