package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

// dualPolicyServer serves whatever envelope is current, like GET /api/v1/agent/policy.
type dualPolicyServer struct {
	mu  sync.Mutex
	env protocol.AgentPolicyEnvelope
	srv *httptest.Server
	// ignoreIfNoneMatch simulates a network attacker that always serves env.
	ignoreIfNoneMatch bool
}

func newDualPolicyServer(t *testing.T) *dualPolicyServer {
	p := &dualPolicyServer{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		env, mitm := p.env, p.ignoreIfNoneMatch
		p.mu.Unlock()
		w.Header().Set("ETag", "\""+env.SHA256+"\"")
		if !mitm && r.Header.Get("If-None-Match") == w.Header().Get("ETag") {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_ = json.NewEncoder(w).Encode(env)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *dualPolicyServer) set(env protocol.AgentPolicyEnvelope) {
	p.mu.Lock()
	p.env = env
	p.mu.Unlock()
}

type dualFixture struct {
	t     *testing.T
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	ml    policytest.MLKey
	now   time.Time
	cache string
	srv   *dualPolicyServer
}

func newDualFixture(t *testing.T) *dualFixture {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &dualFixture{t: t, pub: pub, priv: priv, ml: policytest.NewMLKey(t), now: time.Now().UTC().Truncate(time.Second),
		cache: filepath.Join(t.TempDir(), "cache.json"), srv: newDualPolicyServer(t)}
}

func (f *dualFixture) bundle(rev, state int64, issued time.Time, pub ed25519.PublicKey) protocol.AgentPolicyBundle {
	return protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-p", NetworkID: "net-p", PolicyRevision: rev,
		PolicyRevisionSHA256: "rev-" + string(rune('a'+rev)), StateVersion: state, IssuedAt: issued.Format(time.RFC3339Nano),
		ValidUntil: issued.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{},
			CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}}
}

// dual / legacy build bundles signed with both keys or with Ed25519 only.
func (f *dualFixture) dual(rev int64, issued time.Time) protocol.AgentPolicyEnvelope {
	return policytest.Sign(f.t, f.bundle(rev, rev, issued, f.pub), f.priv, &f.ml)
}
func (f *dualFixture) legacy(rev int64, issued time.Time) protocol.AgentPolicyEnvelope {
	return policytest.Sign(f.t, f.bundle(rev, rev, issued, f.pub), f.priv, nil)
}

func (f *dualFixture) cfg(mode string, ed []ed25519.PublicKey, ml []policytest.MLKey) config.PolicySyncConfig {
	c := config.PolicySyncConfig{Enabled: true, PublicKey: base64.StdEncoding.EncodeToString(ed[0]), CachePath: f.cache, SyncIntervalSec: 30, MaxClockSkewSec: 300}
	for _, k := range ed[1:] {
		c.AdditionalPublicKeys = append(c.AdditionalPublicKeys, base64.StdEncoding.EncodeToString(k))
	}
	for _, k := range ml {
		c.MLDSA65PublicKeys = append(c.MLDSA65PublicKeys, base64.StdEncoding.EncodeToString(k.Pub.Bytes()))
	}
	c.SignatureMode = mode
	return c
}

func (f *dualFixture) syncer(c config.PolicySyncConfig, at time.Time) *PolicySyncer {
	f.t.Helper()
	s, err := NewPolicySyncer(f.srv.srv.Client(), f.srv.srv.URL, "tok", c)
	if err != nil {
		f.t.Fatal(err)
	}
	s.SetClock(func() time.Time { return at })
	return s
}

func TestPolicySyncDualModeRejectsEachTamperedSignatureOnFetch(t *testing.T) {
	f := newDualFixture(t)
	valid := f.dual(1, f.now)
	tampers := policytest.MLDSATampers(t, valid, f.ml)
	for k, v := range policytest.EdTampers(t, valid) {
		tampers[k] = v
	}
	for name, env := range tampers {
		t.Run(name, func(t *testing.T) {
			f.cache = filepath.Join(t.TempDir(), "cache.json")
			s := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), f.now)
			f.srv.set(env)
			if changed, err := s.SyncOnce(context.Background()); err == nil || changed {
				t.Fatalf("accepted: changed=%v err=%v", changed, err)
			}
			if b, _ := s.Snapshot(); b != nil {
				t.Fatal("tampered bundle became current")
			}
			if _, err := os.Stat(f.cache + ".hwm"); !os.IsNotExist(err) {
				t.Fatal("tampered bundle advanced the high-water mark")
			}
		})
	}
	f.cache = filepath.Join(t.TempDir(), "cache.json")
	s := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), f.now)
	f.srv.set(valid)
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := s.Status().Counters
	if c["signature_requires_mldsa65"] != 1 || c["signature_mldsa65_verified"] != 1 || c["trusted_ed25519_keys"] != 1 || c["trusted_mldsa65_keys"] != 1 {
		t.Fatalf("health counters: %+v", c)
	}
}

func TestPolicySyncEd25519ModeIsDefaultAndReportsMLDSA(t *testing.T) {
	f := newDualFixture(t)
	// No ML-DSA settings at all: exactly the v0.14.0 behaviour.
	s := f.syncer(f.cfg("", []ed25519.PublicKey{f.pub}, nil), f.now)
	f.srv.set(f.dual(1, f.now))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("default mode rejected dual-signed bundle: %v", err)
	}
	if c := s.Status().Counters; c["signature_requires_mldsa65"] != 0 || c["signature_mldsa65_verified"] != 0 {
		t.Fatalf("counters without pinned ML-DSA key: %+v", c)
	}
	// Pinned but not required: a broken ML-DSA signature is reported, not fatal.
	s = f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), f.now.Add(2*time.Second))
	bad := policytest.MLDSATampers(t, f.dual(2, f.now.Add(time.Second)), f.ml)["mldsa_flipped_bit"]
	f.srv.set(bad)
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := s.Status().Counters; c["signature_mldsa65_verified"] != 0 {
		t.Fatalf("broken ML-DSA signature reported verified: %+v", c)
	}
	f.srv.set(f.dual(3, f.now.Add(2*time.Second)))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := s.Status().Counters; c["signature_mldsa65_verified"] != 1 {
		t.Fatalf("valid ML-DSA signature not reported: %+v", c)
	}
}

// Switching an agent with a legacy (Ed25519-only) cache to dual mode must not
// block policy. The legacy copies are not trusted as the rollback floor (they
// could have been forged with a compromised Ed25519 key); the next
// dual-signed bundle becomes the floor.
func TestPolicySyncSwitchToDualIgnoresLegacyHighWaterMark(t *testing.T) {
	f := newDualFixture(t)
	ed := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, nil), f.now)
	legacy5 := f.legacy(5, f.now)
	f.srv.set(legacy5)
	if _, err := ed.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := f.now.Add(time.Minute)
	dualCfg := f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml})
	s := f.syncer(dualCfg, at)
	if err := s.LoadCache(); err == nil || !strings.Contains(err.Error(), "not signed with ML-DSA-65") {
		t.Fatalf("legacy cache in dual mode: %v", err)
	}
	if st := s.Status(); st.Status != "degraded" {
		t.Fatalf("legacy cache must degrade, not block: %+v", st)
	}
	if b, _ := s.Snapshot(); b != nil {
		t.Fatal("legacy cache enforced in dual mode")
	}
	if _, ok := s.CurrentEnvelope(); ok {
		t.Fatal("legacy cache relayed to the helper in dual mode")
	}
	// The same bundle re-signed with both keys (identical payload and sha) is
	// accepted and becomes the floor.
	f.srv.set(policytest.AddMLDSA65(t, legacy5, f.ml))
	if changed, err := s.SyncOnce(context.Background()); err != nil || !changed {
		t.Fatalf("dual re-signature of floor bundle: %v %v", changed, err)
	}
	f.srv.set(f.dual(4, at))
	if _, err := s.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("rollback below the new dual floor accepted: %v", err)
	}
	// So is a newer one; and the now dual-signed cache survives a restart.
	f.srv.set(f.dual(6, at))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := f.syncer(dualCfg, at)
	if err := r.LoadCache(); err != nil || r.Status().Status != "ok" {
		t.Fatalf("dual cache after restart: %v %+v", err, r.Status())
	}
	// A cache whose ML-DSA signature was damaged keeps the floor but is not enforced.
	raw, _ := os.ReadFile(f.cache)
	var saved policyCacheFile
	_ = json.Unmarshal(raw, &saved)
	saved.Envelope = policytest.MLDSATampers(t, saved.Envelope, f.ml)["mldsa_flipped_bit"]
	raw, _ = json.Marshal(saved)
	_ = os.WriteFile(f.cache, raw, 0o600)
	d := f.syncer(dualCfg, at)
	if err := d.LoadCache(); err == nil {
		t.Fatal("cache with broken ML-DSA signature loaded for enforcement")
	}
	if b, _ := d.Snapshot(); b != nil {
		t.Fatal("cache with broken ML-DSA signature enforced")
	}
	f.srv.set(f.dual(5, at.Add(time.Second)))
	if _, err := d.SyncOnce(context.Background()); err == nil {
		t.Fatal("rollback accepted after damaged cache")
	}
	// Switching back to ed25519 keeps working with the dual-signed cache.
	back := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, nil), at)
	f.srv.set(f.dual(7, at.Add(2*time.Second)))
	_ = back.LoadCache()
	if _, err := back.SyncOnce(context.Background()); err != nil {
		t.Fatalf("switch back to ed25519: %v", err)
	}
}

// The normal rollout stores dual-signed copies while still in ed25519 mode;
// they keep the rollback floor across the switch.
func TestPolicySyncSwitchToDualKeepsDualSignedHighWaterMark(t *testing.T) {
	f := newDualFixture(t)
	ed := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, nil), f.now)
	f.srv.set(f.dual(5, f.now))
	if _, err := ed.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := f.now.Add(time.Minute)
	s := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), at)
	if err := s.LoadCache(); err != nil || s.Status().Status != "ok" {
		t.Fatalf("dual-signed cache must load in dual mode: %v %+v", err, s.Status())
	}
	f.srv.set(f.dual(4, at))
	if _, err := s.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("rollback below the dual floor accepted: %v", err)
	}
}

// A mark forged with a compromised Ed25519 key before the switch locks out
// real policy in ed25519 mode (the reported risk); after the switch the real
// dual-signed policy is accepted again.
func TestPolicySyncForgedEd25519HighWaterMarkRecoversAfterSwitch(t *testing.T) {
	f := newDualFixture(t)
	ed := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), f.now)
	f.srv.set(f.legacy(1<<40, f.now))
	if _, err := ed.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := f.now.Add(time.Minute)
	f.srv.set(f.dual(7, at))
	if _, err := ed.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected the forged mark to block real policy in ed25519 mode")
	}
	s := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), at)
	_ = s.LoadCache()
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("real dual-signed policy must be accepted after the switch: %v", err)
	}
	if b, _ := s.Snapshot(); b == nil || b.PolicyRevision != 7 {
		t.Fatalf("snapshot: %+v", b)
	}
}

// A full key rotation of both algorithms with policy sync working throughout:
// pin new keys next to the old, switch the server, remove the old keys.
func TestPolicySyncFullKeyRotation(t *testing.T) {
	f := newDualFixture(t)
	oldPub, oldPriv, oldML := f.pub, f.priv, f.ml
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	newML := policytest.NewMLKey(t)
	signOld := func(rev int64, at time.Time) protocol.AgentPolicyEnvelope {
		return policytest.Sign(t, f.bundle(rev, rev, at, oldPub), oldPriv, &oldML)
	}
	signNew := func(rev int64, at time.Time) protocol.AgentPolicyEnvelope {
		return policytest.Sign(t, f.bundle(rev, rev, at, newPub), newPriv, &newML)
	}
	t0 := f.now
	// Phase 0: only old keys pinned, server signs with old keys.
	s := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{oldPub}, []policytest.MLKey{oldML}), t0)
	f.srv.set(signOld(1, t0))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Phase 1: operator pins the new keys too (agent restarts with the cache).
	both := f.cfg("ed25519+mldsa65", []ed25519.PublicKey{oldPub, newPub}, []policytest.MLKey{oldML, newML})
	s = f.syncer(both, t0.Add(time.Minute))
	if err := s.LoadCache(); err != nil {
		t.Fatalf("restart with added keys: %v", err)
	}
	f.srv.set(signOld(2, t0.Add(time.Minute)))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Phase 2: the server switches to the new keys; no restart needed.
	f.srv.set(signNew(3, t0.Add(2*time.Minute)))
	s.SetClock(func() time.Time { return t0.Add(2 * time.Minute) })
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatalf("bundle from new keys: %v", err)
	}
	// An older bundle from the old keys is still a rollback.
	f.srv.set(signOld(2, t0.Add(3*time.Minute)))
	if _, err := s.SyncOnce(context.Background()); err == nil {
		t.Fatal("rollback accepted during rotation")
	}
	// Phase 3: remove the old keys; the cache (new keys) restores fine.
	onlyNew := f.cfg("ed25519+mldsa65", []ed25519.PublicKey{newPub}, []policytest.MLKey{newML})
	s = f.syncer(onlyNew, t0.Add(4*time.Minute))
	if err := s.LoadCache(); err != nil || s.Status().Status != "ok" {
		t.Fatalf("restart after removing old keys: %v %+v", err, s.Status())
	}
	f.srv.set(signOld(9, t0.Add(4*time.Minute)))
	if _, err := s.SyncOnce(context.Background()); err == nil {
		t.Fatal("removed old key still accepted")
	}
	f.srv.set(signNew(4, t0.Add(4*time.Minute)))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := s.Status().Counters; c["trusted_ed25519_keys"] != 1 || c["trusted_mldsa65_keys"] != 1 {
		t.Fatalf("counters: %+v", c)
	}
}

// Removing the old Ed25519 key before the agent holds a bundle from the new
// key leaves its signed high-water mark unverifiable. That fails closed
// (documented rotation check), never silently resets the rollback floor.
func TestPolicySyncRemovingOldKeyTooEarlyFailsClosed(t *testing.T) {
	f := newDualFixture(t)
	s := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, nil), f.now)
	f.srv.set(f.legacy(3, f.now))
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	newPub, _, _ := ed25519.GenerateKey(rand.Reader)
	r := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{newPub}, nil), f.now)
	if err := r.LoadCache(); err == nil || !strings.Contains(err.Error(), "manual reset") {
		t.Fatalf("unverifiable high-water mark: %v", err)
	}
}

// Re-review B1 for the agent's own mark: a network attacker strips the
// ML-DSA-65 signature from the current bundle while the agent is in ed25519
// mode, then replays an older genuine dual-signed bundle after the switch.
func TestPolicySyncStrippedCopyCannotReopenReplayWindow(t *testing.T) {
	f := newDualFixture(t)
	edCfg := f.cfg("ed25519", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml})
	s := f.syncer(edCfg, f.now.Add(time.Minute))
	rev4 := f.dual(4, f.now)
	f.srv.set(rev4)
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	rev6 := f.dual(6, f.now.Add(time.Second))
	f.srv.set(rev6)
	if _, err := s.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A network attacker ignores If-None-Match and serves the stripped copy.
	f.srv.mu.Lock()
	f.srv.ignoreIfNoneMatch = true
	f.srv.mu.Unlock()
	f.srv.set(rev6.WithoutMLDSA65())
	if _, err := s.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "dual-signed") {
		t.Fatalf("stripped copy of the current bundle must be refused: %v", err)
	}
	// Also after a restart in ed25519 mode.
	r := f.syncer(edCfg, f.now.Add(time.Minute))
	if err := r.LoadCache(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SyncOnce(context.Background()); err == nil {
		t.Fatal("stripped copy accepted after restart")
	}
	d := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), f.now.Add(time.Minute))
	if err := d.LoadCache(); err != nil || d.Status().Status != "ok" {
		t.Fatalf("switch: %v %+v", err, d.Status())
	}
	f.srv.set(rev4)
	if _, err := d.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("replay of genuine revision 4 after the switch must be refused: %v", err)
	}
}

// A newer genuine Ed25519-only bundle is accepted in ed25519 mode; the
// dual-signed floor stays and still protects after the switch.
func TestPolicySyncNewerEd25519OnlyBundleKeepsDualFloor(t *testing.T) {
	f := newDualFixture(t)
	at := f.now.Add(time.Minute)
	s := f.syncer(f.cfg("ed25519", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), at)
	rev4 := f.dual(4, f.now)
	for _, env := range []protocol.AgentPolicyEnvelope{rev4, f.dual(6, f.now.Add(time.Second)), f.legacy(7, f.now.Add(2*time.Second))} {
		f.srv.set(env)
		if _, err := s.SyncOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	d := f.syncer(f.cfg("ed25519+mldsa65", []ed25519.PublicKey{f.pub}, []policytest.MLKey{f.ml}), at)
	if err := d.LoadCache(); err == nil || !strings.Contains(err.Error(), "revision 6") {
		t.Fatalf("Ed25519-only cache must fall back to the dual floor: %v", err)
	}
	f.srv.set(rev4)
	if _, err := d.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("replay below the dual floor accepted: %v", err)
	}
	f.srv.set(f.dual(8, f.now.Add(3*time.Second)))
	if _, err := d.SyncOnce(context.Background()); err != nil {
		t.Fatalf("next dual-signed bundle: %v", err)
	}
}
