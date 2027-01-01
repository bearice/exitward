package nfthelper

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

func dualMode(ml policytest.MLKey, extra ...policytest.MLKey) func(*Config) {
	return func(c *Config) {
		c.SignatureMode = string(protocol.SignatureModeDual)
		c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())}
		for _, k := range extra {
			c.MLDSA65PublicKeys = append(c.MLDSA65PublicKeys, base64.StdEncoding.EncodeToString(k.Pub.Bytes()))
		}
	}
}

func dualEnvelope(t *testing.T, k testKey, ml policytest.MLKey, o bundleOpts) protocol.AgentPolicyEnvelope {
	return policytest.AddMLDSA65(t, makeEnvelope(k, o), ml)
}

func TestHelperDualModeRejectsEachTamperedSignatureOnStage(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	valid := dualEnvelope(t, k, ml, renderFixture(k))
	tampers := policytest.MLDSATampers(t, valid, ml)
	for name, env := range policytest.EdTampers(t, valid) {
		tampers[name] = env
	}
	s, fr, cfg := newTestServer(t, k, dualMode(ml))
	for name, env := range tampers {
		if _, err := s.Stage(context.Background(), env); httpCode(err) != http.StatusUnprocessableEntity {
			t.Errorf("%s: stage must be rejected with 422, got %v", name, err)
		}
	}
	if c, a := fr.counts(); c != 0 || a != 0 {
		t.Fatalf("tampered envelopes reached nft: checks=%d applies=%d", c, a)
	}
	if _, err := os.Stat(cfg.HWMPath); !os.IsNotExist(err) {
		t.Fatal("tampered envelope advanced the high-water mark")
	}
	st := stageCommit(t, s, valid)
	if st.Mode != ModeActive || st.SignatureMode != string(protocol.SignatureModeDual) {
		t.Fatalf("status: %+v", st)
	}
	var saved protocol.AgentPolicyEnvelope
	raw, _ := os.ReadFile(cfg.HWMPath)
	if json.Unmarshal(raw, &saved) != nil || saved.SignatureMLDSA65 != valid.SignatureMLDSA65 || saved.MLDSA65KeyID != ml.ID {
		t.Fatal("hwm sidecar must keep the ML-DSA-65 signature")
	}
}

func TestHelperEd25519ModeIgnoresMLDSAAndIsDefault(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	s, _, _ := newTestServer(t, k, nil)
	if got := s.Status().SignatureMode; got != string(protocol.SignatureModeEd25519) {
		t.Fatalf("default mode %q", got)
	}
	o := renderFixture(k)
	bad := policytest.MLDSATampers(t, dualEnvelope(t, k, ml, o), ml)["mldsa_flipped_bit"]
	stageCommit(t, s, bad)
}

func TestHelperCommitReverifiesBothSignatures(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	s, _, _ := newTestServer(t, k, dualMode(ml))
	valid := dualEnvelope(t, k, ml, renderFixture(k))
	st, err := s.Stage(context.Background(), valid)
	if err != nil {
		t.Fatal(err)
	}
	// White-box: the staged envelope loses its ML-DSA signature before commit.
	s.stage.env = valid.WithoutMLDSA65()
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256}); httpCode(err) != http.StatusUnprocessableEntity {
		t.Fatalf("commit must re-verify the ML-DSA signature, got %v", err)
	}
}

func TestHelperStrictDecoderAcceptsMLDSAFields(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	s, _, _ := newTestServer(t, k, dualMode(ml))
	body, _ := json.Marshal(dualEnvelope(t, k, ml, renderFixture(k)))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, protocol.NFTHelperStagePath, bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("stage over HTTP: %d %s", rec.Code, rec.Body)
	}
}

// Switching the helper to dual mode with a legacy (Ed25519-only) sidecar does
// not trust it as the rollback floor (it could have been forged with a
// compromised Ed25519 key), does not block, and accepts the agent's next
// dual-signed bundle as the new floor.
func TestHelperSwitchToDualIgnoresLegacyHighWaterMark(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	o := renderFixture(k)
	o.rev, o.state, o.revSHA = 5, 5, "rev-5"
	s, _, cfg := newTestServer(t, k, nil)
	legacy := makeEnvelope(k, o)
	stageCommit(t, s, legacy)

	d, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(ml)(c) })
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := d.Status()
	if st.Mode != ModeBootstrap || !strings.Contains(st.LastError, "not signed with ML-DSA-65") || st.MLDSA65Verified != nil {
		t.Fatalf("legacy sidecar in dual mode must load bootstrap: %+v", st)
	}
	if d.blocked || d.hwm != nil {
		t.Fatalf("legacy sidecar must be ignored without blocking: blocked=%v hwm=%+v", d.blocked, d.hwm)
	}
	// The identical bundle, now dual-signed, restores enforcement and
	// becomes the floor.
	if st := stageCommit(t, d, policytest.AddMLDSA65(t, legacy, ml)); st.Mode != ModeActive || st.AppliedRevision != 5 {
		t.Fatalf("status: %+v", st)
	}
	older := o
	older.rev, older.state, older.revSHA, older.issued = 4, 4, "rev-4", testNow.Add(time.Second)
	if _, err := d.Stage(context.Background(), dualEnvelope(t, k, ml, older)); httpCode(err) != http.StatusConflict {
		t.Fatalf("rollback below the new dual floor must be refused, got %v", err)
	}
	if !strings.Contains(d.Status().LastRejection, "stage:") {
		t.Fatalf("rejection must be visible in status: %+v", d.Status())
	}
	// After that the sidecar is dual-signed and a restart restores it directly.
	r, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(ml)(c) })
	if err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.Mode != ModeActive || st.LastError != "" || st.MLDSA65Verified == nil || !*st.MLDSA65Verified {
		t.Fatalf("dual sidecar must restore: %+v", st)
	}
}

// The normal rollout stores dual-signed marks while still in ed25519 mode;
// such a mark keeps the rollback floor across the switch.
func TestHelperSwitchToDualKeepsDualSignedHighWaterMark(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	o := renderFixture(k)
	o.rev, o.state, o.revSHA = 5, 5, "rev-5"
	s, _, cfg := newTestServer(t, k, func(c *Config) {
		c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())}
	})
	stageCommit(t, s, dualEnvelope(t, k, ml, o))

	d, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(ml)(c) })
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := d.Status(); st.Mode != ModeActive || d.hwm == nil || d.hwm.PolicyRevision != 5 {
		t.Fatalf("dual-signed sidecar must restore and keep the floor: %+v hwm=%+v", st, d.hwm)
	}
	older := o
	older.rev, older.state, older.revSHA, older.issued = 4, 4, "rev-4", testNow.Add(time.Second)
	if _, err := d.Stage(context.Background(), dualEnvelope(t, k, ml, older)); httpCode(err) != http.StatusConflict {
		t.Fatalf("rollback below the dual floor must be refused, got %v", err)
	}
}

// A high-water mark forged with a compromised Ed25519 key while still in
// ed25519 mode would lock out real policy forever; after the switch to dual
// mode the real (lower-revision) dual-signed bundle is accepted again.
func TestHelperForgedEd25519HighWaterMarkRecoversAfterSwitch(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	s, _, cfg := newTestServer(t, k, func(c *Config) {
		c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())}
	})
	forged := renderFixture(k)
	forged.rev, forged.state, forged.revSHA = 1<<40, 1<<40, "forged"
	stageCommit(t, s, makeEnvelope(k, forged))

	real := renderFixture(k)
	real.rev, real.state, real.revSHA, real.issued = 7, 7, "rev-7", testNow.Add(time.Second)
	if _, err := s.Stage(context.Background(), dualEnvelope(t, k, ml, real)); httpCode(err) != http.StatusConflict {
		t.Fatalf("in ed25519 mode the forged mark blocks real policy (the reported risk), got %v", err)
	}
	d, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(ml)(c) })
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := stageCommit(t, d, dualEnvelope(t, k, ml, real)); st.Mode != ModeActive || st.AppliedRevision != 7 {
		t.Fatalf("real dual-signed policy must be accepted after the switch: %+v", st)
	}
}

// Point of the pin check: while still in ed25519 mode the status says whether
// the applied bundle's ML-DSA-65 signature verifies against the helper's own
// pinned keys, so a wrong pin is caught before the mode is switched on.
func TestHelperStatusReportsMLDSAPinInEd25519Mode(t *testing.T) {
	k := newTestKey(t)
	ml, wrong := policytest.NewMLKey(t), policytest.NewMLKey(t)
	env := dualEnvelope(t, k, ml, renderFixture(k))

	pin := func(key policytest.MLKey) func(*Config) {
		return func(c *Config) { c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(key.Pub.Bytes())} }
	}
	good, _, _ := newTestServer(t, k, pin(ml))
	if st := good.Status(); st.MLDSA65Verified != nil || len(st.TrustedMLDSA65KeyIDs) != 1 || st.TrustedMLDSA65KeyIDs[0] != ml.ID {
		t.Fatalf("bootstrap status: %+v", st)
	}
	st := stageCommit(t, good, env)
	if st.SignatureMode != string(protocol.SignatureModeEd25519) || st.MLDSA65Verified == nil || !*st.MLDSA65Verified || st.MLDSA65KeyID != ml.ID || st.MLDSA65Error != "" {
		t.Fatalf("correct pin must verify: %+v", st)
	}
	// Status over the socket handler carries the same fields.
	rec := httptest.NewRecorder()
	good.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, protocol.NFTHelperStatusPath, nil))
	if !strings.Contains(rec.Body.String(), `"mldsa65_verified":true`) {
		t.Fatalf("status JSON: %s", rec.Body)
	}

	bad, _, badCfg := newTestServer(t, k, pin(wrong))
	st = stageCommit(t, bad, env)
	if st.Mode != ModeActive || st.MLDSA65Verified == nil || *st.MLDSA65Verified || !strings.Contains(st.MLDSA65Error, "not pinned") {
		t.Fatalf("wrong pin must show unverified while still enforcing in ed25519 mode: %+v", st)
	}
	// The check survives a restart (restored from the sidecar).
	r, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = badCfg.HWMPath; pin(wrong)(c) })
	if err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.Mode != ModeActive || st.MLDSA65Verified == nil || *st.MLDSA65Verified {
		t.Fatalf("restored status: %+v", st)
	}
	none, _, _ := newTestServer(t, k, nil)
	if st := stageCommit(t, none, env); st.MLDSA65Verified == nil || *st.MLDSA65Verified || !strings.Contains(st.MLDSA65Error, "no ml-dsa-65 public key pinned") {
		t.Fatalf("no pin: %+v", st)
	}
}

func TestHelperFullKeyRotation(t *testing.T) {
	oldK, newK := newTestKey(t), newTestKey(t)
	oldML, newML := policytest.NewMLKey(t), policytest.NewMLKey(t)
	o := renderFixture(oldK)
	s, _, cfg := newTestServer(t, oldK, dualMode(oldML))
	stageCommit(t, s, dualEnvelope(t, oldK, oldML, o))
	both := func(c *Config) {
		c.HWMPath = cfg.HWMPath
		c.AdditionalPublicKeys = []string{base64.StdEncoding.EncodeToString(newK.pub)}
		dualMode(oldML, newML)(c)
	}
	s, _, _ = newTestServer(t, oldK, both)
	if err := s.Start(context.Background()); err != nil || s.Status().Mode != ModeActive {
		t.Fatalf("restart with added keys: %v %+v", err, s.Status())
	}
	n := renderFixture(newK)
	n.rev, n.state, n.revSHA, n.issued = 2, 2, "rev-2", testNow.Add(time.Second)
	stageCommit(t, s, dualEnvelope(t, newK, newML, n))
	onlyNew := func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(newML)(c) }
	s, _, _ = newTestServer(t, newK, onlyNew)
	if err := s.Start(context.Background()); err != nil || s.Status().Mode != ModeActive {
		t.Fatalf("restart after removing old keys: %v %+v", err, s.Status())
	}
	o.rev, o.state, o.revSHA, o.issued = 3, 3, "rev-3", testNow.Add(2*time.Second)
	if _, err := s.Stage(context.Background(), dualEnvelope(t, oldK, oldML, o)); httpCode(err) != http.StatusUnprocessableEntity {
		t.Fatalf("removed keys still accepted: %v", err)
	}
}

func TestHelperConfigPolicyKeys(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	dir := t.TempDir()
	der, err := x509.MarshalPKIXPublicKey(ml.Pub)
	if err != nil {
		t.Fatal(err)
	}
	mlPath := filepath.Join(dir, "mldsa.pub.pem")
	if err := os.WriteFile(mlPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	other := newTestKey(t)
	base := "allowed_uid: 990\npublic_key: \"" + base64.StdEncoding.EncodeToString(k.pub) + "\"\nnetwork_id: net-test\ndry_run: true\n"
	path := filepath.Join(dir, "helper.yaml")
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(base + "signature_mode: ed25519+mldsa65\nmldsa65_public_key_files: [\"" + mlPath + "\"]\nadditional_public_keys: [\"" + base64.StdEncoding.EncodeToString(other.pub) + "\"]\n")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := cfg.ParseTrust()
	if err != nil || !tr.RequiresMLDSA65() || len(tr.Ed25519KeyIDs()) != 2 || tr.MLDSA65KeyIDs()[0] != ml.ID {
		t.Fatalf("trust: %v %+v", err, tr)
	}
	write(base + "signature_mode: ed25519+mldsa65\n")
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("dual mode without an ML-DSA key must be rejected")
	}
	write(base + "signature_mode: mldsa65\n")
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("unknown signature_mode must be rejected")
	}
	write(base + "mldsa65_public_key: \"x\"\n")
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("typo key must be rejected, got %v", err)
	}
}

// Re-review B1, the reviewer's sequence: in ed25519 mode with the ML-DSA key
// pinned the mark is dual-signed at revision 6; a compromised agent re-stages
// a stripped copy of the current bundle, then after the switch replays the
// genuine dual-signed revision 4. The ratchet refuses both.
func TestHelperStrippedRestageCannotReopenReplayWindow(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	pinned := func(c *Config) { c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())} }
	at := func(rev int64) bundleOpts {
		o := renderFixture(k)
		o.rev, o.state, o.revSHA, o.issued = rev, rev, "rev-"+string(rune('a'+rev)), testNow.Add(time.Duration(rev)*time.Second)
		return o
	}
	s, _, cfg := newTestServer(t, k, pinned)
	rev4 := dualEnvelope(t, k, ml, at(4))
	stageCommit(t, s, rev4)
	rev6 := dualEnvelope(t, k, ml, at(6))
	if st := stageCommit(t, s, rev6); st.MLDSA65FloorRevision != 6 {
		t.Fatalf("dual floor not recorded: %+v", st)
	}
	if _, err := s.Stage(context.Background(), rev6.WithoutMLDSA65()); httpCode(err) != http.StatusConflict {
		t.Fatalf("stripped re-stage of the current bundle must be refused, got %v", err)
	}
	// The ratchet survives a restart in ed25519 mode.
	s, _, _ = newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; pinned(c) })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stage(context.Background(), rev6.WithoutMLDSA65()); httpCode(err) != http.StatusConflict {
		t.Fatalf("stripped re-stage after restart must be refused, got %v", err)
	}
	var saved protocol.AgentPolicyEnvelope
	raw, _ := os.ReadFile(cfg.HWMPath)
	if json.Unmarshal(raw, &saved) != nil || !saved.HasMLDSA65() {
		t.Fatal("helper mark lost its ML-DSA-65 signature")
	}
	d, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(ml)(c) })
	if err := d.Start(context.Background()); err != nil || d.Status().Mode != ModeActive {
		t.Fatalf("switch: %v %+v", err, d.Status())
	}
	if _, err := d.Stage(context.Background(), rev4); httpCode(err) != http.StatusConflict {
		t.Fatalf("replay of genuine revision 4 after the switch must be refused, got %v", err)
	}
}

// A newer genuine bundle that carries only Ed25519 (server rolled back, say)
// is accepted in ed25519 mode, so policy does not get stuck; the dual-signed
// floor stays, and after the switch it still refuses older bundles while the
// next dual-signed bundle is accepted.
func TestHelperNewerEd25519OnlyBundleKeepsDualFloor(t *testing.T) {
	k := newTestKey(t)
	ml := policytest.NewMLKey(t)
	pinned := func(c *Config) { c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())} }
	at := func(rev int64) bundleOpts {
		o := renderFixture(k)
		o.rev, o.state, o.revSHA, o.issued = rev, rev, "rev-"+string(rune('a'+rev)), testNow.Add(time.Duration(rev)*time.Second)
		return o
	}
	s, _, cfg := newTestServer(t, k, pinned)
	rev4 := dualEnvelope(t, k, ml, at(4))
	stageCommit(t, s, rev4)
	stageCommit(t, s, dualEnvelope(t, k, ml, at(6)))
	if st := stageCommit(t, s, makeEnvelope(k, at(7))); st.AppliedRevision != 7 || st.MLDSA65FloorRevision != 6 || st.MLDSA65Verified == nil || *st.MLDSA65Verified {
		t.Fatalf("newer Ed25519-only bundle: %+v", st)
	}
	d, _, _ := newTestServer(t, k, func(c *Config) { c.HWMPath = cfg.HWMPath; dualMode(ml)(c) })
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := d.Status(); st.Mode != ModeBootstrap || !strings.Contains(st.LastError, "revision 6") {
		t.Fatalf("Ed25519-only mark must be ignored, dual floor kept: %+v", st)
	}
	if _, err := d.Stage(context.Background(), rev4); httpCode(err) != http.StatusConflict {
		t.Fatalf("replay below the dual floor must be refused, got %v", err)
	}
	if st := stageCommit(t, d, dualEnvelope(t, k, ml, at(8))); st.Mode != ModeActive || st.MLDSA65FloorRevision != 8 {
		t.Fatalf("next dual-signed bundle: %+v", st)
	}
}
