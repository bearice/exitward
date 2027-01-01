package policy

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

// An upgrade must keep the existing Ed25519 key, its key id and the
// confirmation-token key, and add an ML-DSA-65 key stored the same way.
func TestUpgradeKeepsEd25519KeyAndAddsMLDSA65(t *testing.T) {
	dir := t.TempDir()
	// A v0.14.0 data dir: only the Ed25519 PKCS#8 PEM exists.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	if err := os.WriteFile(filepath.Join(dir, signingKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadOrCreateSigner(config.PolicyConfig{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	wantPub := edPriv.Public().(ed25519.PublicKey)
	if !wantPub.Equal(s.PublicKey()) || s.KeyID() != protocol.ExpectedKeyID(wantPub) {
		t.Fatal("existing Ed25519 key changed on upgrade")
	}
	mac := hmac.New(sha256.New, edPriv.Seed())
	mac.Write([]byte("exitward/confirmation-token/v1"))
	if !hmac.Equal(s.confirmKey, mac.Sum(nil)) {
		t.Fatal("confirmation-token key derivation changed")
	}
	fi, err := os.Stat(filepath.Join(dir, mldsa65SigningKeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("ML-DSA-65 key file: %v %v", fi, err)
	}
	s2, err := LoadOrCreateSigner(config.PolicyConfig{}, dir)
	if err != nil || s2.MLDSA65KeyID() != s.MLDSA65KeyID() || s2.KeyID() != s.KeyID() {
		t.Fatalf("reload changed keys: %v", err)
	}
	if s.MLDSA65PublicKey().Parameters() != mldsa.MLDSA65() || len(s.MLDSA65PublicKey().Bytes()) != mldsa.MLDSA65PublicKeySize {
		t.Fatal("ML-DSA key is not ML-DSA-65")
	}
	if pk := s.PublicKeys(); len(pk) != 2 || pk[0].Algorithm != "ed25519" || pk[1].Algorithm != "ml-dsa-65" || pk[1].KeyID != s.MLDSA65KeyID() {
		t.Fatalf("PublicKeys: %+v", pk)
	}
}

func TestMLDSA65KeyLoadingOptions(t *testing.T) {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(i)
	}
	want, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	t.Setenv("EXITWARD_TEST_MLDSA", base64.StdEncoding.EncodeToString(seed))
	s, err := LoadOrCreateSigner(config.PolicyConfig{MLDSA65SigningKeyEnv: "EXITWARD_TEST_MLDSA"}, t.TempDir())
	if err != nil || s.MLDSA65KeyID() != protocol.MLDSA65KeyID(want.PublicKey()) {
		t.Fatalf("env seed: %v", err)
	}
	t.Setenv("EXITWARD_TEST_MLDSA", hex.EncodeToString(seed[:16]))
	if _, err := LoadOrCreateSigner(config.PolicyConfig{MLDSA65SigningKeyEnv: "EXITWARD_TEST_MLDSA"}, t.TempDir()); err == nil {
		t.Fatal("short ML-DSA seed accepted")
	}
	// Explicit path: generated 0600 if missing; an Ed25519 PEM there is refused.
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "ml.pem")
	s, err = LoadOrCreateSigner(config.PolicyConfig{MLDSA65SigningKeyPath: p}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("explicit path: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, mldsa65SigningKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("default file created although a path was configured")
	}
	if _, err := LoadOrCreateSigner(config.PolicyConfig{MLDSA65SigningKeyPath: filepath.Join(dir, signingKeyFile)}, dir); err == nil {
		t.Fatal("Ed25519 PEM accepted as ML-DSA-65 key")
	}
}

func TestSignDualSignsSameBytesWithBothKeys(t *testing.T) {
	s, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"schema_version":"exitward.policy.v1","key_id":"` + s.KeyID() + `"}`)
	ds, err := s.SignDual(payload, protocol.MLDSA65ContextPolicyRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Trust().VerifySignatures(payload, s.KeyID(), ds.SignatureEd25519, ds.MLDSA65KeyID, ds.SignatureMLDSA65, protocol.MLDSA65ContextPolicyRevision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Trust().VerifySignatures(payload, s.KeyID(), ds.SignatureEd25519, ds.MLDSA65KeyID, ds.SignatureMLDSA65, protocol.MLDSA65ContextAgentPolicy); err == nil {
		t.Fatal("revision signature verified under the agent-policy context")
	}
}

func TestGenerateKeyFileForRotation(t *testing.T) {
	dir := t.TempDir()
	for _, alg := range []string{AlgorithmEd25519, AlgorithmMLDSA65} {
		p := filepath.Join(dir, alg+".pem")
		k, err := GenerateKeyFile(p, alg)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s key file: %v %v", alg, fi, err)
		}
		if _, err := GenerateKeyFile(p, alg); !errors.Is(err, os.ErrExist) {
			t.Fatalf("%s: overwrote existing key: %v", alg, err)
		}
		// The server loads the generated file, and verifiers accept its public forms.
		cfg := config.PolicyConfig{SigningKeyPath: filepath.Join(dir, "ed-"+alg), MLDSA65SigningKeyPath: filepath.Join(dir, "ml-"+alg)}
		if alg == AlgorithmEd25519 {
			cfg.SigningKeyPath = p
		} else {
			cfg.MLDSA65SigningKeyPath = p
		}
		s, err := LoadOrCreateSigner(cfg, dir)
		if err != nil {
			t.Fatal(err)
		}
		pubFile := filepath.Join(dir, alg+".pub.pem")
		_ = os.WriteFile(pubFile, k.PublicKeyPEM, 0o644)
		ps := config.PolicySyncConfig{PublicKey: s.PublicKeyBase64()}
		if alg == AlgorithmEd25519 {
			ps.PublicKey, ps.PublicKeyFile = "", pubFile
			if k.KeyID != s.KeyID() {
				t.Fatal("keygen key id differs from server key id")
			}
		} else {
			// Both public forms name the same key; pinning both at once is a
			// duplicate (config error), so check each form on its own.
			ps.MLDSA65PublicKeys = []string{k.PublicKeyB64}
			ps.SignatureMode = "ed25519+mldsa65"
			if tr, err := ps.ParseTrust(); err != nil || tr.MLDSA65KeyIDs()[0] != k.KeyID {
				t.Fatalf("base64 public form: %v", err)
			}
			ps.MLDSA65PublicKeys = nil
			ps.MLDSA65PublicKeyFiles = []string{pubFile}
			if k.KeyID != s.MLDSA65KeyID() {
				t.Fatal("keygen key id differs from server key id")
			}
		}
		tr, err := ps.ParseTrust()
		if err != nil {
			t.Fatal(err)
		}
		if alg == AlgorithmMLDSA65 && (len(tr.MLDSA65KeyIDs()) != 1 || tr.MLDSA65KeyIDs()[0] != k.KeyID) {
			t.Fatalf("pinned ids %v", tr.MLDSA65KeyIDs())
		}
	}
	if _, err := GenerateKeyFile(filepath.Join(dir, "x.pem"), "rsa"); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
}
