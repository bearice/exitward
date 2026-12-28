package policy

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearice/exitward/internal/config"
)

func TestLoadOrCreateSignerPersistsKey(t *testing.T) {
	dir := t.TempDir()
	s1, err := LoadOrCreateSigner(config.PolicyConfig{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, signingKeyFile)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("key file not created: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", fi.Mode().Perm())
	}
	s2, err := LoadOrCreateSigner(config.PolicyConfig{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if s1.KeyID() != s2.KeyID() {
		t.Fatalf("reloaded key differs: %s vs %s", s1.KeyID(), s2.KeyID())
	}
	payload := []byte(`{"schema_version":"exitward.policy.v1"}`)
	sum, sig := s1.Sign(payload)
	if sum == "" || sig == "" {
		t.Fatal("empty signature")
	}
}

func TestLoadSignerFromEnvSeed(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	t.Setenv("EXITWARD_TEST_POLICY_KEY", hex.EncodeToString(seed))
	s, err := LoadOrCreateSigner(config.PolicyConfig{SigningKeyEnv: "EXITWARD_TEST_POLICY_KEY"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if !want.Equal(s.PublicKey()) {
		t.Fatal("env seed did not produce expected key")
	}
	t.Setenv("EXITWARD_TEST_POLICY_KEY", "not-a-key")
	if _, err := LoadOrCreateSigner(config.PolicyConfig{SigningKeyEnv: "EXITWARD_TEST_POLICY_KEY"}, t.TempDir()); err == nil {
		t.Fatal("malformed env key accepted")
	}
}

func TestRequestDigestIgnoresTransportMetadata(t *testing.T) {
	a := Request{Operation: OpGrantTemp, NetworkID: "n", Rule: &RuleSpec{Pattern: "a.example.org"}}
	b := a
	b.IdempotencyKey, b.ConfirmationToken, b.RequestID = "k", "t", "r"
	if a.Digest() != b.Digest() {
		t.Fatal("digest must exclude transport metadata")
	}
	c := a
	c.Rule = &RuleSpec{Pattern: "b.example.org"}
	if a.Digest() == c.Digest() {
		t.Fatal("digest must cover rule content")
	}
}
