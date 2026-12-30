package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPolicySyncPinAndDefaults(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	raw := base64.StdEncoding.EncodeToString(pub)
	var cfg AgentConfig
	if err := yaml.Unmarshal([]byte("policy_sync:\n  enabled: true\n  public_key: "+raw+"\n  max_clock_skew_sec: 0\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ApplyDefaults()
	if cfg.PolicySync.MaxClockSkewSec != 0 || cfg.PolicySync.SyncIntervalSec != 30 || cfg.PolicySync.CachePath != filepath.Join(cfg.Spool.Dir, "policy-cache.json") {
		t.Fatalf("defaults: %+v", cfg.PolicySync)
	}
	if err := cfg.PolicySync.Validate(); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.PolicySync.PublicKey = ""
	cfg.PolicySync.PublicKeyFile = path
	if got, err := cfg.PolicySync.ParsePublicKey(); err != nil || string(got) != string(pub) {
		t.Fatalf("PEM pin: %v", err)
	}
	cfg.PolicySync.PublicKey = raw
	if err := cfg.PolicySync.Validate(); err == nil {
		t.Fatal("accepted two pins")
	}
	cfg.PolicySync.PublicKey = "bad"
	cfg.PolicySync.PublicKeyFile = ""
	if err := cfg.PolicySync.Validate(); err == nil {
		t.Fatal("accepted invalid pin")
	}
}
