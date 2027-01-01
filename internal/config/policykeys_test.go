package config

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/bearice/exitward/internal/protocol"
)

func TestPolicySyncTrustDefaultsToEd25519(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var cfg AgentConfig
	if err := yaml.Unmarshal([]byte("policy_sync:\n  enabled: true\n  public_key: "+base64.StdEncoding.EncodeToString(pub)+"\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	tr, err := cfg.PolicySync.ParseTrust()
	if err != nil || tr.Mode() != protocol.SignatureModeEd25519 || len(tr.Ed25519KeyIDs()) != 1 || len(tr.MLDSA65KeyIDs()) != 0 {
		t.Fatalf("v0.14.0 config: %v %+v", err, tr)
	}
}

func TestPolicySyncTrustRotationAndMLDSAFormats(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	pub3, _, _ := ed25519.GenerateKey(rand.Reader)
	k1, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	k2, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	dir := t.TempDir()
	der, _ := x509.MarshalPKIXPublicKey(k2.PublicKey())
	mlPEM := filepath.Join(dir, "ml.pem")
	_ = os.WriteFile(mlPEM, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644)
	edDER, _ := x509.MarshalPKIXPublicKey(pub3)
	edPEM := filepath.Join(dir, "ed.pem")
	_ = os.WriteFile(edPEM, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}), 0o644)
	body := "policy_sync:\n  enabled: true\n  public_key: " + base64.StdEncoding.EncodeToString(pub) +
		"\n  additional_public_keys: [\"" + hex.EncodeToString(pub2) + "\"]" +
		"\n  additional_public_key_files: [\"" + edPEM + "\"]" +
		"\n  mldsa65_public_keys: [\"" + base64.StdEncoding.EncodeToString(k1.PublicKey().Bytes()) + "\"]" +
		"\n  mldsa65_public_key_files: [\"" + mlPEM + "\"]" +
		"\n  signature_mode: ed25519+mldsa65\n"
	var cfg AgentConfig
	if err := yaml.Unmarshal([]byte(body), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ApplyDefaults()
	if err := cfg.PolicySync.Validate(); err != nil {
		t.Fatal(err)
	}
	tr, _ := cfg.PolicySync.ParseTrust()
	if !tr.RequiresMLDSA65() || len(tr.Ed25519KeyIDs()) != 3 || len(tr.MLDSA65KeyIDs()) != 2 ||
		tr.MLDSA65KeyIDs()[0] != protocol.MLDSA65KeyID(k1.PublicKey()) || tr.MLDSA65KeyIDs()[1] != protocol.MLDSA65KeyID(k2.PublicKey()) {
		t.Fatalf("trust: %+v", tr)
	}
	bad := map[string]func(*PolicySyncConfig){
		"dual without ml key": func(c *PolicySyncConfig) { c.MLDSA65PublicKeys, c.MLDSA65PublicKeyFiles = nil, nil },
		"unknown mode":        func(c *PolicySyncConfig) { c.SignatureMode = "mldsa65-only" },
		"short ml key": func(c *PolicySyncConfig) {
			c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}
		},
		"ed key as ml file":   func(c *PolicySyncConfig) { c.MLDSA65PublicKeyFiles = []string{edPEM} },
		"missing ml file":     func(c *PolicySyncConfig) { c.MLDSA65PublicKeyFiles = []string{filepath.Join(dir, "nope")} },
		"bad extra ed key":    func(c *PolicySyncConfig) { c.AdditionalPublicKeys = []string{"zz"} },
		"ml file as ed extra": func(c *PolicySyncConfig) { c.AdditionalPublicKeyFiles = []string{mlPEM} },
		"duplicate ed key": func(c *PolicySyncConfig) {
			c.AdditionalPublicKeys = append(c.AdditionalPublicKeys, base64.StdEncoding.EncodeToString(pub))
		},
		"duplicate ml key (inline and file)": func(c *PolicySyncConfig) {
			c.MLDSA65PublicKeys = append(c.MLDSA65PublicKeys, base64.StdEncoding.EncodeToString(k2.PublicKey().Bytes()))
		},
	}
	for name, mut := range bad {
		c := cfg.PolicySync
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
