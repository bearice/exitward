package config

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"strings"

	"github.com/bearice/exitward/internal/protocol"
)

type PolicySyncConfig struct {
	Enabled       bool   `yaml:"enabled"`
	PublicKey     string `yaml:"public_key"`
	PublicKeyFile string `yaml:"public_key_file"`
	// PolicyKeys pins additional trusted keys (rotation) and selects the
	// signature mode. Shared verbatim with exitward-nft-helper.
	PolicyKeys      `yaml:",inline"`
	CachePath       string `yaml:"cache_path"`
	SyncIntervalSec int    `yaml:"sync_interval_sec"`
	MaxClockSkewSec int    `yaml:"max_clock_skew_sec"`
	maxClockSkewSet bool
}

func (c *PolicySyncConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain PolicySyncConfig
	var v plain
	if err := node.Decode(&v); err != nil {
		return err
	}
	*c = PolicySyncConfig(v)
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "max_clock_skew_sec" {
			c.maxClockSkewSet = true
		}
	}
	return nil
}

// ParsePublicKey parses the primary pinned Ed25519 key (public_key or
// public_key_file). Verifiers use ParseTrust, which adds the rotation keys and
// the signature mode.
func (c PolicySyncConfig) ParsePublicKey() (ed25519.PublicKey, error) {
	if strings.TrimSpace(c.PublicKey) == "" && strings.TrimSpace(c.PublicKeyFile) == "" {
		return nil, errors.New("policy_sync requires one pinned public key")
	}
	if strings.TrimSpace(c.PublicKey) != "" && strings.TrimSpace(c.PublicKeyFile) != "" {
		return nil, errors.New("policy_sync.public_key and public_key_file are mutually exclusive")
	}
	raw := strings.TrimSpace(c.PublicKey)
	if c.PublicKeyFile != "" {
		b, err := os.ReadFile(c.PublicKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read policy_sync.public_key_file: %w", err)
		}
		if block, _ := pem.Decode(b); block != nil {
			key, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			pub, ok := key.(ed25519.PublicKey)
			if !ok {
				return nil, errors.New("policy_sync public key must be Ed25519")
			}
			return pub, nil
		}
		raw = strings.TrimSpace(string(b))
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		b, err = base64.StdEncoding.DecodeString(raw)
	}
	if err != nil {
		return nil, errors.New("policy_sync public key must be hex or base64")
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("policy_sync public key must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}
func (c *PolicySyncConfig) ApplyDefaults(spoolDir string) {
	if c.CachePath == "" {
		c.CachePath = filepath.Join(spoolDir, "policy-cache.json")
	}
	if c.SyncIntervalSec == 0 {
		c.SyncIntervalSec = 30
	}
	if c.MaxClockSkewSec == 0 && !c.maxClockSkewSet {
		c.MaxClockSkewSec = 300
	}
}
func (c PolicySyncConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if c.SyncIntervalSec < 5 {
		return errors.New("policy_sync.sync_interval_sec must be >= 5")
	}
	if c.MaxClockSkewSec < 0 {
		return errors.New("policy_sync.max_clock_skew_sec must be >= 0")
	}
	_, err := c.ParseTrust()
	return err
}

// ParseTrust builds the verifier trust set: the primary Ed25519 key plus any
// additional pinned keys, and the configured signature mode.
func (c PolicySyncConfig) ParseTrust() (*protocol.PolicyTrust, error) {
	primary, err := c.ParsePublicKey()
	if err != nil {
		return nil, err
	}
	return c.PolicyKeys.Trust(primary)
}

// PolicyKeys holds the rotation and post-quantum settings shared by the agent
// policy_sync block and exitward-nft-helper. Every field is optional; the
// zero value is exactly the v0.14.0 behaviour (one Ed25519 key).
type PolicyKeys struct {
	// AdditionalPublicKeys / AdditionalPublicKeyFiles pin more Ed25519 keys
	// next to public_key, so the server key can be rotated without an outage.
	AdditionalPublicKeys     []string `yaml:"additional_public_keys"`
	AdditionalPublicKeyFiles []string `yaml:"additional_public_key_files"`
	// MLDSA65PublicKeys (raw 1952-byte key, hex or base64) and
	// MLDSA65PublicKeyFiles (PKIX "PUBLIC KEY" PEM, or the raw key as text)
	// pin ML-DSA-65 keys. More than one may be pinned during rotation.
	MLDSA65PublicKeys     []string `yaml:"mldsa65_public_keys"`
	MLDSA65PublicKeyFiles []string `yaml:"mldsa65_public_key_files"`
	// SignatureMode is "ed25519" (default) or "ed25519+mldsa65" (both
	// signatures required).
	SignatureMode string `yaml:"signature_mode"`
}

// Trust combines primary with the additional keys into a trust set.
func (k PolicyKeys) Trust(primary ed25519.PublicKey) (*protocol.PolicyTrust, error) {
	mode, err := protocol.ParseSignatureMode(k.SignatureMode)
	if err != nil {
		return nil, err
	}
	ed := []ed25519.PublicKey{primary}
	for i, raw := range k.AdditionalPublicKeys {
		pub, err := parseEd25519Text(raw)
		if err != nil {
			return nil, fmt.Errorf("additional_public_keys[%d]: %w", i, err)
		}
		ed = append(ed, pub)
	}
	for _, path := range k.AdditionalPublicKeyFiles {
		pub, err := readEd25519File(path)
		if err != nil {
			return nil, fmt.Errorf("additional_public_key_files %s: %w", path, err)
		}
		ed = append(ed, pub)
	}
	var ml []*mldsa.PublicKey
	for i, raw := range k.MLDSA65PublicKeys {
		pub, err := parseMLDSA65Text(raw)
		if err != nil {
			return nil, fmt.Errorf("mldsa65_public_keys[%d]: %w", i, err)
		}
		ml = append(ml, pub)
	}
	for _, path := range k.MLDSA65PublicKeyFiles {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read mldsa65_public_key_files %s: %w", path, err)
		}
		pub, err := parseMLDSA65Bytes(b)
		if err != nil {
			return nil, fmt.Errorf("mldsa65_public_key_files %s: %w", path, err)
		}
		ml = append(ml, pub)
	}
	return protocol.NewPolicyTrust(mode, ed, ml)
}

func decodeKeyText(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if b, err := hex.DecodeString(raw); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil {
		return b, nil
	}
	return nil, errors.New("public key must be hex or base64")
}

func parseEd25519Text(raw string) (ed25519.PublicKey, error) {
	b, err := decodeKeyText(raw)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 public key must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

func readEd25519File(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(b); block != nil {
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("public key must be Ed25519")
		}
		return pub, nil
	}
	return parseEd25519Text(string(b))
}

func parseMLDSA65Text(raw string) (*mldsa.PublicKey, error) {
	b, err := decodeKeyText(raw)
	if err != nil {
		return nil, err
	}
	if len(b) != mldsa.MLDSA65PublicKeySize {
		return nil, fmt.Errorf("ml-dsa-65 public key must be %d bytes", mldsa.MLDSA65PublicKeySize)
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), b)
}

// parseMLDSA65Bytes accepts a PKIX "PUBLIC KEY" PEM (as written by
// exitward-cli policy-keygen or OpenSSL 3.5) or the raw key as hex/base64 text.
func parseMLDSA65Bytes(b []byte) (*mldsa.PublicKey, error) {
	if block, _ := pem.Decode(b); block != nil {
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := key.(*mldsa.PublicKey)
		if !ok || pub.Parameters() != mldsa.MLDSA65() {
			return nil, errors.New("public key must be ML-DSA-65")
		}
		return pub, nil
	}
	return parseMLDSA65Text(string(b))
}
