package config

import (
	"crypto/ed25519"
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
)

type PolicySyncConfig struct {
	Enabled         bool   `yaml:"enabled"`
	PublicKey       string `yaml:"public_key"`
	PublicKeyFile   string `yaml:"public_key_file"`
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
	_, err := c.ParsePublicKey()
	return err
}
