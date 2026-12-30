package config

import (
	"errors"
	"path/filepath"
	"strings"
)

const DefaultNFTHelperSocket = "/run/exitward/nft-helper.sock"

// EnforcementConfig connects exitward-agent to exitward-nft-helper. When
// enabled (with policy_sync), every newly verified signed policy envelope is
// pushed to the helper via two-phase stage -> commit.
type EnforcementConfig struct {
	Enabled      bool   `yaml:"enabled"`
	HelperSocket string `yaml:"helper_socket"`
	TimeoutSec   int    `yaml:"timeout_sec"`
}

func (c *EnforcementConfig) ApplyDefaults() {
	if strings.TrimSpace(c.HelperSocket) == "" {
		c.HelperSocket = DefaultNFTHelperSocket
	}
	if c.TimeoutSec == 0 {
		c.TimeoutSec = 10
	}
}

func (c EnforcementConfig) Validate(policySyncEnabled bool) error {
	if !c.Enabled {
		return nil
	}
	if !policySyncEnabled {
		return errors.New("enforcement.enabled requires policy_sync.enabled")
	}
	if !filepath.IsAbs(c.HelperSocket) {
		return errors.New("enforcement.helper_socket must be an absolute path")
	}
	if c.TimeoutSec < 1 || c.TimeoutSec > 120 {
		return errors.New("enforcement.timeout_sec must be in 1..120")
	}
	return nil
}
