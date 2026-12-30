package config

import (
	"errors"
	"path/filepath"
	"strings"
)

// AgentExportConfig holds the optional Phase 3D gateway-local exporters.
// Both consume only the verified signed policy bundle and export ONLY
// unconditional global denies; neither is part of the proxy / nft-helper
// atomic generation commit.
type AgentExportConfig struct {
	SuricataDataset SuricataDatasetExportConfig `yaml:"suricata_dataset"`
	DNSRPZ          DNSRPZExportConfig          `yaml:"dns_rpz"`
}

// SuricataDatasetExportConfig writes Suricata dataset files for global
// denies under Dir (versioned sub-directories, an atomic "current" link
// and manifest.json). Disabled by default.
type SuricataDatasetExportConfig struct {
	Enabled bool   `yaml:"enabled"`
	Dir     string `yaml:"dir"`
	// IntervalSec is how often the exporter re-checks the current bundle
	// (default 30).
	IntervalSec int `yaml:"interval_sec"`
	// ReloadSocket, when set, is Suricata's unix-command socket: the
	// exporter sends "reload-rules" there after each swap (pure Go, no
	// suricatasc subprocess). Empty: no reload is requested.
	ReloadSocket     string `yaml:"reload_socket"`
	ReloadTimeoutSec int    `yaml:"reload_timeout_sec"`
}

// DNSRPZExportConfig writes an RPZ zone file for global domain denies.
// Disabled by default.
type DNSRPZExportConfig struct {
	Enabled bool `yaml:"enabled"`
	// Path is the zone file the resolver loads.
	Path string `yaml:"path"`
	// StatePath persists the monotonic SOA serial and applied digest
	// (default <path>.state.json).
	StatePath string `yaml:"state_path"`
	// Zone is the RPZ zone origin (default "rpz.exitward.").
	Zone string `yaml:"zone"`
	// TTL for SOA minimum / records (default 60).
	TTL         int `yaml:"ttl"`
	IntervalSec int `yaml:"interval_sec"`
}

func (c *AgentExportConfig) ApplyDefaults() {
	if c.SuricataDataset.IntervalSec == 0 {
		c.SuricataDataset.IntervalSec = 30
	}
	if c.SuricataDataset.ReloadTimeoutSec == 0 {
		c.SuricataDataset.ReloadTimeoutSec = 60
	}
	if c.DNSRPZ.IntervalSec == 0 {
		c.DNSRPZ.IntervalSec = 30
	}
	if strings.TrimSpace(c.DNSRPZ.Zone) == "" {
		c.DNSRPZ.Zone = "rpz.exitward."
	}
	if c.DNSRPZ.TTL == 0 {
		c.DNSRPZ.TTL = 60
	}
	if c.DNSRPZ.StatePath == "" && c.DNSRPZ.Path != "" {
		c.DNSRPZ.StatePath = c.DNSRPZ.Path + ".state.json"
	}
}

func (c AgentExportConfig) Validate(policySyncEnabled bool) error {
	if c.SuricataDataset.Enabled {
		if !policySyncEnabled {
			return errors.New("export.suricata_dataset.enabled requires policy_sync.enabled")
		}
		if !filepath.IsAbs(c.SuricataDataset.Dir) {
			return errors.New("export.suricata_dataset.dir must be an absolute path")
		}
		if c.SuricataDataset.IntervalSec < 1 || c.SuricataDataset.IntervalSec > 3600 {
			return errors.New("export.suricata_dataset.interval_sec must be in 1..3600")
		}
		if c.SuricataDataset.ReloadSocket != "" && !filepath.IsAbs(c.SuricataDataset.ReloadSocket) {
			return errors.New("export.suricata_dataset.reload_socket must be an absolute path")
		}
		if c.SuricataDataset.ReloadTimeoutSec < 1 || c.SuricataDataset.ReloadTimeoutSec > 600 {
			return errors.New("export.suricata_dataset.reload_timeout_sec must be in 1..600")
		}
	}
	if c.DNSRPZ.Enabled {
		if !policySyncEnabled {
			return errors.New("export.dns_rpz.enabled requires policy_sync.enabled")
		}
		if !filepath.IsAbs(c.DNSRPZ.Path) || !filepath.IsAbs(c.DNSRPZ.StatePath) {
			return errors.New("export.dns_rpz.path and state_path must be absolute paths")
		}
		if c.DNSRPZ.StatePath == c.DNSRPZ.Path {
			return errors.New("export.dns_rpz.state_path must differ from path")
		}
		z := strings.TrimSpace(c.DNSRPZ.Zone)
		if !strings.HasSuffix(z, ".") || len(z) < 2 || strings.ContainsAny(z, " \t;()\"\\") {
			return errors.New("export.dns_rpz.zone must be an absolute domain name ending in '.'")
		}
		if c.DNSRPZ.TTL < 1 || c.DNSRPZ.TTL > 86400 {
			return errors.New("export.dns_rpz.ttl must be in 1..86400")
		}
		if c.DNSRPZ.IntervalSec < 1 || c.DNSRPZ.IntervalSec > 3600 {
			return errors.New("export.dns_rpz.interval_sec must be in 1..3600")
		}
	}
	return nil
}
