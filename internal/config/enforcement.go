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

	// EvictOnPolicyChange (Phase 3D, default false) actively cuts
	// established flows a newly applied generation (or an expired
	// temporary grant) no longer allows: tracked conntrack egress tuples
	// are deleted with IPCTNL_MSG_CT_DELETE (requires conntrack.enabled and
	// CAP_NET_ADMIN) and matching proxy connections are closed.
	EvictOnPolicyChange bool `yaml:"evict_on_policy_change"`
	// EvictMaxPerRun bounds conntrack deletions per reconcile (default 256).
	EvictMaxPerRun int `yaml:"evict_max_per_run"`
	// EvictMaxTrackedFlows bounds the active egress flow table (default 65536).
	EvictMaxTrackedFlows int `yaml:"evict_max_tracked_flows"`
	// DNSAllowSync (Phase 4, default false) relays observed DNS A/AAAA
	// answers of enforce_whitelist hosts (Suricata EVE DNS and dnstap) to
	// the helper's POST /v1/dns-allow, which re-verifies them against its
	// own signed bundle and feeds the dynamic FQDN allow sets (helper
	// dns_allow.enabled). The tap is a bounded non-blocking queue: it never
	// slows ingest or the spool.
	DNSAllowSync bool `yaml:"dns_allow_sync"`
}

func (c *EnforcementConfig) ApplyDefaults() {
	if strings.TrimSpace(c.HelperSocket) == "" {
		c.HelperSocket = DefaultNFTHelperSocket
	}
	if c.TimeoutSec == 0 {
		c.TimeoutSec = 10
	}
	if c.EvictMaxPerRun == 0 {
		c.EvictMaxPerRun = 256
	}
	if c.EvictMaxTrackedFlows == 0 {
		c.EvictMaxTrackedFlows = 65536
	}
}

func (c EnforcementConfig) Validate(policySyncEnabled bool) error {
	if !c.Enabled {
		if c.EvictOnPolicyChange {
			return errors.New("enforcement.evict_on_policy_change requires enforcement.enabled")
		}
		if c.DNSAllowSync {
			return errors.New("enforcement.dns_allow_sync requires enforcement.enabled")
		}
		return nil
	}
	if !policySyncEnabled {
		return errors.New("enforcement.enabled requires policy_sync.enabled")
	}
	if c.EvictMaxPerRun < 1 || c.EvictMaxPerRun > 65536 {
		return errors.New("enforcement.evict_max_per_run must be in 1..65536")
	}
	if c.EvictMaxTrackedFlows < 1 || c.EvictMaxTrackedFlows > 1<<22 {
		return errors.New("enforcement.evict_max_tracked_flows must be in 1..4194304")
	}
	if !filepath.IsAbs(c.HelperSocket) {
		return errors.New("enforcement.helper_socket must be an absolute path")
	}
	if c.TimeoutSec < 1 || c.TimeoutSec > 120 {
		return errors.New("enforcement.timeout_sec must be in 1..120")
	}
	return nil
}
