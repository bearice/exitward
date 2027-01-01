package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // notifications.digest.timezone must resolve without host zoneinfo

	"gopkg.in/yaml.v3"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/hostctx"
)

type ServerConfig struct {
	ListenAddr     string              `yaml:"listen_addr"`
	TLS            ServerTLSConfig     `yaml:"tls"`
	TrustedOrigins []string            `yaml:"trusted_origins"`
	Database       DatabaseConfig      `yaml:"database"`
	Limits         LimitsConfig        `yaml:"limits"`
	Networks       []NetworkConfig     `yaml:"networks"`
	StaticHosts    []StaticHostConfig  `yaml:"static_hosts"`
	Agents         []AgentCredConfig   `yaml:"agents"`
	APITokens      []APITokenConfig    `yaml:"api_tokens"`
	Notifications  NotificationsConfig `yaml:"notifications"`
	LLM            LLMConfig           `yaml:"llm"`
	Triage         TriageConfig        `yaml:"triage"`
	Policy         PolicyConfig        `yaml:"policy"`
	Enrichment     EnrichmentConfig    `yaml:"enrichment"`
	Export         ExportConfig        `yaml:"export"`
	CrowdSecLAPI   CrowdSecLAPIConfig  `yaml:"crowdsec_lapi"`
	Kubernetes     KubernetesConfig    `yaml:"kubernetes"`

	// UnknownKeys are config keys outside notifications and triage that no
	// field reads (set by LoadServerConfig; logged as warnings at startup).
	// Unknown keys under notifications or triage fail the load instead.
	UnknownKeys []UnknownKey `yaml:"-"`
}

// CrowdSecLAPIConfig enables the read-only CrowdSec LAPI decision poller.
// Decisions only raise ti_hit reviews; they never write egress policy.
type CrowdSecLAPIConfig struct {
	Enabled          bool   `yaml:"enabled"`
	NetworkID        string `yaml:"network_id"`      // network the decisions apply to
	SourceInstance   string `yaml:"source_instance"` // stable id of this LAPI (default "crowdsec-lapi")
	URL              string `yaml:"url"`             // LAPI base URL, e.g. http://127.0.0.1:8080
	APIKey           string `yaml:"api_key"`         // bouncer API key (prefer api_key_env)
	APIKeyEnv        string `yaml:"api_key_env"`
	PollIntervalSec  int    `yaml:"poll_interval_sec"`  // default 60
	TimeoutSec       int    `yaml:"timeout_sec"`        // per-request timeout (default 30)
	MaxResponseBytes int64  `yaml:"max_response_bytes"` // default 64 MiB
	// ResyncIntervalSec forces a periodic startup=true full reconciliation
	// to bound silent drift of the incremental stream (default 3600; the
	// next poll after any failed/ambiguous poll is always a full resync).
	ResyncIntervalSec int `yaml:"resync_interval_sec"`
}

// WithDefaults returns a copy with zero values replaced by poller defaults.
func (c CrowdSecLAPIConfig) WithDefaults() CrowdSecLAPIConfig {
	if strings.TrimSpace(c.SourceInstance) == "" {
		c.SourceInstance = "crowdsec-lapi"
	}
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = 60
	}
	if c.TimeoutSec <= 0 {
		c.TimeoutSec = 30
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = 64 << 20
	}
	if c.ResyncIntervalSec <= 0 {
		c.ResyncIntervalSec = 3600
	}
	return c
}

// PolicyConfig controls transactional policy writes, Ed25519 + ML-DSA-65 revision signing,
// temporary-grant bounds, protected-host confirmations, and the expiry reaper.
type PolicyConfig struct {
	SigningKeyPath string `yaml:"signing_key_path"` // PEM PKCS#8 Ed25519 key; generated (0600) if missing
	SigningKeyEnv  string `yaml:"signing_key_env"`  // env var holding base64/hex 32-byte seed (takes precedence)
	// ML-DSA-65 key, loaded exactly like the Ed25519 key: env var (base64/hex
	// 32-byte seed) first, then PEM PKCS#8 path, else
	// <data_dir>/policy_signing_mldsa65.pem generated (0600) if missing.
	MLDSA65SigningKeyPath string `yaml:"mldsa65_signing_key_path"`
	MLDSA65SigningKeyEnv  string `yaml:"mldsa65_signing_key_env"`
	// RotateFromKeyID / MLDSA65RotateFromKeyID acknowledge a deliberate key
	// rotation: set to the currently active key id to let the server start
	// with a different key and retire the old one. Without it, a missing or
	// different key is a startup error (see docs/POLICY_SIGNING.md).
	RotateFromKeyID        string `yaml:"rotate_from_key_id"`
	MLDSA65RotateFromKeyID string `yaml:"mldsa65_rotate_from_key_id"`
	DataDir                string `yaml:"data_dir"`               // fallback location for an auto-generated signing key
	MaxTempTTLSec          int    `yaml:"max_temp_ttl_sec"`       // per-grant TTL ceiling (default 24h)
	MaxRenewalWindowSec    int    `yaml:"max_renewal_window_sec"` // aggregate renewal lifetime cap per grant key (default 72h)
	ConfirmationTTLSec     int    `yaml:"confirmation_ttl_sec"`   // protected-host confirmation token lifetime (default 300s)
	RevisionValiditySec    int    `yaml:"revision_validity_sec"`  // signed revision valid_until horizon (default 24h)
	ReaperIntervalSec      int    `yaml:"reaper_interval_sec"`    // expiry reaper tick (default 30s)
}

// EnrichmentConfig controls the SSRF-hardened RDAP enricher.
type EnrichmentConfig struct {
	Enabled          bool   `yaml:"enabled"`
	RDAPBootstrapURL string `yaml:"rdap_bootstrap_url"` // IANA RDAP DNS bootstrap registry
	RDAPBaseURL      string `yaml:"rdap_base_url"`      // optional fixed RDAP base (skips bootstrap)
	TimeoutSec       int    `yaml:"timeout_sec"`
	MaxResponseBytes int64  `yaml:"max_response_bytes"`
	Workers          int    `yaml:"workers"`
	QueueSize        int    `yaml:"queue_size"`
	FreshTTLSec      int    `yaml:"fresh_ttl_sec"`
	NegativeTTLSec   int    `yaml:"negative_ttl_sec"`
	ForceCooldownSec int    `yaml:"force_cooldown_sec"`
	NRDDays          int    `yaml:"nrd_days"` // domains younger than this raise newly_registered_domain

	// IP RDAP (ASN / org) lookups for raw_ip targets.
	RDAPIPv4BootstrapURL string `yaml:"rdap_ipv4_bootstrap_url"` // IANA RDAP IPv4 bootstrap registry
	RDAPIPv6BootstrapURL string `yaml:"rdap_ipv6_bootstrap_url"` // IANA RDAP IPv6 bootstrap registry
	RDAPIPBaseURL        string `yaml:"rdap_ip_base_url"`        // optional fixed RDAP base for IP lookups (skips bootstrap)

	// Optional read-only threat-intel indicator files (one domain, IP or CIDR
	// per line, '#' comments). Disabled when empty.
	TIFeeds        []string `yaml:"ti_feeds"`
	TIMaxFileBytes int64    `yaml:"ti_max_file_bytes"` // per-file cap (default 16 MiB)
	TIReloadSec    int      `yaml:"ti_reload_sec"`     // stat-poll interval (default 60s)

	// UnsafeAllowPrivateTargets disables the SSRF private-address dial guard.
	// It is intentionally not settable from YAML and exists only for tests that
	// point the enricher at a loopback mock server.
	UnsafeAllowPrivateTargets bool `yaml:"-"`
}

type ExportConfig struct {
	CrowdSec CrowdSecExportConfig `yaml:"crowdsec"`
}

// CrowdSecExportConfig controls the optional loop-proofed JSONL anomaly export.
type CrowdSecExportConfig struct {
	Enabled  bool     `yaml:"enabled"`
	Path     string   `yaml:"path"`
	MaxBytes int64    `yaml:"max_bytes"` // rotate to <path>.1 when exceeded (default 64 MiB)
	Reasons  []string `yaml:"reasons"`   // exported trigger reasons (default raw_ip, beacon_suspected, no_sni, sni_is_ip)
}

type TriageConfig struct {
	IgnoreAlertSIDs          []int            `yaml:"ignore_alert_sids"`
	SuppressZeroReplyRawIP   bool             `yaml:"suppress_zero_reply_raw_ip"`
	SuppressQUICNoSNI        bool             `yaml:"suppress_quic_no_sni"`         // QUIC Retry/0-RTT/resumption packets lack ClientHello SNI
	ReviewFirstSeenInObserve bool             `yaml:"review_first_seen_in_observe"` // default false: observe hosts never raise first_seen
	RawIPLowRiskPorts        []PortRule       `yaml:"raw_ip_low_risk_ports"`
	ExemptFlows              []FlowExemptRule `yaml:"exempt_flows"`
	Beacon                   BeaconConfig     `yaml:"beacon"`

	// DNSStaleAttributionSec is how far back an expired DNS answer of the
	// same host for a raw-IP flow's destination is looked up (nil defaults
	// to DefaultDNSStaleAttributionSec; 0 disables it). The name is only a
	// hint: the flow stays a raw_ip observation everywhere (target,
	// baseline, suppressions, exemptions, allow rules); the name is shown in
	// the review evidence and the alert, and it lowers raw_ip from high to
	// medium only on an unprotected workstation or mobile host that already
	// has a baseline for that name on the same protocol and port and sent
	// less than RawIPDemoteMaxBytesOut. It never lowers server, infra, iot,
	// container or protected findings, nor IDS, TI, beacon or policy ones.
	DNSStaleAttributionSec *int `yaml:"dns_stale_attribution_sec"`
	// RawIPDemoteRoles lists host roles whose raw-IP-only findings (raw_ip,
	// sni_is_ip, no_sni) are scored medium instead of high: phones and
	// laptops reach many addresses from app-level DNS (HTTPDNS, iCloud
	// Private Relay) that the gateway never sees. Protected hosts and
	// uploads of at least RawIPDemoteMaxBytesOut stay high; IDS, TI, beacon
	// and policy findings are never demoted. nil defaults to
	// DefaultRawIPDemoteRoles; an empty list disables demotion.
	RawIPDemoteRoles *[]string `yaml:"raw_ip_demote_roles"`
	// RawIPDemoteMaxBytesOut is the outbound byte count (per flow) at which a
	// raw_ip flow from a demoted role is scored high again. 0 defaults to
	// DefaultRawIPDemoteMaxBytesOut.
	RawIPDemoteMaxBytesOut int64 `yaml:"raw_ip_demote_max_bytes_out"`
	// RawIPDemotePorts limits demotion per role to ordinary destination
	// ports ("tcp/443", "udp/*"; a wildcard never covers port 53 or 853).
	// A raw-IP flow to any other port (a reverse
	// shell on tcp/4444, C2 on 8443) stays high. Roles not listed use
	// DefaultRawIPDemotePorts["workstation"]; a role listed with an empty
	// list is never demoted. nil uses DefaultRawIPDemotePorts.
	RawIPDemotePorts map[string][]string `yaml:"raw_ip_demote_ports"`

	// IDSNonCriticalSIDs lists exact IDS SIDs whose critical signals score
	// high instead, optionally only on some host roles. It is meant for
	// policy-style rules that a ruleset marks critical although they name
	// ordinary software (an OS connectivity check, apt over HTTP, a push
	// service, a browser version): each entry should be justified by data.
	// There is no category-wide cap: a category such as "Potential
	// Corporate Privacy Violation" also carries exfiltration (rclone, large
	// TLS uploads), PowerShell stagers, remote-access tools and tunnels.
	// Protected hosts always keep the reported severity. Empty (default)
	// keeps every IDS severity as reported.
	IDSNonCriticalSIDs []IDSSIDRule `yaml:"ids_noncritical_sids"`
	// RawIPCriticalRoles lists the host roles whose raw_ip findings score
	// critical (protected hosts always do). nil defaults to
	// DefaultRawIPCriticalRoles; a role left out scores high, so its
	// raw_ip findings go to the daily digest when it is enabled.
	RawIPCriticalRoles *[]string `yaml:"raw_ip_critical_roles"`
	// RawIPHighPorts limits, per role left out of raw_ip_critical_roles,
	// the destination ports ("tcp/443", "udp/*"; a wildcard never covers 53
	// or 853) on which its raw_ip findings score high; raw_ip to any other
	// port stays critical (IoT C2 on telnet/IRC, a miner on a stratum
	// port). A role not listed scores high on every port. nil uses
	// DefaultRawIPHighPorts; an empty map disables this.
	RawIPHighPorts map[string][]string `yaml:"raw_ip_high_ports"`
	// LargeUploadBytes raises a critical large_upload finding when one
	// connection sends at least this many bytes to a destination the host
	// had no baseline for before that connection started, on any host. 0
	// defaults to DefaultLargeUploadBytes; negative disables.
	LargeUploadBytes int64 `yaml:"large_upload_bytes"`
}

// IDSSIDRule is one triage.ids_noncritical_sids entry.
type IDSSIDRule struct {
	SID int `yaml:"sid"`
	// Roles limits the cap to these host roles; empty means every role.
	Roles []string `yaml:"roles"`
	// Note records why the SID is ordinary traffic (documentation only).
	Note string `yaml:"note"`
}

// DefaultRawIPHighPorts: IoT devices reach their vendor clouds on web ports
// (on home-lan every unprotected IoT raw_ip alert in 24 h was on tcp/443,
// udp/80, tcp/80 or udp/443), so raw_ip on any other port stays critical
// even when iot is left out of raw_ip_critical_roles.
var DefaultRawIPHighPorts = map[string][]string{
	"iot": {"tcp/80", "tcp/443", "udp/80", "udp/443"},
}

// DefaultRawIPCriticalRoles are the roles whose raw_ip is critical.
var DefaultRawIPCriticalRoles = []string{"server", "infra", "iot"}

// validHostRoles are the host roles (hosts.role CHECK).
var validHostRoles = []string{"server", "workstation", "mobile", "infra", "iot", "container", "vpn_client", "unknown"}

// DefaultLargeUploadBytes is the large_upload threshold (50 MiB).
const DefaultLargeUploadBytes = 50 << 20

// IDSSIDNonCritical reports whether a critical signal with sid on a host of
// role is capped at high.
func (t TriageConfig) IDSSIDNonCritical(sid int, role string) bool {
	if sid <= 0 {
		return false
	}
	for _, r := range t.IDSNonCriticalSIDs {
		if r.SID == sid && (len(r.Roles) == 0 || slices.Contains(r.Roles, role)) {
			return true
		}
	}
	return false
}

// RawIPCritical reports whether raw_ip findings of role to proto/port
// score critical: every port for a role in raw_ip_critical_roles, otherwise
// ports outside the role's raw_ip_high_ports list.
func (t TriageConfig) RawIPCritical(role, proto string, port int) bool {
	roles := DefaultRawIPCriticalRoles
	if t.RawIPCriticalRoles != nil {
		roles = *t.RawIPCriticalRoles
	}
	if slices.Contains(roles, role) {
		return true
	}
	m := DefaultRawIPHighPorts
	if t.RawIPHighPorts != nil {
		m = t.RawIPHighPorts
	}
	list, ok := m[role]
	if !ok {
		return false
	}
	return !portListMatches(list, proto, port)
}

// LargeUpload returns the large_upload threshold in bytes (0 = off).
func (t TriageConfig) LargeUpload() int64 {
	switch {
	case t.LargeUploadBytes < 0:
		return 0
	case t.LargeUploadBytes == 0:
		return DefaultLargeUploadBytes
	}
	return t.LargeUploadBytes
}

// DefaultRawIPDemotePorts are the ports demotion applies to per role.
// Workstations: web (tcp/80, tcp/443, QUIC udp/443) and IMAPS (tcp/993):
// on home-lan these carried every workstation demotion but one in 24 h.
// Mobiles additionally: Apple push (tcp/5223) and Google FCM (tcp/5228),
// which phones reach by cached address, and every UDP port, because voice,
// video and game traffic (WeChat, FaceTime relays, STUN/RTP) uses random
// high UDP ports to raw IPs all day; the wildcard leaves out udp/53 and
// udp/853 (a DNS tunnel). Uncommon TCP ports on phones (8080,
// 5222, 8883, 53) stay high: about 2 alerts a day on home-lan.
var DefaultRawIPDemotePorts = map[string][]string{
	"workstation": {"tcp/80", "tcp/443", "udp/443", "tcp/993"},
	"mobile":      {"tcp/80", "tcp/443", "udp/443", "tcp/993", "tcp/5223", "tcp/5228", "udp/*"},
}

// RawIPDemotesPort reports whether a raw-IP flow from role to proto/port
// may be demoted (see RawIPDemotePorts).
func (t TriageConfig) RawIPDemotesPort(role, proto string, port int) bool {
	m := DefaultRawIPDemotePorts
	if t.RawIPDemotePorts != nil {
		m = t.RawIPDemotePorts
	}
	list, ok := m[role]
	if !ok {
		list = DefaultRawIPDemotePorts["workstation"]
	}
	return portListMatches(list, proto, port)
}

// portListMatches reports whether proto/port is in list ("tcp/443",
// "udp/*"). A wildcard never covers DNS (53) or DNS over TLS/QUIC (853):
// raw DNS to an outside IP is how a DNS tunnel looks; list them explicitly.
func portListMatches(list []string, proto string, port int) bool {
	proto = strings.ToLower(proto)
	for _, e := range list {
		p, portStr, _ := strings.Cut(strings.ToLower(strings.TrimSpace(e)), "/")
		if p != proto {
			continue
		}
		if portStr == strconv.Itoa(port) {
			return true
		}
		if portStr == "*" && port != 53 && port != 853 {
			return true
		}
	}
	return false
}

func validRawIPDemotePort(e string) bool {
	p, portStr, ok := strings.Cut(strings.ToLower(strings.TrimSpace(e)), "/")
	if !ok || (p != "tcp" && p != "udp") {
		return false
	}
	if portStr == "*" {
		return true
	}
	n, err := strconv.Atoi(portStr)
	return err == nil && n > 0 && n <= 65535
}

// Defaults for the raw-IP noise controls in TriageConfig.
const (
	DefaultDNSStaleAttributionSec = 7200
	DefaultRawIPDemoteMaxBytesOut = 10 << 20
)

// DefaultRawIPDemoteRoles are the roles demoted when raw_ip_demote_roles is unset.
var DefaultRawIPDemoteRoles = []string{"mobile", "workstation"}

// rawIPDemotableRoles are the roles raw_ip_demote_roles accepts. server,
// infra and iot score raw-IP findings critical and are deliberately absent.
var rawIPDemotableRoles = []string{"workstation", "mobile", "container", "vpn_client", "unknown"}

// DNSStaleAttribution returns the resolved stale-DNS attribution window.
func (t TriageConfig) DNSStaleAttribution() time.Duration {
	if t.DNSStaleAttributionSec == nil {
		return DefaultDNSStaleAttributionSec * time.Second
	}
	return time.Duration(max(*t.DNSStaleAttributionSec, 0)) * time.Second
}

// DemotesRawIP reports whether raw-IP-only findings for role are demoted.
func (t TriageConfig) DemotesRawIP(role string) bool {
	roles := DefaultRawIPDemoteRoles
	if t.RawIPDemoteRoles != nil {
		roles = *t.RawIPDemoteRoles
	}
	return slices.Contains(roles, role)
}

// RawIPDemoteUploadBytes returns the resolved raw_ip_demote_max_bytes_out.
func (t TriageConfig) RawIPDemoteUploadBytes() int64 {
	if t.RawIPDemoteMaxBytesOut <= 0 {
		return DefaultRawIPDemoteMaxBytesOut
	}
	return t.RawIPDemoteMaxBytesOut
}

// BeaconConfig tunes the deterministic periodic-beacon / long-tunnel detector.
type BeaconConfig struct {
	Enabled        *bool   `yaml:"enabled"`          // nil defaults to true
	MinSamples     int     `yaml:"min_samples"`      // inter-arrival samples before periodicity scoring (default 8)
	MinIntervalSec int     `yaml:"min_interval_sec"` // ignore sub-interval bursts (default 10)
	MaxCV          float64 `yaml:"max_cv"`           // coefficient-of-variation ceiling for "periodic" (default 0.15)
	ScoreThreshold float64 `yaml:"score_threshold"`  // review threshold (default 0.8)
	LongTunnelSec  int     `yaml:"long_tunnel_sec"`  // raw-IP flow duration treated as tunnel (default 3600)
}

func (b BeaconConfig) IsEnabled() bool { return b.Enabled == nil || *b.Enabled }

// WithDefaults returns a copy with zero values replaced by detector defaults.
func (b BeaconConfig) WithDefaults() BeaconConfig {
	if b.MinSamples <= 0 {
		b.MinSamples = 8
	}
	if b.MinIntervalSec <= 0 {
		b.MinIntervalSec = 10
	}
	if b.MaxCV <= 0 {
		b.MaxCV = 0.15
	}
	if b.ScoreThreshold <= 0 {
		b.ScoreThreshold = 0.8
	}
	if b.LongTunnelSec <= 0 {
		b.LongTunnelSec = 3600
	}
	return b
}

type PortRule struct {
	Proto   string `yaml:"proto"`    // "tcp" | "udp" | "icmp" | "icmpv6" | "any"
	DstPort int    `yaml:"dst_port"` // exact destination port (0 for icmp/icmpv6)
}

type FlowExemptRule struct {
	NetworkID     string   `yaml:"network_id"`
	HostID        string   `yaml:"host_id"`         // optional; empty matches any host in network_id
	Proto         string   `yaml:"proto"`           // "tcp" | "udp" | "icmp" | "icmpv6" (alias "ipv6-icmp") | "any"
	SrcPorts      []int    `yaml:"src_ports"`       // optional; if non-empty (with ranges), flow src_port must match
	DstPorts      []int    `yaml:"dst_ports"`       // optional; if non-empty (with ranges), flow dst_port must match
	SrcPortRanges []string `yaml:"src_port_ranges"` // optional inclusive ranges like "30300-30599"
	DstPortRanges []string `yaml:"dst_port_ranges"` // optional inclusive ranges like "30300-30599"
	SkipBaseline  *bool    `yaml:"skip_baseline"`   // nil defaults to true (prevents P2P cardinality overflow)
	Reason        string   `yaml:"reason"`
}

// PortRange is an inclusive [Lo, Hi] L4 port range.
type PortRange struct{ Lo, Hi int }

func (r PortRange) Contains(p int) bool { return p >= r.Lo && p <= r.Hi }

// ParsePortRange parses "lo-hi" or a single "port" into an inclusive range.
func ParsePortRange(raw string) (PortRange, error) {
	s := strings.TrimSpace(raw)
	loS, hiS, isRange := strings.Cut(s, "-")
	if !isRange {
		hiS = loS
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(loS))
	hi, err2 := strconv.Atoi(strings.TrimSpace(hiS))
	if err1 != nil || err2 != nil {
		return PortRange{}, fmt.Errorf("invalid port range %q", raw)
	}
	if lo < 0 || hi > 65535 || lo > hi {
		return PortRange{}, fmt.Errorf("port range %q out of bounds (0 <= lo <= hi <= 65535)", raw)
	}
	return PortRange{Lo: lo, Hi: hi}, nil
}

// ParsePortRanges parses a list of range strings.
func ParsePortRanges(raws []string) ([]PortRange, error) {
	out := make([]PortRange, 0, len(raws))
	for _, r := range raws {
		pr, err := ParsePortRange(r)
		if err != nil {
			return nil, err
		}
		out = append(out, pr)
	}
	return out, nil
}

// NormalizeL4Proto lowercases protocol names and folds Suricata's "IPv6-ICMP"
// and the "icmp6" alias onto the canonical "icmpv6".
func NormalizeL4Proto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "ipv6-icmp", "icmp6", "icmpv6":
		return "icmpv6"
	}
	return p
}

func (r FlowExemptRule) ShouldSkipBaseline() bool {
	if r.SkipBaseline == nil {
		return true
	}
	return *r.SkipBaseline
}

type DatabaseConfig struct {
	Driver         string          `yaml:"driver"` // "sqlite" | "postgres"
	DSN            string          `yaml:"dsn"`
	SQLiteSyncMode string          `yaml:"sqlite_sync_mode"` // "FULL" | "NORMAL"
	MaxOpenConns   int             `yaml:"max_open_conns"`
	Retention      RetentionConfig `yaml:"retention"`
}

type RetentionConfig struct {
	DNSHours            int `yaml:"dns_hours"` // optional sub-day DNS retention; overrides dns_days when > 0
	DNSDays             int `yaml:"dns_days"`
	FlowDays            int `yaml:"flow_days"`
	ExternalSignalsDays int `yaml:"external_signals_days"`
	ResolvedReviewsDays int `yaml:"resolved_reviews_days"`
}

type LimitsConfig struct {
	MaxIngestBodyBytes         int64 `yaml:"max_ingest_body_bytes"`
	MaxIngestDecompressedBytes int64 `yaml:"max_ingest_decompressed_bytes"`
	MaxEventsPerBatch          int   `yaml:"max_events_per_batch"`
	MaxDNSAnswersPerEvent      int   `yaml:"max_dns_answers_per_event"`
	MaxNewBaselinesPerHostHour int   `yaml:"max_new_baselines_per_host_per_hour"`
	MaxActiveReviewsPerHost    int   `yaml:"max_active_reviews_per_host"`
	DNSReconcileGraceSec       int   `yaml:"dns_reconcile_grace_sec"`
}

type NetworkConfig struct {
	ID         string   `yaml:"id"`
	Name       string   `yaml:"name"`
	LocalCIDRs []string `yaml:"local_cidrs"`
}

type StaticHostConfig struct {
	ID            string `yaml:"id"`
	NetworkID     string `yaml:"network_id"`
	DisplayName   string `yaml:"display_name"`
	Role          string `yaml:"role"`
	Mode          string `yaml:"mode"`
	Protected     bool   `yaml:"protected"`
	AgentAutonomy string `yaml:"agent_autonomy"`
	Notes         string `yaml:"notes"`
	// Context is optional structured advisory host context seeded into the
	// DB only while the host has never been edited at runtime
	// (context_version 0); runtime edits always win over YAML afterwards.
	Context *hostctx.Context `yaml:"context"`
	IPs     []string         `yaml:"ips"`
	MAC     string           `yaml:"mac"`
	// MACs lists additional NIC MACs (multi-homed hosts); MAC stays supported.
	MACs []string `yaml:"macs"`
	// CIDRs attributes every source address inside these prefixes to this host
	// (container/pod pools, VPN pools) without per-IP bindings. Most-specific
	// prefix wins; exact address bindings always take precedence.
	CIDRs []string `yaml:"cidrs"`
}

// AllMACs returns MAC followed by MACs (raw, unnormalized, empties skipped).
func (h StaticHostConfig) AllMACs() []string {
	out := make([]string, 0, 1+len(h.MACs))
	if strings.TrimSpace(h.MAC) != "" {
		out = append(out, h.MAC)
	}
	for _, m := range h.MACs {
		if strings.TrimSpace(m) != "" {
			out = append(out, m)
		}
	}
	return out
}

// Reserved host-ID prefixes used for auto-created inventory hosts.
const (
	UnknownHostPrefix = "unknown-"
	MACHostPrefix     = "mac-"
)

type AgentCredConfig struct {
	ID          string `yaml:"id"`
	NetworkID   string `yaml:"network_id"`
	Name        string `yaml:"name"`
	Role        string `yaml:"role"` // "ingest_only" | "enforcer"
	Token       string `yaml:"token"`
	TokenEnv    string `yaml:"token_env"`
	TokenSHA256 string `yaml:"token_sha256"`
}

type APITokenConfig struct {
	ID           string   `yaml:"id"`
	Principal    string   `yaml:"principal"`
	Token        string   `yaml:"token"`
	TokenEnv     string   `yaml:"token_env"`
	TokenSHA256  string   `yaml:"token_sha256"`
	NetworkIDs   []string `yaml:"network_ids"`
	Capabilities []string `yaml:"capabilities"`
	ExpiresAt    string   `yaml:"expires_at,omitempty"` // optional RFC3339
}

type NotificationsConfig struct {
	// DedupWindowSec is the fixed bucket for gateway health notices, and for
	// review alerts only when ReviewRealertSec is 0.
	DedupWindowSec int    `yaml:"dedup_window_sec"`
	MinSeverity    string `yaml:"min_severity"`
	// ReviewRealertSec controls repeat alerts for one review item. An active
	// review alerts once per severity and strong signal (each IDS SID, ti_hit,
	// policy_denied, beacon_suspected, newly_registered_domain, ...) and
	// again only after this many seconds since the review was created, so
	// a higher severity or a new IDS signature still alerts at once while an
	// ongoing connection does not mail every hour. nil defaults to
	// DefaultReviewRealertSec; 0 restores the legacy key (host, target,
	// port, reasons, fixed dedup_window_sec bucket).
	ReviewRealertSec *int `yaml:"review_realert_sec"`
	// Categories limits which kinds of alert are delivered, on every
	// channel: AlertCategoryGatewayHealth (gateway lost / recovered and
	// adapter health) and AlertCategoryReview (review alerts). Empty means
	// every category. min_severity still applies. An excluded alert is
	// recorded as undelivered and never sent later.
	Categories []string        `yaml:"categories"`
	SMTP       SMTPConfig      `yaml:"smtp"`
	Webhooks   []WebhookConfig `yaml:"webhooks"`
	// Digest batches review alerts below Digest.ImmediateMinSeverity into
	// one daily summary instead of one mail each. Off by default (every
	// review alert that passes min_severity is sent at once, as before).
	Digest DigestConfig `yaml:"digest"`
}

// DigestConfig is notifications.digest.
type DigestConfig struct {
	// Enabled turns the daily digest on. Gateway health notices are never
	// held for it.
	Enabled bool `yaml:"enabled"`
	// ImmediateMinSeverity is the lowest review alert severity still sent
	// at once (default critical). Review alerts below it that pass
	// min_severity are held for the digest.
	ImmediateMinSeverity string `yaml:"immediate_min_severity"`
	// Time is the local send time, "HH:MM" 24-hour (default 09:00).
	Time string `yaml:"time"`
	// Timezone is an IANA zone name for Time (default UTC).
	Timezone string `yaml:"timezone"`
	// MaxItems caps the itemised host/target lines (default 15); the rest
	// are summarised as "and N more".
	MaxItems int `yaml:"max_items"`
	// ConsoleURL, when set, is linked at the end of the digest.
	ConsoleURL string `yaml:"console_url"`
	// HostRules send named signals of one host to the digest whatever their
	// severity, including critical and protected hosts. The review is still
	// raised and scored as before; only the mail is held. See DigestHostRule.
	HostRules []DigestHostRule `yaml:"host_rules"`
}

// DigestHostRule holds the review alerts of one host for the daily digest
// when every signal behind the alert is named by the rule:
//   - each strong signal must be an IDS alert whose SID is in SIDs (any
//     other strong signal, such as ti_hit, policy_denied, beacon_suspected,
//     large_upload, newly_registered_domain or an unlisted SID, keeps the
//     alert immediate);
//   - raw_ip, sni_is_ip and no_sni count only when the connection's
//     protocol and port match RawIPPorts;
//   - first_seen and unapproved_egress neither match nor block.
//
// At least one signal must match. The rule never changes severity, review
// creation or what is recorded, and applies only while review alerts are
// delivered (digest enabled, a channel enabled, "review" in categories).
type DigestHostRule struct {
	// Host is the exact host id (required).
	Host string `yaml:"host"`
	// SIDs are exact IDS signature ids.
	SIDs []int `yaml:"sids"`
	// RawIPPorts are "tcp/N", "udp/N" or a range "udp/N-M" (no wildcard).
	RawIPPorts []string `yaml:"raw_ip_ports"`
	// Note says why (required; shown in the held alert's body).
	Note string `yaml:"note"`
}

// rawIPFamilyReasons are the bare-IP reasons a DigestHostRule matches by
// port.
var rawIPFamilyReasons = map[string]bool{"raw_ip": true, "sni_is_ip": true, "no_sni": true}

// neutralDigestReasons neither match nor block a DigestHostRule.
var neutralDigestReasons = map[string]bool{"first_seen": true, "unapproved_egress": true}

// DigestHostRuleFor returns the first host rule that holds a review alert
// of hostID with these trigger reasons (sid is the IDS SID behind an
// ids_alert reason, 0 if none) on proto/port, or nil. It does not check
// whether review alerts are delivered at all (HoldsReviewAlerts).
func (n NotificationsConfig) DigestHostRuleFor(hostID string, reasons []string, sid int, proto string, port int) *DigestHostRule {
	for i := range n.Digest.HostRules {
		r := &n.Digest.HostRules[i]
		if r.Host == hostID && r.holds(reasons, sid, proto, port) {
			return r
		}
	}
	return nil
}

func (r *DigestHostRule) holds(reasons []string, sid int, proto string, port int) bool {
	matched := false
	for _, reason := range reasons {
		switch {
		case neutralDigestReasons[reason]:
		case rawIPFamilyReasons[reason]:
			if !portRangeListMatches(r.RawIPPorts, proto, port) {
				return false
			}
			matched = true
		case reason == "ids_alert":
			if sid <= 0 || !slices.Contains(r.SIDs, sid) {
				return false
			}
			matched = true
		default:
			return false
		}
	}
	return matched
}

// portRangeListMatches reports whether proto/port is in list ("tcp/N",
// "udp/N" or "udp/N-M"; validated by validPortRange).
func portRangeListMatches(list []string, proto string, port int) bool {
	proto = strings.ToLower(proto)
	for _, e := range list {
		p, lo, hi, ok := parsePortRange(e)
		if ok && p == proto && port >= lo && port <= hi {
			return true
		}
	}
	return false
}

func parsePortRange(e string) (proto string, lo, hi int, ok bool) {
	p, portStr, found := strings.Cut(strings.ToLower(strings.TrimSpace(e)), "/")
	if !found || (p != "tcp" && p != "udp") {
		return "", 0, 0, false
	}
	loStr, hiStr, isRange := strings.Cut(portStr, "-")
	lo, err := strconv.Atoi(loStr)
	if err != nil {
		return "", 0, 0, false
	}
	hi = lo
	if isRange {
		if hi, err = strconv.Atoi(hiStr); err != nil {
			return "", 0, 0, false
		}
	}
	if lo < 1 || hi > 65535 || lo > hi {
		return "", 0, 0, false
	}
	return p, lo, hi, true
}

// HoldsReviewAlerts reports whether review alerts are delivered with the
// digest on, so an alert matched by a host rule can be held at once.
func (n NotificationsConfig) HoldsReviewAlerts() bool {
	return n.Digest.Enabled && n.AnyChannelEnabled() && n.DeliversCategory(AlertCategoryReview)
}

// Digest defaults.
const (
	DefaultDigestTime     = "09:00"
	DefaultDigestMaxItems = 15
)

// Location returns the digest time zone (UTC when unset or invalid;
// Validate rejects an invalid one).
func (d DigestConfig) Location() *time.Location {
	if d.Timezone == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(d.Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

// ClockTime returns the digest send time as hour and minute.
func (d DigestConfig) ClockTime() (hour, minute int, err error) {
	t := d.Time
	if t == "" {
		t = DefaultDigestTime
	}
	pt, err := time.Parse("15:04", t)
	if err != nil {
		return 0, 0, fmt.Errorf("notifications.digest.time %q: want HH:MM (24-hour)", d.Time)
	}
	return pt.Hour(), pt.Minute(), nil
}

// ImmediateSeverity returns the resolved immediate_min_severity.
func (d DigestConfig) ImmediateSeverity() string {
	if d.ImmediateMinSeverity == "" {
		return "critical"
	}
	return d.ImmediateMinSeverity
}

// Items returns the resolved max_items.
func (d DigestConfig) Items() int {
	if d.MaxItems <= 0 {
		return DefaultDigestMaxItems
	}
	return d.MaxItems
}

// SeverityRank orders alert severities (info < medium < high < critical);
// unknown values rank below info.
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "info":
		return 1
	}
	return 0
}

// HoldsForDigest reports whether a review alert of severity is held for
// the daily digest rather than sent at once.
func (n NotificationsConfig) HoldsForDigest(severity string) bool {
	return n.Digest.Enabled && SeverityRank(severity) < SeverityRank(n.Digest.ImmediateSeverity())
}

// DefaultReviewRealertSec is the review re-alert window when unset.
const DefaultReviewRealertSec = 86400

// ReviewRealert returns the resolved review re-alert window (0 = legacy).
func (n NotificationsConfig) ReviewRealert() time.Duration {
	if n.ReviewRealertSec == nil {
		return DefaultReviewRealertSec * time.Second
	}
	return time.Duration(max(*n.ReviewRealertSec, 0)) * time.Second
}

// Alert categories for notifications.categories.
const (
	AlertCategoryGatewayHealth = "gateway_health"
	AlertCategoryReview        = "review"
)

// AlertCategories lists every valid notifications.categories value.
var AlertCategories = []string{AlertCategoryGatewayHealth, AlertCategoryReview}

// AnyChannelEnabled reports whether at least one notification channel is
// usable: SMTP enabled with a host and a recipient, or an enabled webhook
// with a URL.
func (n NotificationsConfig) AnyChannelEnabled() bool {
	if n.SMTP.Enabled && n.SMTP.Host != "" && len(n.SMTP.To) > 0 {
		return true
	}
	for _, wh := range n.Webhooks {
		if wh.Enabled && wh.URL != "" {
			return true
		}
	}
	return false
}

// DeliveryMode describes in one line what is mailed and when, for the
// startup log and -check-config: a digest that was meant to be on but is
// not (a misplaced key) shows here before it floods anyone.
func (n NotificationsConfig) DeliveryMode() string {
	if !n.AnyChannelEnabled() {
		return "off: no notification channel is enabled (nothing is mailed; alerts are recorded as undelivered)"
	}
	min := n.MinSeverity
	if min == "" {
		min = "info"
	}
	var parts []string
	if n.DeliversCategory(AlertCategoryGatewayHealth) {
		parts = append(parts, "gateway health: at once")
	} else {
		parts = append(parts, "gateway health: not delivered (categories)")
	}
	switch {
	case !n.DeliversCategory(AlertCategoryReview):
		parts = append(parts, "review alerts: not delivered (categories)")
	case n.Digest.Enabled:
		h, m, _ := n.Digest.ClockTime()
		imm := n.Digest.ImmediateSeverity()
		if SeverityRank(min) >= SeverityRank(imm) {
			parts = append(parts, fmt.Sprintf("review alerts: %s and above at once; digest enabled but holds nothing (min_severity %s >= immediate_min_severity %s)", min, min, imm))
		} else {
			var held []string
			for _, sev := range []string{"info", "medium", "high", "critical"} {
				if SeverityRank(sev) >= SeverityRank(min) && SeverityRank(sev) < SeverityRank(imm) {
					held = append(held, sev)
				}
			}
			parts = append(parts, fmt.Sprintf("review alerts: %s and above at once, %s held for a daily digest at %02d:%02d %s",
				imm, strings.Join(held, " and "), h, m, n.Digest.Location().String()))
		}
	default:
		parts = append(parts, fmt.Sprintf("review alerts: every alert at %s and above mailed at once (no digest)", min))
	}
	if n.Digest.Enabled && n.DeliversCategory(AlertCategoryReview) && len(n.Digest.HostRules) > 0 {
		var hosts []string
		for _, r := range n.Digest.HostRules {
			if !slices.Contains(hosts, r.Host) {
				hosts = append(hosts, r.Host)
			}
		}
		parts = append(parts, fmt.Sprintf("digest host rules: %d, holding named signals of %s at any severity", len(n.Digest.HostRules), strings.Join(hosts, ", ")))
	}
	return strings.Join(parts, "; ")
}

// DeliversCategory reports whether notifications.categories lets alerts of
// category through.
func (n NotificationsConfig) DeliversCategory(category string) bool {
	if len(n.Categories) == 0 {
		return true
	}
	return slices.Contains(n.Categories, category)
}

type SMTPConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Host        string   `yaml:"host"`
	Port        int      `yaml:"port"`
	StartTLS    bool     `yaml:"starttls"`
	Username    string   `yaml:"username"`
	UsernameEnv string   `yaml:"username_env"`
	Password    string   `yaml:"password"`
	PasswordEnv string   `yaml:"password_env"`
	From        string   `yaml:"from"`
	To          []string `yaml:"to"`
}

type WebhookConfig struct {
	Name           string `yaml:"name"`
	Enabled        bool   `yaml:"enabled"`
	URL            string `yaml:"url"`
	BearerToken    string `yaml:"bearer_token"`
	BearerTokenEnv string `yaml:"bearer_token_env"`
	TimeoutSec     int    `yaml:"timeout_sec"`
}

type LLMConfig struct {
	Enabled              bool   `yaml:"enabled"`
	BaseURL              string `yaml:"base_url"`
	APIKey               string `yaml:"api_key"`
	APIKeyEnv            string `yaml:"api_key_env"`
	Model                string `yaml:"model"`
	StructuredOutputMode string `yaml:"structured_output_mode"` // "json_schema" | "json_object" | "prompt_json"
	AllowModeFallback    bool   `yaml:"allow_mode_fallback"`
	IncludeHostNotes     bool   `yaml:"include_host_notes"` // default false (notes redacted unless explicitly opted in)
	// IncludeHostContext (default false) adds a bounded copy of the
	// structured host context to LLM prompts; include_host_notes also
	// enables it. Both are privacy opt-ins.
	IncludeHostContext  bool `yaml:"include_host_context"`
	TimeoutSec          int  `yaml:"timeout_sec"`
	MaxOutputTokens     int  `yaml:"max_output_tokens"`
	DailyBudgetRequests int  `yaml:"daily_budget_requests"`
	WorkerIntervalSec   int  `yaml:"worker_interval_sec"` // background triage poll interval (default 60s)
	WorkerBatchSize     int  `yaml:"worker_batch_size"`   // reviews assessed per tick (default 5)
}

type AgentConfig struct {
	ServerURL        string             `yaml:"server_url"`
	ServerTLS        AgentTLSConfig     `yaml:"server_tls"`
	Token            string             `yaml:"token"`
	TokenEnv         string             `yaml:"token_env"`
	SensorInstanceID string             `yaml:"sensor_instance_id"`
	CapturePoint     string             `yaml:"capture_point"`
	LocalCIDRs       []string           `yaml:"local_cidrs"`
	Spool            SpoolConfig        `yaml:"spool"`
	Suricata         SuricataConfig     `yaml:"suricata"`
	Neighbors        NeighborSyncConfig `yaml:"neighbors"`
	Leases           LeasesConfig       `yaml:"leases"`
	Conntrack        ConntrackConfig    `yaml:"conntrack"`
	AlertControl     AlertControlConfig `yaml:"alert_control"`
	PolicySync       PolicySyncConfig   `yaml:"policy_sync"`
	Enforcement      EnforcementConfig  `yaml:"enforcement"`
	Proxy            ProxyConfig        `yaml:"proxy"`
	DNSTap           DNSTapConfig       `yaml:"dnstap"`
	Export           AgentExportConfig  `yaml:"export"`
	Health           AgentHealthConfig  `yaml:"health"`
}

// AgentHealthConfig tunes when cumulative error counters degrade an adapter.
// Errors degrade only when, within ErrorWindowSec, there are at least the
// minimum count AND they make up at least the ratio of the items seen, so
// isolated errors stay visible as counters but leave the adapter ok.
// Malformed input (EVE/dnstap parse errors, frame errors, invalid DNS
// messages, rejected dnstap connections) uses the malformed thresholds; real
// loss (dnstap queue overflow, conntrack ENOBUFS/queue drops) the stricter
// loss thresholds. Zero values select the defaults.
type AgentHealthConfig struct {
	ErrorWindowSec    int     `yaml:"error_window_sec"`    // default 600
	MalformedMinCount int     `yaml:"malformed_min_count"` // default 20
	MalformedRatioPct float64 `yaml:"malformed_ratio_pct"` // default 5.0
	LossMinCount      int     `yaml:"loss_min_count"`      // default 3
	LossRatioPct      float64 `yaml:"loss_ratio_pct"`      // default 0.5
}

// DNSTapConfig enables the pure-Go dnstap (Frame Streams) DNS receiver.
type DNSTapConfig struct {
	Enabled bool `yaml:"enabled"`
	// ListenAddr is unix:///path, a plain socket path, or tcp://host:port.
	ListenAddr string `yaml:"listen_addr"`
	// SocketMode is the octal permission string applied to a unix socket (default "0660").
	SocketMode      string `yaml:"socket_mode"`
	MaxQueuedEvents int    `yaml:"max_queued_events"` // bounded queue (default 8192); overflow is dropped and counted
	// AllowRemoteTCP permits a non-loopback tcp:// listen_addr and
	// non-loopback producers. dnstap has no producer authentication, so TCP
	// is loopback-only by default; prefer a unix socket with socket_mode.
	AllowRemoteTCP bool `yaml:"allow_remote_tcp"`
	// SilenceAfterSec degrades the dnstap adapter when no frame arrived
	// since start, or none for this many seconds (0 = 600, negative
	// disables silence detection).
	SilenceAfterSec int `yaml:"silence_after_sec"`
}

// ConntrackConfig enables the Linux netfilter conntrack (ctnetlink) flow
// adapter. Subscribing to conntrack multicast events requires CAP_NET_ADMIN.
type ConntrackConfig struct {
	Enabled bool `yaml:"enabled"`
	// EmitNew also emits state "active" summaries on NEW events; by default
	// only DESTROY ("closed") summaries with final counters are emitted.
	EmitNew            bool `yaml:"emit_new"`
	ReceiveBufferBytes int  `yaml:"receive_buffer_bytes"` // netlink SO_RCVBUF(FORCE), default 4 MiB
	MaxQueuedEvents    int  `yaml:"max_queued_events"`    // bounded in-memory queue, default 4096
}

// LeasesConfig enables the DHCP lease-file hostname adapter.
type LeasesConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Format          string `yaml:"format"` // "auto" | "dnsmasq" | "kea"
	Path            string `yaml:"path"`
	PollIntervalSec int    `yaml:"poll_interval_sec"`
}

// AlertControlConfig configures L2 edge filtering and burst coalescing of
// external_signal (IDS alert) events inside exitward-agent, before they are
// spooled and shipped. Other event kinds are never touched. Every drop or
// coalesce is counted and reported in agent health and heartbeat logs.
type AlertControlConfig struct {
	// CoalesceWindowSec enables global burst coalescing for alerts that match
	// no rule. 0 (the Go default) disables global coalescing.
	CoalesceWindowSec int `yaml:"coalesce_window_sec"`
	// MaxCoalesceKeys bounds coalescer memory (default 4096). When full, expired
	// keys are evicted first, then the oldest key.
	MaxCoalesceKeys int `yaml:"max_coalesce_keys"`
	// Filters are evaluated in order; the first matching rule wins.
	Filters []AlertFilterRule `yaml:"filters"`
	// SyncFromServer polls GET /api/v1/agent/alert-control (agent bearer
	// token) and hot-swaps the server-managed agent_alert_filters in after the
	// static Filters, without restarting. Default false: no extra network calls.
	SyncFromServer bool `yaml:"sync_from_server"`
	// SyncIntervalSec is the poll period when SyncFromServer is set (default 60).
	SyncIntervalSec int `yaml:"sync_interval_sec"`
}

// DefaultAlertSyncIntervalSec is the default alert-control poll period.
const DefaultAlertSyncIntervalSec = 60

// Alert filter actions.
const (
	AlertActionDrop     = "drop"
	AlertActionCoalesce = "coalesce"
)

// DefaultAlertCoalesceWindowSec is the coalesce window used by an
// action=coalesce rule when neither window_sec nor coalesce_window_sec is set.
const DefaultAlertCoalesceWindowSec = 60

// DefaultMaxCoalesceKeys is the default coalescer key capacity.
const DefaultMaxCoalesceKeys = 4096

// AlertFilterRule matches external_signal events. All configured matchers must
// match (logical AND); empty matchers are ignored. At least one narrowing
// matcher (sid, signature_exact, domain_exact, domain_suffix) is required.
type AlertFilterRule struct {
	Name           string   `yaml:"name"`
	Reason         string   `yaml:"reason"`
	Action         string   `yaml:"action"` // "drop" | "coalesce"
	SID            int64    `yaml:"sid"`
	SignatureExact string   `yaml:"signature_exact"`
	DomainExact    string   `yaml:"domain_exact"`
	DomainSuffix   string   `yaml:"domain_suffix"` // strict DNS label boundary
	SrcCIDRs       []string `yaml:"src_cidrs"`
	DstPorts       []int    `yaml:"dst_ports"`
	L4Proto        string   `yaml:"l4_proto"`   // optional: "tcp" | "udp" | "icmp" | "icmpv6" (empty = any)
	WindowSec      int      `yaml:"window_sec"` // coalesce window override (action=coalesce only)
}

// Label returns a human-readable identifier for logs.
func (r AlertFilterRule) Label(idx int) string {
	if name := strings.TrimSpace(r.Name); name != "" {
		return name
	}
	return "filters[" + strconv.Itoa(idx) + "]"
}

// Validate checks the alert_control block strictly at load time.
func (c AlertControlConfig) Validate() error {
	if c.CoalesceWindowSec < 0 {
		return errors.New("alert_control.coalesce_window_sec must be >= 0")
	}
	if c.MaxCoalesceKeys < 0 {
		return errors.New("alert_control.max_coalesce_keys must be >= 0")
	}
	for i, r := range c.Filters {
		where := fmt.Sprintf("alert_control.filters[%d]", i)
		if strings.TrimSpace(r.Reason) == "" {
			return fmt.Errorf("%s: reason is required", where)
		}
		switch r.Action {
		case AlertActionDrop, AlertActionCoalesce:
		default:
			return fmt.Errorf("%s: unknown action %q (want %q or %q)", where, r.Action, AlertActionDrop, AlertActionCoalesce)
		}
		if r.SID < 0 {
			return fmt.Errorf("%s: sid must be positive", where)
		}
		if r.WindowSec < 0 {
			return fmt.Errorf("%s: window_sec must be >= 0", where)
		}
		if r.WindowSec > 0 && r.Action != AlertActionCoalesce {
			return fmt.Errorf("%s: window_sec is only valid with action %q", where, AlertActionCoalesce)
		}
		if r.SID == 0 && strings.TrimSpace(r.SignatureExact) == "" && r.DomainExact == "" && r.DomainSuffix == "" {
			return fmt.Errorf("%s: rule is too broad; set at least one of sid, signature_exact, domain_exact, domain_suffix", where)
		}
		for _, d := range []struct{ field, val string }{{"domain_exact", r.DomainExact}, {"domain_suffix", r.DomainSuffix}} {
			if d.val == "" {
				continue
			}
			if _, err := domain.Normalize(d.val); err != nil {
				return fmt.Errorf("%s: invalid %s %q: %w", where, d.field, d.val, err)
			}
		}
		for _, cidr := range r.SrcCIDRs {
			if _, err := domain.CanonicalPrefix(cidr); err != nil {
				return fmt.Errorf("%s: invalid src_cidr %q: %w", where, cidr, err)
			}
		}
		for _, p := range r.DstPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("%s: invalid dst_port %d (want 1..65535)", where, p)
			}
		}
		switch NormalizeL4Proto(r.L4Proto) {
		case "", "any", "tcp", "udp", "icmp", "icmpv6":
		default:
			return fmt.Errorf("%s: invalid l4_proto %q (want tcp, udp, icmp, or icmpv6)", where, r.L4Proto)
		}
	}
	if c.SyncIntervalSec < 0 {
		return errors.New("alert_control.sync_interval_sec must be >= 0")
	}
	return nil
}

type NeighborSyncConfig struct {
	Enabled           bool     `yaml:"enabled"`
	Interfaces        []string `yaml:"interfaces"`
	ResyncIntervalSec int      `yaml:"resync_interval_sec"`
}

type SpoolConfig struct {
	Dir             string `yaml:"dir"`
	MaxBytes        int64  `yaml:"max_bytes"`
	MaxBatchBytes   int64  `yaml:"max_batch_bytes"`
	FlushIntervalMs int    `yaml:"flush_interval_ms"`
	MaxBatchEvents  int    `yaml:"max_batch_events"`
	// HeartbeatIntervalSec (default 30) must stay well below the server's
	// fixed 5-minute gateway-lost threshold (at most about 60).
	HeartbeatIntervalSec int `yaml:"heartbeat_interval_sec"`
}

type SuricataConfig struct {
	Enabled        bool   `yaml:"enabled"`
	EvePath        string `yaml:"eve_path"`
	PollIntervalMs int    `yaml:"poll_interval_ms"`
	MaxLineBytes   int    `yaml:"max_line_bytes"`
	StartAtEnd     bool   `yaml:"start_at_end"`
	// EthernetMACBinding (opt-in) reads the `ether` object that Suricata
	// adds with `outputs[].eve-log.ethernet: true` and emits a synthetic
	// host_binding (IP -> MAC) immediately before each local endpoint's
	// first record, so new IPv6 privacy / newly seen LAN addresses attribute
	// to their MAC host on the very first packet.
	EthernetMACBinding bool `yaml:"ethernet_mac_binding"`
	// EthernetCIDRs restricts MAC binding to directly attached L2 broadcast
	// domains (defaults to local_cidrs). Exclude L3-routed pod / VPN
	// prefixes: their frames carry a node / router MAC, not the host's.
	EthernetCIDRs []string `yaml:"ethernet_cidrs"`
	// EthernetIgnoreMACs are unicast MACs never bound (gateway, proxy-ARP).
	EthernetIgnoreMACs []string `yaml:"ethernet_ignore_macs"`
	// CaptureDropThresholdPct degrades suricata_eve when kernel capture
	// drops reach this percentage of kernel packets within the last
	// CaptureDropWindowSec (0 = 1.0%).
	CaptureDropThresholdPct float64 `yaml:"capture_drop_threshold_pct"`
	// CaptureDropMinPackets is the minimum number of dropped packets in the
	// window before the percentage applies (0 = 100), so a few drops at low
	// volume, e.g. right after a Suricata restart, never degrade.
	CaptureDropMinPackets int `yaml:"capture_drop_min_packets"`
	// CaptureDropWindowSec is the drop-rate window (0 = 300).
	CaptureDropWindowSec int `yaml:"capture_drop_window_sec"`
	// SilenceAfterSec degrades suricata_eve when no EVE line was read since
	// start, or none for this many seconds (0 = 600, negative disables).
	SilenceAfterSec int `yaml:"silence_after_sec"`
}

// EffectiveEthernetCIDRs returns ethernet_cidrs, or localCIDRs when unset.
func (s SuricataConfig) EffectiveEthernetCIDRs(localCIDRs []string) []string {
	if len(s.EthernetCIDRs) > 0 {
		return s.EthernetCIDRs
	}
	return localCIDRs
}

// validateEthernet checks the Suricata L2 MAC binding settings.
func (s SuricataConfig) validateEthernet(localCIDRs []string) error {
	for _, cidr := range s.EthernetCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("invalid suricata.ethernet_cidrs entry %q: %w", cidr, err)
		}
	}
	for _, m := range s.EthernetIgnoreMACs {
		if _, ok := domain.NormalizeUnicastMAC(m); !ok {
			return fmt.Errorf("invalid suricata.ethernet_ignore_macs entry %q: want a 48-bit unicast, non-zero MAC", m)
		}
	}
	if s.Enabled && s.EthernetMACBinding && len(s.EffectiveEthernetCIDRs(localCIDRs)) == 0 {
		return errors.New("suricata.ethernet_mac_binding requires suricata.ethernet_cidrs or local_cidrs (never bind arbitrary addresses)")
	}
	return nil
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config: %w", err)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	unknown, err := checkServerConfigKeys(b)
	if err != nil {
		return nil, err
	}
	cfg.UnknownKeys = unknown
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *ServerConfig) ApplyDefaults() {
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8440"
	}
	c.TLS = c.TLS.WithDefaults()
	if c.Database.Driver == "" {
		c.Database.Driver = "sqlite"
	}
	if c.Database.SQLiteSyncMode == "" {
		c.Database.SQLiteSyncMode = "FULL"
	}
	if c.Database.MaxOpenConns <= 0 {
		c.Database.MaxOpenConns = 16
	}
	if c.Database.Retention.DNSDays <= 0 {
		c.Database.Retention.DNSDays = 7
	}
	if c.Database.Retention.FlowDays <= 0 {
		c.Database.Retention.FlowDays = 14
	}
	if c.Database.Retention.ExternalSignalsDays <= 0 {
		c.Database.Retention.ExternalSignalsDays = 30
	}
	if c.Database.Retention.ResolvedReviewsDays <= 0 {
		c.Database.Retention.ResolvedReviewsDays = 90
	}
	if c.Limits.MaxIngestBodyBytes <= 0 {
		c.Limits.MaxIngestBodyBytes = 4 << 20
	}
	if c.Limits.MaxIngestDecompressedBytes <= 0 {
		c.Limits.MaxIngestDecompressedBytes = 16 << 20
	}
	if c.Limits.MaxEventsPerBatch <= 0 {
		c.Limits.MaxEventsPerBatch = 2000
	}
	if c.Limits.MaxDNSAnswersPerEvent <= 0 {
		c.Limits.MaxDNSAnswersPerEvent = 64
	}
	if c.Limits.MaxNewBaselinesPerHostHour <= 0 {
		c.Limits.MaxNewBaselinesPerHostHour = 500
	}
	if c.Limits.MaxActiveReviewsPerHost <= 0 {
		c.Limits.MaxActiveReviewsPerHost = 200
	}
	if c.Limits.DNSReconcileGraceSec <= 0 {
		c.Limits.DNSReconcileGraceSec = 10
	}
	if c.Notifications.DedupWindowSec <= 0 {
		c.Notifications.DedupWindowSec = 3600
	}
	if c.Notifications.MinSeverity == "" {
		c.Notifications.MinSeverity = "medium"
	}
	if c.LLM.StructuredOutputMode == "" {
		c.LLM.StructuredOutputMode = "json_schema"
	}
	if c.LLM.TimeoutSec <= 0 {
		c.LLM.TimeoutSec = 30
	}
	if c.LLM.MaxOutputTokens <= 0 {
		c.LLM.MaxOutputTokens = 512
	}
	if c.LLM.DailyBudgetRequests <= 0 {
		c.LLM.DailyBudgetRequests = 500
	}
	if c.LLM.WorkerIntervalSec <= 0 {
		c.LLM.WorkerIntervalSec = 60
	}
	if c.LLM.WorkerBatchSize <= 0 {
		c.LLM.WorkerBatchSize = 5
	}
	c.Policy = c.Policy.WithDefaults()
	c.Enrichment = c.Enrichment.WithDefaults()
	c.Triage.Beacon = c.Triage.Beacon.WithDefaults()
	if c.Export.CrowdSec.MaxBytes <= 0 {
		c.Export.CrowdSec.MaxBytes = 64 << 20
	}
	c.CrowdSecLAPI = c.CrowdSecLAPI.WithDefaults()
	c.Kubernetes = c.Kubernetes.WithDefaults()
}

// WithDefaults returns a copy with zero values replaced by policy defaults.
func (p PolicyConfig) WithDefaults() PolicyConfig {
	if p.MaxTempTTLSec <= 0 {
		p.MaxTempTTLSec = 24 * 3600
	}
	if p.MaxRenewalWindowSec <= 0 {
		p.MaxRenewalWindowSec = 72 * 3600
	}
	if p.MaxRenewalWindowSec < p.MaxTempTTLSec {
		p.MaxRenewalWindowSec = p.MaxTempTTLSec
	}
	if p.ConfirmationTTLSec <= 0 {
		p.ConfirmationTTLSec = 300
	}
	if p.RevisionValiditySec <= 0 {
		p.RevisionValiditySec = 24 * 3600
	}
	if p.ReaperIntervalSec <= 0 {
		p.ReaperIntervalSec = 30
	}
	return p
}

// WithDefaults returns a copy with zero values replaced by enricher defaults.
func (e EnrichmentConfig) WithDefaults() EnrichmentConfig {
	if e.RDAPBootstrapURL == "" {
		e.RDAPBootstrapURL = "https://data.iana.org/rdap/dns.json"
	}
	if e.TimeoutSec <= 0 {
		e.TimeoutSec = 10
	}
	if e.MaxResponseBytes <= 0 {
		e.MaxResponseBytes = 256 << 10
	}
	if e.Workers <= 0 {
		e.Workers = 2
	}
	if e.QueueSize <= 0 {
		e.QueueSize = 256
	}
	if e.FreshTTLSec <= 0 {
		e.FreshTTLSec = 7 * 24 * 3600
	}
	if e.NegativeTTLSec <= 0 {
		e.NegativeTTLSec = 3600
	}
	if e.ForceCooldownSec <= 0 {
		e.ForceCooldownSec = 300
	}
	if e.NRDDays <= 0 {
		e.NRDDays = 30
	}
	if e.RDAPIPv4BootstrapURL == "" {
		e.RDAPIPv4BootstrapURL = "https://data.iana.org/rdap/ipv4.json"
	}
	if e.RDAPIPv6BootstrapURL == "" {
		e.RDAPIPv6BootstrapURL = "https://data.iana.org/rdap/ipv6.json"
	}
	if e.TIMaxFileBytes <= 0 {
		e.TIMaxFileBytes = 16 << 20
	}
	if e.TIReloadSec <= 0 {
		e.TIReloadSec = 60
	}
	return e
}

func (c *ServerConfig) Validate() error {
	if err := c.TLS.Validate(); err != nil {
		return err
	}
	switch c.Database.Driver {
	case "sqlite", "postgres":
	default:
		return fmt.Errorf("unsupported database.driver %q (want sqlite or postgres)", c.Database.Driver)
	}
	if strings.TrimSpace(c.Database.DSN) == "" {
		return errors.New("database.dsn is required")
	}
	if c.Triage.RawIPDemoteRoles != nil {
		for _, r := range *c.Triage.RawIPDemoteRoles {
			if !slices.Contains(rawIPDemotableRoles, r) {
				return fmt.Errorf("triage.raw_ip_demote_roles: unsupported role %q (want one of %s)", r, strings.Join(rawIPDemotableRoles, ", "))
			}
		}
	}
	if c.Triage.RawIPCriticalRoles != nil {
		for _, r := range *c.Triage.RawIPCriticalRoles {
			if !slices.Contains(validHostRoles, r) {
				return fmt.Errorf("triage.raw_ip_critical_roles: unknown role %q", r)
			}
		}
	}
	for role, list := range c.Triage.RawIPHighPorts {
		if !slices.Contains(validHostRoles, role) {
			return fmt.Errorf("triage.raw_ip_high_ports: unknown role %q", role)
		}
		for _, e := range list {
			if !validRawIPDemotePort(e) {
				return fmt.Errorf("triage.raw_ip_high_ports.%s: %q: want tcp/<port>, udp/<port> or udp/*", role, e)
			}
		}
	}
	seenSID := map[int]bool{}
	for i, r := range c.Triage.IDSNonCriticalSIDs {
		if r.SID <= 0 {
			return fmt.Errorf("triage.ids_noncritical_sids[%d]: sid must be a positive integer", i)
		}
		if seenSID[r.SID] {
			return fmt.Errorf("triage.ids_noncritical_sids: sid %d listed twice (merge its roles into one entry)", r.SID)
		}
		seenSID[r.SID] = true
		for _, role := range r.Roles {
			if !slices.Contains(validHostRoles, role) {
				return fmt.Errorf("triage.ids_noncritical_sids[%d] (sid %d): unknown role %q", i, r.SID, role)
			}
		}
	}
	for role, list := range c.Triage.RawIPDemotePorts {
		if !slices.Contains(rawIPDemotableRoles, role) {
			return fmt.Errorf("triage.raw_ip_demote_ports: unsupported role %q (want one of %s)", role, strings.Join(rawIPDemotableRoles, ", "))
		}
		for _, e := range list {
			if !validRawIPDemotePort(e) {
				return fmt.Errorf("triage.raw_ip_demote_ports.%s: %q: want tcp/<port>, udp/<port> or udp/*", role, e)
			}
		}
	}
	knownNets := make(map[string]struct{}, len(c.Networks))
	for _, n := range c.Networks {
		if strings.TrimSpace(n.ID) == "" {
			return errors.New("network.id is required")
		}
		if _, dup := knownNets[n.ID]; dup {
			return fmt.Errorf("duplicate network.id %q", n.ID)
		}
		knownNets[n.ID] = struct{}{}
		for _, cidr := range n.LocalCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("network %q invalid cidr %q: %w", n.ID, cidr, err)
			}
		}
	}
	seenAgents := make(map[string]struct{}, len(c.Agents))
	for _, ag := range c.Agents {
		if strings.TrimSpace(ag.ID) == "" || strings.TrimSpace(ag.NetworkID) == "" {
			return errors.New("agent id and network_id are required")
		}
		if _, dup := seenAgents[ag.ID]; dup {
			return fmt.Errorf("duplicate agent id %q", ag.ID)
		}
		seenAgents[ag.ID] = struct{}{}
		if len(knownNets) > 0 {
			if _, ok := knownNets[ag.NetworkID]; !ok {
				return fmt.Errorf("agent %q references unknown network_id %q", ag.ID, ag.NetworkID)
			}
		}
	}
	seenTokens := make(map[string]struct{}, len(c.APITokens))
	for _, tk := range c.APITokens {
		if strings.TrimSpace(tk.ID) == "" {
			return errors.New("api_token id is required")
		}
		if _, dup := seenTokens[tk.ID]; dup {
			return fmt.Errorf("duplicate api_token id %q", tk.ID)
		}
		seenTokens[tk.ID] = struct{}{}
		if len(tk.NetworkIDs) == 0 {
			return fmt.Errorf("api_token %q must declare at least one network_id", tk.ID)
		}
		for _, nid := range tk.NetworkIDs {
			if strings.TrimSpace(nid) == "" {
				return fmt.Errorf("api_token %q contains empty network_id", tk.ID)
			}
			if len(knownNets) > 0 {
				if _, ok := knownNets[nid]; !ok {
					return fmt.Errorf("api_token %q references unknown network_id %q", tk.ID, nid)
				}
			}
		}
	}
	for i, pr := range c.Triage.RawIPLowRiskPorts {
		if pr.DstPort < 0 || pr.DstPort > 65535 {
			return fmt.Errorf("triage.raw_ip_low_risk_ports[%d] invalid dst_port %d", i, pr.DstPort)
		}
	}
	for i, ef := range c.Triage.ExemptFlows {
		if len(ef.SrcPorts) == 0 && len(ef.DstPorts) == 0 && len(ef.SrcPortRanges) == 0 && len(ef.DstPortRanges) == 0 && strings.TrimSpace(ef.Proto) == "" {
			return fmt.Errorf("triage.exempt_flows[%d] must specify proto, src_ports, dst_ports, or port ranges", i)
		}
		if _, err := ParsePortRanges(ef.SrcPortRanges); err != nil {
			return fmt.Errorf("triage.exempt_flows[%d] src_port_ranges: %w", i, err)
		}
		if _, err := ParsePortRanges(ef.DstPortRanges); err != nil {
			return fmt.Errorf("triage.exempt_flows[%d] dst_port_ranges: %w", i, err)
		}
		for _, p := range ef.SrcPorts {
			if p < 0 || p > 65535 {
				return fmt.Errorf("triage.exempt_flows[%d] invalid src_port %d", i, p)
			}
		}
		for _, p := range ef.DstPorts {
			if p < 0 || p > 65535 {
				return fmt.Errorf("triage.exempt_flows[%d] invalid dst_port %d", i, p)
			}
		}
	}
	if err := c.validateStaticHosts(knownNets); err != nil {
		return err
	}
	if c.Export.CrowdSec.Enabled && strings.TrimSpace(c.Export.CrowdSec.Path) == "" {
		return errors.New("export.crowdsec.path is required when export.crowdsec.enabled is true")
	}
	if c.CrowdSecLAPI.Enabled {
		lapi := c.CrowdSecLAPI
		if strings.TrimSpace(lapi.NetworkID) == "" {
			return errors.New("crowdsec_lapi.network_id is required when crowdsec_lapi.enabled is true")
		}
		if len(knownNets) > 0 {
			if _, ok := knownNets[lapi.NetworkID]; !ok {
				return fmt.Errorf("crowdsec_lapi references unknown network_id %q", lapi.NetworkID)
			}
		}
		u, err := url.Parse(strings.TrimSpace(lapi.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("crowdsec_lapi.url must be an absolute http:// or https:// URL")
		}
		if strings.TrimSpace(lapi.APIKey) == "" && strings.TrimSpace(lapi.APIKeyEnv) == "" {
			return errors.New("crowdsec_lapi requires api_key or api_key_env")
		}
	}
	if err := c.Kubernetes.Validate(knownNets); err != nil {
		return err
	}
	if c.Enrichment.RDAPBaseURL != "" && !strings.HasPrefix(c.Enrichment.RDAPBaseURL, "https://") {
		return errors.New("enrichment.rdap_base_url must use https://")
	}
	for name, u := range map[string]string{
		"rdap_bootstrap_url":      c.Enrichment.RDAPBootstrapURL,
		"rdap_ipv4_bootstrap_url": c.Enrichment.RDAPIPv4BootstrapURL,
		"rdap_ipv6_bootstrap_url": c.Enrichment.RDAPIPv6BootstrapURL,
		"rdap_ip_base_url":        c.Enrichment.RDAPIPBaseURL,
	} {
		if u != "" && !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("enrichment.%s must use https://", name)
		}
	}
	for _, f := range c.Enrichment.TIFeeds {
		if strings.TrimSpace(f) == "" {
			return errors.New("enrichment.ti_feeds entries must be non-empty file paths")
		}
	}
	for _, cat := range c.Notifications.Categories {
		if !slices.Contains(AlertCategories, cat) {
			return fmt.Errorf("notifications.categories: unknown category %q (want %s)", cat, strings.Join(AlertCategories, ", "))
		}
	}
	if err := c.Notifications.Digest.validate(); err != nil {
		return err
	}
	return nil
}

func (d DigestConfig) validate() error {
	if _, _, err := d.ClockTime(); err != nil {
		return err
	}
	if d.Timezone != "" {
		if _, err := time.LoadLocation(d.Timezone); err != nil {
			return fmt.Errorf("notifications.digest.timezone %q: %v", d.Timezone, err)
		}
	}
	if d.ImmediateMinSeverity != "" && SeverityRank(d.ImmediateMinSeverity) == 0 {
		return fmt.Errorf("notifications.digest.immediate_min_severity %q: want info, medium, high or critical", d.ImmediateMinSeverity)
	}
	if d.MaxItems < 0 {
		return errors.New("notifications.digest.max_items must not be negative")
	}
	if d.ConsoleURL != "" {
		u, err := url.Parse(d.ConsoleURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("notifications.digest.console_url %q: want an absolute http(s) URL", d.ConsoleURL)
		}
	}
	for i, r := range d.HostRules {
		where := fmt.Sprintf("notifications.digest.host_rules[%d]", i)
		if strings.TrimSpace(r.Host) == "" {
			return fmt.Errorf("%s: host is required (an exact host id)", where)
		}
		if strings.TrimSpace(r.Note) == "" {
			return fmt.Errorf("%s (host %s): note is required", where, r.Host)
		}
		if len(r.SIDs) == 0 && len(r.RawIPPorts) == 0 {
			return fmt.Errorf("%s (host %s): list sids, raw_ip_ports or both", where, r.Host)
		}
		for _, sid := range r.SIDs {
			if sid <= 0 {
				return fmt.Errorf("%s (host %s): sid %d must be positive", where, r.Host, sid)
			}
		}
		for _, e := range r.RawIPPorts {
			if _, _, _, ok := parsePortRange(e); !ok {
				return fmt.Errorf("%s (host %s): raw_ip_ports entry %q: want tcp/N, udp/N or udp/N-M (1-65535, no wildcard)", where, r.Host, e)
			}
		}
	}
	return nil
}

func LoadAgentConfig(path string) (*AgentConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agent config: %w", err)
	}
	var cfg AgentConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse agent config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *AgentConfig) ApplyDefaults() {
	if c.SensorInstanceID == "" {
		c.SensorInstanceID = "sensor-default"
	}
	if c.CapturePoint == "" {
		c.CapturePoint = "lan-pre-nat"
	}
	if c.Spool.Dir == "" {
		c.Spool.Dir = "./exitward-spool"
	}
	c.PolicySync.ApplyDefaults(c.Spool.Dir)
	c.Enforcement.ApplyDefaults()
	c.Proxy.ApplyDefaults()
	c.Export.ApplyDefaults()
	if c.Spool.MaxBytes <= 0 {
		c.Spool.MaxBytes = 64 << 20
	}
	if c.Spool.MaxBatchBytes <= 0 {
		c.Spool.MaxBatchBytes = 2 << 20 // Keep every batch safely below default 4 MiB wire cap
	}
	if c.Spool.FlushIntervalMs <= 0 {
		c.Spool.FlushIntervalMs = 2000
	}
	if c.Spool.MaxBatchEvents <= 0 {
		c.Spool.MaxBatchEvents = 500
	}
	if c.Spool.HeartbeatIntervalSec <= 0 {
		c.Spool.HeartbeatIntervalSec = 30
	}
	if c.Suricata.PollIntervalMs <= 0 {
		c.Suricata.PollIntervalMs = 250
	}
	if c.Suricata.MaxLineBytes <= 0 {
		c.Suricata.MaxLineBytes = 1 << 20
	}
	if c.Neighbors.ResyncIntervalSec <= 0 {
		c.Neighbors.ResyncIntervalSec = 300
	}
	if c.AlertControl.MaxCoalesceKeys == 0 {
		c.AlertControl.MaxCoalesceKeys = DefaultMaxCoalesceKeys
	}
	if c.AlertControl.SyncIntervalSec <= 0 {
		c.AlertControl.SyncIntervalSec = DefaultAlertSyncIntervalSec
	}
	if c.Conntrack.ReceiveBufferBytes <= 0 {
		c.Conntrack.ReceiveBufferBytes = 4 << 20
	}
	if c.Conntrack.MaxQueuedEvents <= 0 {
		c.Conntrack.MaxQueuedEvents = 4096
	}
	if strings.TrimSpace(c.Leases.Format) == "" {
		c.Leases.Format = "auto"
	}
	if c.Leases.PollIntervalSec <= 0 {
		c.Leases.PollIntervalSec = 30
	}
	if strings.TrimSpace(c.DNSTap.SocketMode) == "" {
		c.DNSTap.SocketMode = "0660"
	}
	if c.DNSTap.MaxQueuedEvents <= 0 {
		c.DNSTap.MaxQueuedEvents = 8192
	}
}

func (c *AgentConfig) Validate() error {
	if err := c.validateServerURL(); err != nil {
		return err
	}
	for _, cidr := range c.LocalCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid local_cidr %q: %w", cidr, err)
		}
	}
	if err := c.AlertControl.Validate(); err != nil {
		return err
	}
	if err := c.PolicySync.Validate(); err != nil {
		return err
	}
	if err := c.Enforcement.Validate(c.PolicySync.Enabled); err != nil {
		return err
	}
	if err := c.Proxy.Validate(c.PolicySync.Enabled); err != nil {
		return err
	}
	if err := c.Export.Validate(c.PolicySync.Enabled); err != nil {
		return err
	}
	h := c.Health
	if h.ErrorWindowSec < 0 || h.MalformedMinCount < 0 || h.LossMinCount < 0 {
		return errors.New("health.error_window_sec, malformed_min_count and loss_min_count must not be negative")
	}
	if h.MalformedRatioPct < 0 || h.MalformedRatioPct > 100 || h.LossRatioPct < 0 || h.LossRatioPct > 100 {
		return errors.New("health.malformed_ratio_pct and loss_ratio_pct must be between 0 and 100")
	}
	if t := c.Suricata.CaptureDropThresholdPct; t < 0 || t > 100 {
		return fmt.Errorf("suricata.capture_drop_threshold_pct must be between 0 and 100 (got %v)", t)
	}
	if c.Suricata.CaptureDropMinPackets < 0 {
		return errors.New("suricata.capture_drop_min_packets must not be negative")
	}
	if c.Suricata.CaptureDropWindowSec < 0 {
		return errors.New("suricata.capture_drop_window_sec must not be negative")
	}
	if err := c.Suricata.validateEthernet(c.LocalCIDRs); err != nil {
		return err
	}
	if c.Leases.Enabled {
		switch strings.ToLower(strings.TrimSpace(c.Leases.Format)) {
		case "auto", "dnsmasq", "kea":
		default:
			return fmt.Errorf("leases.format must be auto, dnsmasq, or kea (got %q)", c.Leases.Format)
		}
		if strings.TrimSpace(c.Leases.Path) == "" {
			return errors.New("leases.path is required when leases.enabled is true")
		}
	}
	if c.DNSTap.Enabled {
		if strings.TrimSpace(c.DNSTap.ListenAddr) == "" {
			return errors.New("dnstap.listen_addr is required when dnstap.enabled is true")
		}
		if _, err := strconv.ParseUint(strings.TrimSpace(c.DNSTap.SocketMode), 8, 32); err != nil {
			return fmt.Errorf("dnstap.socket_mode must be an octal mode such as \"0660\" (got %q)", c.DNSTap.SocketMode)
		}
		if la := strings.TrimSpace(c.DNSTap.ListenAddr); strings.HasPrefix(la, "tcp://") && !c.DNSTap.AllowRemoteTCP {
			host, _, err := net.SplitHostPort(strings.TrimPrefix(la, "tcp://"))
			if err != nil {
				return fmt.Errorf("dnstap.listen_addr: %w", err)
			}
			if a, perr := netip.ParseAddr(strings.Trim(host, "[]")); !strings.EqualFold(host, "localhost") && (perr != nil || !a.Unmap().IsLoopback()) {
				return fmt.Errorf("dnstap.listen_addr %q must be loopback (dnstap is unauthenticated); use a unix socket or set dnstap.allow_remote_tcp", la)
			}
		}
	}
	return nil
}

func ResolveSecret(raw, envName string) string {
	if envName != "" {
		if v := os.Getenv(envName); v != "" {
			return v
		}
	}
	return raw
}

func ResolveTokenHash(raw, envName, shaHex string) (string, error) {
	if shaHex != "" {
		h := strings.ToLower(strings.TrimSpace(shaHex))
		if len(h) != 64 {
			return "", fmt.Errorf("invalid sha256 token hash length %d", len(h))
		}
		if _, err := hex.DecodeString(h); err != nil {
			return "", fmt.Errorf("invalid hex sha256 token hash: %w", err)
		}
		return h, nil
	}
	secret := ResolveSecret(raw, envName)
	if secret == "" {
		return "", nil
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:]), nil
}

// validateStaticHosts checks static_hosts identity, MACs and cidr_map prefixes.
func (c *ServerConfig) validateStaticHosts(knownNets map[string]struct{}) error {
	type netKey struct{ network, key string }
	seenIDs := map[netKey]struct{}{}
	macOwner := map[netKey]string{}
	cidrOwner := map[netKey]string{}
	for i, sh := range c.StaticHosts {
		id := strings.TrimSpace(sh.ID)
		if id == "" || strings.TrimSpace(sh.NetworkID) == "" {
			return fmt.Errorf("static_hosts[%d] id and network_id are required", i)
		}
		if strings.HasPrefix(id, UnknownHostPrefix) || strings.HasPrefix(id, MACHostPrefix) {
			return fmt.Errorf("static_hosts[%d] id %q uses a reserved prefix (%s / %s)", i, id, UnknownHostPrefix, MACHostPrefix)
		}
		if IsK8sWorkloadHostID(id) {
			return fmt.Errorf("static_hosts[%d] id %q has the reserved Kubernetes workload host id form (k8s-<slug>-<12 hex>)", i, id)
		}
		if len(knownNets) > 0 {
			if _, ok := knownNets[sh.NetworkID]; !ok {
				return fmt.Errorf("static_hosts[%d] references unknown network_id %q", i, sh.NetworkID)
			}
		}
		if sh.Context != nil {
			if err := hostctx.Normalize(sh.Context); err != nil {
				return fmt.Errorf("static_hosts[%d] (%s) context: %w", i, id, err)
			}
		}
		k := netKey{sh.NetworkID, id}
		if _, dup := seenIDs[k]; dup {
			return fmt.Errorf("duplicate static_hosts id %q in network %q", id, sh.NetworkID)
		}
		seenIDs[k] = struct{}{}
		for _, raw := range sh.AllMACs() {
			norm, ok := domain.NormalizeUnicastMAC(raw)
			if !ok {
				return fmt.Errorf("static_hosts[%d] (%s) invalid mac %q: want a 48-bit unicast, non-zero MAC", i, id, raw)
			}
			mk := netKey{sh.NetworkID, norm}
			if owner, dup := macOwner[mk]; dup && owner != id {
				return fmt.Errorf("static_hosts[%d] (%s) mac %s already assigned to %q", i, id, mk.key, owner)
			}
			macOwner[mk] = id
		}
		for _, raw := range sh.CIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("static_hosts[%d] (%s) invalid cidr %q: %w", i, id, raw, err)
			}
			if p.Addr().Is4In6() {
				return fmt.Errorf("static_hosts[%d] (%s) cidr %q: use a plain IPv4 prefix", i, id, raw)
			}
			ck := netKey{sh.NetworkID, p.Masked().String()}
			if owner, dup := cidrOwner[ck]; dup && owner != id {
				return fmt.Errorf("static_hosts[%d] (%s) cidr %s already mapped to %q", i, id, ck.key, owner)
			}
			cidrOwner[ck] = id
		}
	}
	return nil
}
