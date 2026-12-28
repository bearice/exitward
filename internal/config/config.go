package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	ListenAddr     string              `yaml:"listen_addr"`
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
}

type TriageConfig struct {
	IgnoreAlertSIDs        []int            `yaml:"ignore_alert_sids"`
	SuppressZeroReplyRawIP bool             `yaml:"suppress_zero_reply_raw_ip"`
	RawIPLowRiskPorts      []PortRule       `yaml:"raw_ip_low_risk_ports"`
	ExemptFlows            []FlowExemptRule `yaml:"exempt_flows"`
}

type PortRule struct {
	Proto   string `yaml:"proto"`    // "tcp" | "udp" | "icmp" | "icmpv6" | "any"
	DstPort int    `yaml:"dst_port"` // exact destination port (0 for icmp/icmpv6)
}

type FlowExemptRule struct {
	NetworkID    string `yaml:"network_id"`
	HostID       string `yaml:"host_id"`       // optional; empty matches any host in network_id
	Proto        string `yaml:"proto"`         // "tcp" | "udp" | "icmp" | "icmpv6" | "any"
	SrcPorts     []int  `yaml:"src_ports"`     // optional; if non-empty, flow src_port must match
	DstPorts     []int  `yaml:"dst_ports"`     // optional; if non-empty, flow dst_port must match
	SkipBaseline *bool  `yaml:"skip_baseline"` // nil defaults to true (prevents P2P cardinality overflow)
	Reason       string `yaml:"reason"`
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
	ID            string   `yaml:"id"`
	NetworkID     string   `yaml:"network_id"`
	DisplayName   string   `yaml:"display_name"`
	Role          string   `yaml:"role"`
	Mode          string   `yaml:"mode"`
	Protected     bool     `yaml:"protected"`
	AgentAutonomy string   `yaml:"agent_autonomy"`
	Notes         string   `yaml:"notes"`
	IPs           []string `yaml:"ips"`
	MAC           string   `yaml:"mac"`
}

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
	DedupWindowSec int             `yaml:"dedup_window_sec"`
	MinSeverity    string          `yaml:"min_severity"`
	SMTP           SMTPConfig      `yaml:"smtp"`
	Webhooks       []WebhookConfig `yaml:"webhooks"`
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
	TimeoutSec           int    `yaml:"timeout_sec"`
	MaxOutputTokens      int    `yaml:"max_output_tokens"`
	DailyBudgetRequests  int    `yaml:"daily_budget_requests"`
}

type AgentConfig struct {
	ServerURL        string             `yaml:"server_url"`
	Token            string             `yaml:"token"`
	TokenEnv         string             `yaml:"token_env"`
	SensorInstanceID string             `yaml:"sensor_instance_id"`
	CapturePoint     string             `yaml:"capture_point"`
	LocalCIDRs       []string           `yaml:"local_cidrs"`
	Spool            SpoolConfig        `yaml:"spool"`
	Suricata         SuricataConfig     `yaml:"suricata"`
	Neighbors        NeighborSyncConfig `yaml:"neighbors"`
}

type NeighborSyncConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Interfaces      []string `yaml:"interfaces"`
	PollIntervalSec int      `yaml:"poll_interval_sec"`
	IPBinary        string   `yaml:"ip_binary"`
}

type SpoolConfig struct {
	Dir                  string `yaml:"dir"`
	MaxBytes             int64  `yaml:"max_bytes"`
	MaxBatchBytes        int64  `yaml:"max_batch_bytes"`
	FlushIntervalMs      int    `yaml:"flush_interval_ms"`
	MaxBatchEvents       int    `yaml:"max_batch_events"`
	HeartbeatIntervalSec int    `yaml:"heartbeat_interval_sec"`
}

type SuricataConfig struct {
	Enabled        bool   `yaml:"enabled"`
	EvePath        string `yaml:"eve_path"`
	PollIntervalMs int    `yaml:"poll_interval_ms"`
	MaxLineBytes   int    `yaml:"max_line_bytes"`
	StartAtEnd     bool   `yaml:"start_at_end"`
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
}

func (c *ServerConfig) Validate() error {
	switch c.Database.Driver {
	case "sqlite", "postgres":
	default:
		return fmt.Errorf("unsupported database.driver %q (want sqlite or postgres)", c.Database.Driver)
	}
	if strings.TrimSpace(c.Database.DSN) == "" {
		return errors.New("database.dsn is required")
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
		if len(ef.SrcPorts) == 0 && len(ef.DstPorts) == 0 && strings.TrimSpace(ef.Proto) == "" {
			return fmt.Errorf("triage.exempt_flows[%d] must specify proto, src_ports, or dst_ports", i)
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
	if c.Neighbors.PollIntervalSec <= 0 {
		c.Neighbors.PollIntervalSec = 30
	}
	if c.Neighbors.IPBinary == "" {
		c.Neighbors.IPBinary = "ip"
	}
}

func (c *AgentConfig) Validate() error {
	if strings.TrimSpace(c.ServerURL) == "" {
		return errors.New("server_url is required")
	}
	for _, cidr := range c.LocalCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid local_cidr %q: %w", cidr, err)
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
