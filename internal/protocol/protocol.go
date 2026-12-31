package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const SchemaVersionV1 = "v1"

type EventKind string

const (
	EventKindDNSObservation EventKind = "dns_observation"
	EventKindL7Observation  EventKind = "l7_observation"
	EventKindFlowSummary    EventKind = "flow_summary"
	EventKindExternalSignal EventKind = "external_signal"
	EventKindSensorStats    EventKind = "sensor_stats"
	EventKindHostBinding    EventKind = "host_binding"
)

// IngestBatch is the versioned, replay-safe transport envelope sent by exitward-agent.
// Agent identity and network scope are derived strictly from authenticated credentials
// on the server, never trusted from the payload.
type IngestBatch struct {
	SchemaVersion string           `json:"schema_version"`
	BootEpoch     string           `json:"boot_epoch"`
	BatchSeq      int64            `json:"batch_seq"`
	PayloadSHA256 string           `json:"payload_sha256"`
	SentAt        time.Time        `json:"sent_at"`
	Events        []TelemetryEvent `json:"events"`
	Health        *AgentHealth     `json:"health,omitempty"`
}

type AgentHealth struct {
	AgentVersion   string `json:"agent_version"`
	SpoolBytes     int64  `json:"spool_bytes"`
	SpoolEvictions int64  `json:"spool_evictions"`
	Quarantined    int64  `json:"quarantined_batches"`
	ParseErrors    int64  `json:"parse_errors"`
	// CaptureDrops is the sensor's cumulative kernel drop counter (since
	// the sensor last started). Informational: health uses Capture's
	// windowed rate.
	CaptureDrops   int64 `json:"capture_drops"`
	CollectorLagMs int64 `json:"collector_lag_ms"`
	// Capture carries the windowed capture drop rate (added after v0.13.0).
	Capture *CaptureHealth `json:"capture,omitempty"`
	// Cumulative (since agent start) L2 alert control counters.
	DroppedAlerts      int64      `json:"dropped_alerts,omitempty"`
	CoalescedAlerts    int64      `json:"coalesced_alerts,omitempty"`
	EvictedAlertKeys   int64      `json:"evicted_alert_keys,omitempty"`
	AdapterStatuses    []Adapter  `json:"adapters,omitempty"`
	PolicyRevision     int64      `json:"policy_revision,omitempty"`
	PolicyStateVersion int64      `json:"policy_state_version,omitempty"`
	PolicyBundleSHA256 string     `json:"policy_bundle_sha256,omitempty"`
	PolicyValidUntil   *time.Time `json:"policy_valid_until,omitempty"`
	PolicyStatus       string     `json:"policy_status,omitempty"`
	// Phase 3B enforcement: revision the nft helper reports as applied, and the
	// revision whose two-phase commit the helper last acknowledged.
	InstalledRevision int64     `json:"installed_revision,omitempty"`
	AckedRevision     int64     `json:"acked_revision,omitempty"`
	ReportedAt        time.Time `json:"reported_at"`
}

type Adapter struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // "ok" | "degraded" | "error"
	LastError  string `json:"last_error,omitempty"`
	EventsRead int64  `json:"events_read"`
	// Drops counts notifications the adapter lost (e.g. conntrack ENOBUFS
	// overruns and queue overflow). Optional; AgentHealth is outside the payload hash.
	Drops int64 `json:"drops,omitempty"`
	// Reason explains a non-ok Status in operator terms (e.g. silence or a
	// recent drop rate). Optional; added after v0.13.0.
	Reason string `json:"reason,omitempty"`
	// LastEventAt is when the adapter last received data, if it tracks it.
	LastEventAt *time.Time `json:"last_event_at,omitempty"`
	// Clients is the number of connected producers for listening adapters
	// (dnstap). Nil when not applicable.
	Clients *int `json:"clients,omitempty"`
	// Counters holds informational cumulative counters (since agent start)
	// that no longer drive Status on their own.
	Counters map[string]int64 `json:"counters,omitempty"`
}

// CaptureHealth is the sensor capture drop rate over a trailing window,
// computed from cumulative kernel counters with sensor restarts handled.
type CaptureHealth struct {
	// Known is false until the window holds two readings.
	Known           bool    `json:"known"`
	WindowSec       int64   `json:"window_sec"`
	WindowPackets   int64   `json:"window_packets"`
	WindowDrops     int64   `json:"window_drops"`
	WindowDropRatio float64 `json:"window_drop_ratio"`
	// DropThreshold is the ratio at or above which the sensor adapter is
	// degraded.
	DropThreshold float64 `json:"drop_threshold,omitempty"`
	// DropMinPackets is the minimum number of dropped packets in the
	// window before the ratio degrades the adapter.
	DropMinPackets int64 `json:"drop_min_packets,omitempty"`
	KernelPackets  int64 `json:"kernel_packets"`
	KernelDrops    int64 `json:"kernel_drops"`
	Restarts       int64 `json:"sensor_restarts,omitempty"`
	// Stale is true when the newest reading is older than the window
	// (stats stopped arriving); the rate is then unknown.
	Stale        bool       `json:"stale,omitempty"`
	LastSampleAt *time.Time `json:"last_sample_at,omitempty"`
}

type TelemetryEvent struct {
	Kind             EventKind               `json:"kind"`
	EventID          string                  `json:"event_id"`
	SensorInstanceID string                  `json:"sensor_instance_id"`
	SensorRunID      string                  `json:"sensor_run_id,omitempty"`
	SensorFlowID     string                  `json:"sensor_flow_id,omitempty"` // lossless decimal/hex string
	CapturePoint     string                  `json:"capture_point,omitempty"`
	ObservedAt       time.Time               `json:"observed_at"`
	DNS              *DNSObservation         `json:"dns,omitempty"`
	L7               *L7Observation          `json:"l7,omitempty"`
	Flow             *FlowSummary            `json:"flow,omitempty"`
	Signal           *ExternalSignal         `json:"signal,omitempty"`
	Stats            *SensorStats            `json:"stats,omitempty"`
	HostBinding      *HostBindingObservation `json:"host_binding,omitempty"`
}

type HostBindingObservation struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Interface string `json:"interface,omitempty"`
	State     string `json:"state,omitempty"`
	// InitialDump marks entries from the agent's startup RTM_GETNEIGH dump.
	// Their ObservedAt is backdated so pre-startup in-flight flows resolve.
	InitialDump bool `json:"initial_dump,omitempty"`
	// Hostname is an optional client-supplied name (e.g. from a DHCP lease).
	// Servers must pass it through SanitizeHostname before use.
	Hostname string `json:"hostname,omitempty"`
	// Withdrawn marks the end of the binding (e.g. an expired or released
	// DHCP lease): the server closes the owner's open binding for IP instead
	// of opening one. Withdrawals never create hosts.
	Withdrawn bool `json:"withdrawn,omitempty"`
}

// MaxHostnameLen bounds DHCP/lease-derived hostnames.
const MaxHostnameLen = 64

// SanitizeHostname returns a trimmed, bounded hostname label, or ok=false when
// raw is empty, the dnsmasq "*" wildcard, longer than MaxHostnameLen, or
// contains anything other than ASCII letters, digits, '-', '_' and '.'.
func SanitizeHostname(raw string) (string, bool) {
	s := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if s == "" || s == "*" || len(s) > MaxHostnameLen {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return "", false
		}
	}
	if s[0] == '.' || s[0] == '-' {
		return "", false
	}
	return s, true
}

type DNSObservation struct {
	ClientIP   string   `json:"client_ip"`
	ResolverIP string   `json:"resolver_ip,omitempty"`
	QName      string   `json:"qname"`
	RRType     string   `json:"rrtype,omitempty"`
	RCode      string   `json:"rcode,omitempty"`
	Answers    []DNSRR  `json:"answers,omitempty"`
	CNAMEChain []string `json:"cname_chain,omitempty"`
	View       string   `json:"view,omitempty"`
}

type DNSRR struct {
	Owner  string `json:"owner,omitempty"`
	RRType string `json:"rrtype"`
	RData  string `json:"rdata"`
	TTLSec int    `json:"ttl_sec"`
}

type L7Observation struct {
	SrcIP      string `json:"src_ip"`
	SrcPort    int    `json:"src_port,omitempty"`
	DstIP      string `json:"dst_ip"`
	DstPort    int    `json:"dst_port"`
	L4Proto    string `json:"l4_proto"`  // "tcp" | "udp"
	AppProto   string `json:"app_proto"` // "tls" | "quic" | "http"
	SNI        string `json:"sni,omitempty"`
	HTTPHost   string `json:"http_host,omitempty"`
	HTTPMethod string `json:"http_method,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	TLSVersion string `json:"tls_version,omitempty"`
	JA4        string `json:"ja4,omitempty"`
	HasSNI     *bool  `json:"has_sni,omitempty"`
	TxID       int64  `json:"tx_id,omitempty"`
}

type FlowSummary struct {
	SrcIP       string    `json:"src_ip"`
	SrcPort     int       `json:"src_port,omitempty"`
	DstIP       string    `json:"dst_ip"`
	DstPort     int       `json:"dst_port"`
	L4Proto     string    `json:"l4_proto"`
	AppProto    string    `json:"app_proto,omitempty"`
	BytesOut    int64     `json:"bytes_out"`
	BytesIn     int64     `json:"bytes_in"`
	DurationSec int       `json:"duration_sec"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	State       string    `json:"state"` // "active" | "closed"
	// Optional conntrack enrichment. All fields are omitempty so flows that
	// do not set them (e.g. Suricata EVE) keep a byte-identical JSON encoding
	// and therefore an unchanged payload_sha256.
	PacketsOut    int64  `json:"packets_out,omitempty"`
	PacketsIn     int64  `json:"packets_in,omitempty"`
	TCPState      string `json:"tcp_state,omitempty"`      // Linux TCP_CONNTRACK_* name, e.g. "ESTABLISHED"
	NATTranslated bool   `json:"nat_translated,omitempty"` // reply tuple != inverse(original tuple)
}

type ExternalSignal struct {
	Source              string            `json:"source"`      // "suricata" | "crowdsec" | "generic"
	SignalType          string            `json:"signal_type"` // "ids_alert" | "decision" | "ioc"
	SrcIP               string            `json:"src_ip,omitempty"`
	SrcPort             int               `json:"src_port,omitempty"`
	DstIP               string            `json:"dst_ip,omitempty"`
	DstPort             int               `json:"dst_port,omitempty"`
	L4Proto             string            `json:"l4_proto,omitempty"`
	Indicator           string            `json:"indicator,omitempty"`
	Domain              string            `json:"domain,omitempty"`
	DomainSource        string            `json:"domain_source,omitempty"`
	Severity            string            `json:"severity"` // "info" | "medium" | "high" | "critical"
	SignatureOrScenario string            `json:"signature_or_scenario"`
	Category            string            `json:"category,omitempty"`
	Action              string            `json:"action,omitempty"`
	Metadata            map[string]string `json:"metadata,omitempty"`
}

type SensorStats struct {
	CaptureDrops   int64 `json:"capture_drops"`
	CapturePackets int64 `json:"capture_packets"`
}

type IngestResponse struct {
	Accepted      bool   `json:"accepted"`
	Duplicate     bool   `json:"duplicate"`
	BatchSeq      int64  `json:"batch_seq"`
	Processed     int    `json:"processed"`
	Dropped       int    `json:"dropped"`
	ServerTimeUTC string `json:"server_time_utc"`
}

// ComputeEventsHash deterministically hashes the canonical JSON encoding of events.
func ComputeEventsHash(events []TelemetryEvent) (string, error) {
	b, err := json.Marshal(events)
	if err != nil {
		return "", fmt.Errorf("marshal events for hash: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Validate checks envelope invariants, event bounds, and payload integrity before any DB claim.
func (b *IngestBatch) Validate(maxEvents, maxDNSAnswers int) error {
	if b.SchemaVersion != SchemaVersionV1 {
		return fmt.Errorf("unsupported schema_version %q", b.SchemaVersion)
	}
	if b.BootEpoch == "" || len(b.BootEpoch) > 128 {
		return errors.New("boot_epoch is required and <= 128 chars")
	}
	if b.BatchSeq <= 0 {
		return errors.New("batch_seq must be positive")
	}
	if maxEvents > 0 && len(b.Events) > maxEvents {
		return fmt.Errorf("batch event count %d exceeds limit %d", len(b.Events), maxEvents)
	}
	if maxDNSAnswers <= 0 {
		maxDNSAnswers = 64
	}
	for i, ev := range b.Events {
		switch ev.Kind {
		case EventKindDNSObservation:
			if ev.DNS != nil && len(ev.DNS.Answers) > maxDNSAnswers {
				return fmt.Errorf("event[%d] dns answers %d exceeds limit %d", i, len(ev.DNS.Answers), maxDNSAnswers)
			}
		case EventKindL7Observation:
			if ev.L7 != nil && (ev.L7.DstPort < 0 || ev.L7.DstPort > 65535) {
				return fmt.Errorf("event[%d] invalid l7 dst_port %d", i, ev.L7.DstPort)
			}
		case EventKindFlowSummary:
			if ev.Flow != nil && (ev.Flow.DstPort < 0 || ev.Flow.DstPort > 65535 || ev.Flow.BytesOut < 0 || ev.Flow.BytesIn < 0 || ev.Flow.PacketsOut < 0 || ev.Flow.PacketsIn < 0) {
				return fmt.Errorf("event[%d] invalid flow fields", i)
			}
		case EventKindExternalSignal, EventKindSensorStats:
		case EventKindHostBinding:
			if ev.HostBinding == nil || ev.HostBinding.IP == "" || ev.HostBinding.MAC == "" {
				return fmt.Errorf("event[%d] invalid host_binding fields", i)
			}
			// Malformed hostnames are ignored server-side (SanitizeHostname); only
			// bound the wire size here so a buggy agent cannot wedge its spool.
			if len(ev.HostBinding.Hostname) > 255 {
				return fmt.Errorf("event[%d] host_binding hostname too long", i)
			}
		default:
			return fmt.Errorf("event[%d] unsupported kind %q", i, ev.Kind)
		}
	}
	expected, err := ComputeEventsHash(b.Events)
	if err != nil {
		return err
	}
	if b.PayloadSHA256 == "" {
		return errors.New("payload_sha256 is required")
	}
	if b.PayloadSHA256 != expected {
		return errors.New("payload_sha256 mismatch")
	}
	return nil
}
