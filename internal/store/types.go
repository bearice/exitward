package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrNotFound        = errors.New("record not found")
	ErrPayloadMismatch = errors.New("ingest batch sequence reused with different payload hash")
	ErrBatchInProgress = errors.New("ingest batch is already in progress")
	ErrBatchPruned     = errors.New("ingest batch sequence already finalized and pruned beyond replay window")
	ErrOverlapBinding  = errors.New("overlapping host address binding interval")
	ErrMigrationDrift  = errors.New("migration checksum mismatch")

	// Phase 2 transactional policy-write errors.
	ErrStateConflict       = errors.New("network state_version changed concurrently")
	ErrIdempotencyConflict = errors.New("idempotency key reused with a different request digest")
	ErrStaleReview         = errors.New("review item changed (version or evidence_digest mismatch) or is no longer active")
	ErrNonceReused         = errors.New("confirmation token already consumed")

	// ErrBindingConflict: an IP / MAC / CIDR an operator tried to assign is
	// already owned by (or overlaps one owned by) another host.
	ErrBindingConflict = errors.New("binding is owned by another host")
	// ErrHostExists: create_host with an id already present in the network.
	ErrHostExists = errors.New("host already exists")
)

type AgentRecord struct {
	ID                string `json:"id"`
	NetworkID         string `json:"network_id"`
	Name              string `json:"name"`
	Role              string `json:"role"`
	DesiredRevision   int64  `json:"desired_revision"`
	InstalledRevision int64  `json:"installed_revision"`
	AckedRevision     int64  `json:"acked_revision"`
	// LastHeartbeatAt is the server receive time of the latest batch
	// carrying a health report (never the agent's reported_at).
	LastHeartbeatAt time.Time `json:"last_heartbeat_at"`
	HealthJSON      string    `json:"health_json"`
	// LostAt (migration 0015) is when the server's liveness monitor declared
	// this gateway lost; LostLastHeartbeatAt is the last heartbeat received
	// before that outage. Both are nil when the gateway is not lost and are
	// cleared by the monitor after the first heartbeat that follows.
	LostAt              *time.Time `json:"lost_at,omitempty"`
	LostLastHeartbeatAt *time.Time `json:"lost_last_heartbeat_at,omitempty"`
	// HeartbeatSeq counts received heartbeats; LostHeartbeatSeq is its value
	// when the gateway was declared lost (internal, migration 0015).
	HeartbeatSeq     int64  `json:"-"`
	LostHeartbeatSeq *int64 `json:"-"`
}

type HostRecord struct {
	ID            string `json:"id"`
	NetworkID     string `json:"network_id"`
	DisplayName   string `json:"display_name"`
	Role          string `json:"role"`
	Mode          string `json:"mode"`
	Protected     bool   `json:"protected"`
	AgentAutonomy string `json:"agent_autonomy"`
	Notes         string `json:"notes"`
	// L7Inspect (migration 0014) selects optional per-host TPROXY L7
	// inspection: "" inherits the gateway proxy.default_inspect, "none" is
	// DNS-resolved allow sets only, "tls_sni" adds TPROXY TLS-SNI checks.
	L7Inspect string `json:"l7_inspect,omitempty"`
	// NameSource is who owns DisplayName: config | auto | dhcp | operator.
	NameSource string    `json:"name_source,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`

	// Structured advisory host context (migration 0008). Context is the
	// canonical stored JSON object; it is only populated by single-host
	// reads (GetHost, GetHostSummary, CurrentHost, review detail) so list
	// responses stay compact. ContextVersion 0 means never edited at
	// runtime (static_hosts YAML seeding still owns context and notes).
	Context          json.RawMessage `json:"context,omitempty"`
	ContextVersion   int64           `json:"context_version"`
	ContextUpdatedAt *time.Time      `json:"context_updated_at,omitempty"`
	ContextUpdatedBy string          `json:"context_updated_by,omitempty"`
}

type HostSummary struct {
	HostRecord
	ActiveIPs  []string `json:"active_ips"`
	ActiveMACs []string `json:"active_macs,omitempty"`
	// Operator-managed (or static_hosts-seeded) bindings, populated by
	// single-host reads (GetHostSummary): open static_inventory IPs, MAC
	// ownership entries (host_mac_aliases with source static_inventory /
	// operator) and CIDR-mapped prefixes (host_cidr_bindings), each sorted.
	StaticIPs      []string `json:"static_ips,omitempty"`
	MACs           []string `json:"macs,omitempty"`
	CIDRs          []string `json:"cidrs,omitempty"`
	BaselineCount  int      `json:"baseline_count"`
	PendingReviews int      `json:"pending_reviews"`
}

type AddressBinding struct {
	ID        string     `json:"id"`
	NetworkID string     `json:"network_id"`
	IP        string     `json:"ip"`
	HostID    string     `json:"host_id"`
	MAC       string     `json:"mac,omitempty"`
	Source    string     `json:"source"`
	ValidFrom time.Time  `json:"valid_from"`
	ValidTo   *time.Time `json:"valid_to,omitempty"`
	// SupersedeProvisional lets this binding take over an address currently
	// held by a provisional unknown-* host even when the provisional binding
	// started at or after ValidFrom (e.g. a backdated neighbor dump arriving
	// after a cold-start packet). Provisional bindings that start at/after
	// ValidFrom are deleted; ones that started earlier are closed at ValidFrom.
	SupersedeProvisional bool `json:"-"`
	// ExtendOpenBackward lets an open-ended binding observed earlier than
	// the same host's current open binding move that binding's valid_from
	// back to ValidFrom (instead of being a no-op), provided no other
	// non-provisional binding of the IP overlaps the gap. Provisional
	// unknown-* bindings in the gap are superseded when SupersedeProvisional
	// is also set. Only an existing "observed" binding with a compatible MAC
	// (blank, or equal to MAC) is ever extended; see CanExtendOpenBackward.
	ExtendOpenBackward bool `json:"-"`
}

// CanExtendOpenBackward reports whether b may move the same host's existing
// open binding (existingSource, existingMAC, existingFrom) back to
// b.ValidFrom. Static-inventory / operator / merge bindings are never
// rewritten (their valid_from is the operator's effective assignment time),
// and an observation of a different MAC never extends another MAC's sighting.
func CanExtendOpenBackward(b AddressBinding, existingSource, existingMAC string, existingFrom time.Time) bool {
	if !b.ExtendOpenBackward || b.ValidTo != nil || !existingFrom.After(b.ValidFrom) {
		return false
	}
	if existingSource != "observed" {
		return false
	}
	return existingMAC == "" || existingMAC == b.MAC
}

type DNSObservationRecord struct {
	ID           string    `json:"id"`
	AgentID      string    `json:"agent_id"`
	NetworkID    string    `json:"network_id"`
	HostID       string    `json:"host_id"`
	ClientIP     string    `json:"client_ip"`
	ResolverIP   string    `json:"resolver_ip,omitempty"`
	SensorSource string    `json:"sensor_source"`
	QName        string    `json:"qname"`
	RRType       string    `json:"rrtype"`
	RCode        string    `json:"rcode"`
	ResolvedIP   string    `json:"resolved_ip,omitempty"`
	CNAMEJSON    string    `json:"cname_chain_json"`
	DNSTTLSec    int       `json:"dns_ttl_sec"`
	ObservedAt   time.Time `json:"observed_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type FlowSummaryRecord struct {
	ID               string    `json:"id"`
	AgentID          string    `json:"agent_id"`
	SensorInstanceID string    `json:"sensor_instance_id"`
	SensorRunID      string    `json:"sensor_run_id"`
	SensorFlowID     string    `json:"sensor_flow_id"`
	CapturePoint     string    `json:"capture_point,omitempty"`
	NetworkID        string    `json:"network_id"`
	HostID           string    `json:"host_id"`
	SrcIP            string    `json:"src_ip"`
	SrcPort          int       `json:"src_port"`
	DstIP            string    `json:"dst_ip"`
	L4Proto          string    `json:"l4_proto"`
	DstPort          int       `json:"dst_port"`
	SNI              string    `json:"sni,omitempty"`
	HTTPHost         string    `json:"http_host,omitempty"`
	MatchedDomain    string    `json:"matched_domain,omitempty"`
	AppProto         string    `json:"app_proto,omitempty"`
	BytesOut         int64     `json:"bytes_out"`
	BytesIn          int64     `json:"bytes_in"`
	DurationSec      int       `json:"duration_sec"`
	StartedAt        time.Time `json:"started_at"`
	EndedAt          time.Time `json:"ended_at"`
	State            string    `json:"state"`
}

type FlowUpsertResult struct {
	Inserted bool // true when this upsert created the flow row (first sighting)
	// PrevDurationSec is the stored duration before this upsert (0 when
	// inserted), so callers can detect duration threshold transitions.
	PrevDurationSec int
	DeltaBytesOut   int64
	DeltaBytesIn    int64
	ExistingDomain  string
}

type ExternalSignalRecord struct {
	ID                  string    `json:"id"`
	AgentID             string    `json:"agent_id"`
	SensorInstanceID    string    `json:"sensor_instance_id"`
	SensorRunID         string    `json:"sensor_run_id"`
	SourceEventID       string    `json:"source_event_id"`
	NetworkID           string    `json:"network_id"`
	HostID              string    `json:"host_id,omitempty"`
	Source              string    `json:"source"`
	SignalType          string    `json:"signal_type"`
	SensorFlowID        string    `json:"sensor_flow_id,omitempty"`
	Indicator           string    `json:"indicator,omitempty"`
	Domain              string    `json:"domain,omitempty"`
	DomainSource        string    `json:"domain_source,omitempty"`
	Severity            string    `json:"severity"`
	SignatureOrScenario string    `json:"signature_or_scenario"`
	RawSummaryJSON      string    `json:"raw_summary_json"`
	ObservedAt          time.Time `json:"observed_at"`
	// SuppressedBy is the signal_suppressions.id (or "config:ignore_alert_sids")
	// that silenced review/alert creation for this signal; empty when not suppressed.
	SuppressedBy string `json:"suppressed_by,omitempty"`
}

// SuppressedByConfigSIDs marks signals silenced by static triage.ignore_alert_sids.
const SuppressedByConfigSIDs = "config:ignore_alert_sids"

// SignalSuppressionRecord is a control-plane triage rule that silences review
// and notification creation for matching external signals. It never alters
// egress policy (policy_rules / signed revisions).
type SignalSuppressionRecord struct {
	ID          string     `json:"id"`
	NetworkID   string     `json:"network_id"`
	Source      string     `json:"source"`
	MatchKind   string     `json:"match_kind"` // "sid" | "scenario_exact" | "signature_prefix"
	MatchValue  string     `json:"match_value"`
	ScopeType   string     `json:"scope_type"` // "host" | "role" | "network"
	ScopeID     string     `json:"scope_id"`
	TargetType  string     `json:"target_type"` // "domain_exact" | "domain_suffix" | "ip" | "any"
	TargetValue string     `json:"target_value"`
	L4Proto     string     `json:"l4_proto"`
	DstPort     int        `json:"dst_port"`
	Reason      string     `json:"reason"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
	HitCount    int64      `json:"hit_count"`
	LastHitAt   *time.Time `json:"last_hit_at,omitempty"`
}

// IsActiveAt reports whether the suppression silences signals at now.
func (r SignalSuppressionRecord) IsActiveAt(now time.Time) bool {
	if r.RevokedAt != nil {
		return false
	}
	return r.ExpiresAt == nil || now.Before(*r.ExpiresAt)
}

// SignalSuppressionQuery filters ListSignalSuppressions.
type SignalSuppressionQuery struct {
	NetworkIDs      []string
	HostID          string // optional: only host-scoped suppressions for this host
	IncludeInactive bool   // include revoked and expired suppressions
	Now             time.Time
	Limit           int
}

type BaselineRecord struct {
	ID                 string    `json:"id"`
	NetworkID          string    `json:"network_id"`
	HostID             string    `json:"host_id"`
	TargetType         string    `json:"target_type"`
	Target             string    `json:"target"`
	ETLDPlusOne        string    `json:"etld_plus_one"`
	L4Proto            string    `json:"l4_proto"`
	DstPort            int       `json:"dst_port"`
	SignalSources      string    `json:"signal_sources"`
	FirstSeen          time.Time `json:"first_seen"`
	LastSeen           time.Time `json:"last_seen"`
	HitCount           int64     `json:"hit_count"`
	BytesOutTotal      int64     `json:"bytes_out_total"`
	BytesInTotal       int64     `json:"bytes_in_total"`
	MaxFlowDurationSec int       `json:"max_flow_duration_sec"`
	BeaconScore        float64   `json:"beacon_score"`
	// ExemptOnly is true while every sighting of this key matched a
	// baseline-only flow exemption. Any eligible (non-exempt) sighting clears
	// it permanently. Asynchronous enrichment fan-out requires it false, so
	// source-port-scoped exemptions (not recorded in the aggregate baseline)
	// are honoured.
	ExemptOnly bool `json:"exempt_only,omitempty"`
}

type ReviewItemRecord struct {
	ID              string     `json:"id"`
	NetworkID       string     `json:"network_id"`
	HostID          string     `json:"host_id"`
	TargetType      string     `json:"target_type"`
	Target          string     `json:"target"`
	L4Proto         string     `json:"l4_proto"`
	DstPort         int        `json:"dst_port"`
	TriggerReasons  []string   `json:"trigger_reasons"`
	Status          string     `json:"status"`
	RiskScore       int        `json:"risk_score"`
	Version         int64      `json:"version"`
	EvidenceDigest  string     `json:"evidence_digest"`
	EvidenceJSON    string     `json:"evidence_json"`
	OccurrenceCount int64      `json:"occurrence_count"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy      string     `json:"resolved_by,omitempty"`
	Resolution      string     `json:"resolution,omitempty"`
	ResolutionNote  string     `json:"resolution_note,omitempty"`
	// LastOccurrenceAt is the event time of the newest real sighting: set on
	// creation and advanced only when occurrence_count increments (never by
	// enrichment refreshes or triage/status updates, which move updated_at).
	LastOccurrenceAt *time.Time `json:"last_occurrence_at,omitempty"`
}

// ActiveReviewStatuses are the non-terminal review states covered by the partial unique index.
var ActiveReviewStatuses = []string{"new", "enriching", "agent_triaged", "needs_human"}

func IsActiveReviewStatus(s string) bool {
	for _, v := range ActiveReviewStatuses {
		if v == s {
			return true
		}
	}
	return false
}

type AssessmentRecord struct {
	ID                string    `json:"id"`
	ReviewItemID      string    `json:"review_item_id"`
	ActorType         string    `json:"actor_type"`
	ActorID           string    `json:"actor_id"`
	Provider          string    `json:"provider"`
	ModelName         string    `json:"model_name"`
	PromptVersion     string    `json:"prompt_version"`
	EvidenceDigest    string    `json:"evidence_digest"`
	RecommendedAction string    `json:"recommended_action"`
	RiskScore         int       `json:"risk_score"`
	Confidence        float64   `json:"confidence"`
	Reasoning         string    `json:"reasoning"`
	EvidenceRefsJSON  string    `json:"evidence_refs_json"`
	CreatedAt         time.Time `json:"created_at"`
}

type ReviewDetail struct {
	Item            ReviewItemRecord       `json:"item"`
	Host            *HostRecord            `json:"host,omitempty"`
	Assessments     []AssessmentRecord     `json:"assessments"`
	ExternalSignals []ExternalSignalRecord `json:"external_signals"`
	Enrichment      *EnrichmentRecord      `json:"enrichment,omitempty"`
	// ExternalSignalsMatch records how ExternalSignals were correlated to
	// the review item inside the review window: "target" (indicator/domain/
	// dst_ip equals the review target), "sensor_flow_id" (same sensor flow as
	// the review evidence's sensor_flow_id), or "none" (no correlated
	// signal; unrelated host-wide or same-port signals are omitted).
	ExternalSignalsMatch string `json:"external_signals_match"`
	// ResolvedDomains (raw_ip reviews only) lists distinct qnames that any
	// host of the review's network resolved to the target IP within
	// ReverseDNSWindow, newest first, at most ReverseDNSMaxDomains.
	ResolvedDomains []string `json:"resolved_domains,omitempty"`
}

type PolicyRuleRecord struct {
	ID        string     `json:"id"`
	NetworkID string     `json:"network_id"`
	ScopeType string     `json:"scope_type"`
	ScopeID   string     `json:"scope_id"`
	Action    string     `json:"action"`
	MatchType string     `json:"match_type"`
	Pattern   string     `json:"pattern"`
	L4Proto   string     `json:"l4_proto"`
	DstPort   int        `json:"dst_port"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedBy string     `json:"created_by"`
	Reason    string     `json:"reason"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// Phase 2
	Kind         string     `json:"kind"` // "permanent" | "temp_grant"
	ExpiredAt    *time.Time `json:"expired_at,omitempty"`
	ReviewItemID string     `json:"review_item_id,omitempty"`
}

// IsActiveAt reports whether the rule participates in effective policy at now.
func (r PolicyRuleRecord) IsActiveAt(now time.Time) bool {
	if !r.Enabled || r.RevokedAt != nil || r.ExpiredAt != nil {
		return false
	}
	return r.ExpiresAt == nil || now.Before(*r.ExpiresAt)
}

type PolicyAuditRecord struct {
	ID             string    `json:"id"`
	NetworkID      string    `json:"network_id"`
	Revision       int64     `json:"revision"`
	ActorType      string    `json:"actor_type"`
	ActorID        string    `json:"actor_id"`
	TokenID        string    `json:"token_id"`
	RequestID      string    `json:"request_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	Action         string    `json:"action"`
	TargetRef      string    `json:"target_ref"`
	OldValueJSON   string    `json:"old_value_json"`
	NewValueJSON   string    `json:"new_value_json"`
	Reason         string    `json:"reason"`
	CreatedAt      time.Time `json:"created_at"`
	AssessmentID   string    `json:"assessment_id,omitempty"`
	ProposalHash   string    `json:"proposal_hash,omitempty"`
}

type IdempotencyRecord struct {
	Principal      string    `json:"principal"`
	NetworkID      string    `json:"network_id"`
	Operation      string    `json:"operation"`
	IdempotencyKey string    `json:"idempotency_key"`
	RequestDigest  string    `json:"request_digest"`
	ResponseJSON   string    `json:"response_json"`
	CreatedAt      time.Time `json:"created_at"`
}

// PolicyRevisionRecord is an immutable desired-policy snapshot signed with
// Ed25519 and (since migration 0016) ML-DSA-65 over the same payload bytes.
// Rows written before 0016 have empty ML-DSA-65 fields.
type PolicyRevisionRecord struct {
	NetworkID        string    `json:"network_id"`
	Revision         int64     `json:"revision"`
	StateVersion     int64     `json:"state_version"`
	ContentSHA256    string    `json:"content_sha256"`
	SHA256           string    `json:"sha256"`
	SignatureEd25519 string    `json:"signature_ed25519"`
	KeyID            string    `json:"key_id"`
	SignatureMLDSA65 string    `json:"signature_mldsa65,omitempty"`
	MLDSA65KeyID     string    `json:"mldsa65_key_id,omitempty"`
	PayloadJSON      string    `json:"payload_json"`
	IssuedAt         time.Time `json:"issued_at"`
	ValidUntil       time.Time `json:"valid_until"`
}

// SigningKeyRecord is one policy signing key the server has used.
type SigningKeyRecord struct {
	Algorithm    string     `json:"algorithm"`
	KeyID        string     `json:"key_id"`
	PublicKeyB64 string     `json:"public_key_b64"`
	FirstUsedAt  time.Time  `json:"first_used_at"`
	RetiredAt    *time.Time `json:"retired_at,omitempty"`
}

type PolicyOutboxRecord struct {
	ID          string     `json:"id"`
	NetworkID   string     `json:"network_id"`
	Revision    int64      `json:"revision"`
	SHA256      string     `json:"sha256"`
	Status      string     `json:"status"` // "pending" | "published"
	CreatedAt   time.Time  `json:"created_at"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
}

type EnrichmentRecord struct {
	TargetType    string     `json:"target_type"`
	Target        string     `json:"target"`
	Status        string     `json:"status"` // "pending" | "fresh" | "stale" | "unavailable"
	RDAPServer    string     `json:"rdap_server,omitempty"`
	RegisteredAt  *time.Time `json:"registered_at,omitempty"`
	DomainAgeDays *int       `json:"domain_age_days,omitempty"`
	Registrar     string     `json:"registrar,omitempty"`
	ASN           string     `json:"asn,omitempty"`
	Org           string     `json:"org,omitempty"`
	TIMatchesJSON string     `json:"ti_matches_json"`
	LastError     string     `json:"last_error,omitempty"`
	FetchedAt     time.Time  `json:"fetched_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
}

// BaselineKey identifies one egress_baselines row.
type BaselineKey struct {
	NetworkID  string
	HostID     string
	TargetType string
	Target     string
	L4Proto    string
	DstPort    int
}

// BeaconStats is the Welford inter-arrival accumulator stored per baseline.
type BeaconStats struct {
	Samples     int64      `json:"samples"`
	MeanSec     float64    `json:"mean_sec"`
	M2          float64    `json:"m2"`
	LastStart   *time.Time `json:"last_start,omitempty"`
	BeaconScore float64    `json:"beacon_score"`
}

type AlertOutboxRecord struct {
	ID           string     `json:"id"`
	NetworkID    string     `json:"network_id"`
	ReviewItemID string     `json:"review_item_id"`
	DedupKey     string     `json:"dedup_key"`
	Severity     string     `json:"severity"`
	Title        string     `json:"title"`
	Body         string     `json:"body"`
	Status       string     `json:"status"` // "pending" | "sent" | "failed" | "held" | "digested"
	Attempts     int        `json:"attempts"`
	LastError    string     `json:"last_error,omitempty"`
	NextAttempt  time.Time  `json:"next_attempt"`
	CreatedAt    time.Time  `json:"created_at"`
	SentAt       *time.Time `json:"sent_at,omitempty"`
}

// EnqueueStatus is the status EnqueueAlert stores: "held" (kept for the
// daily digest at once, never sent alone) when asked for, else "pending".
func EnqueueStatus(status string) string {
	if status == "held" {
		return "held"
	}
	return "pending"
}

// AlertDigestRecord is one daily digest period (alert_digests).
type AlertDigestRecord struct {
	ID          string
	PeriodKey   string // local date of the scheduled send, e.g. 2027-01-02
	PeriodStart time.Time
	PeriodEnd   time.Time // the scheduled send time
	Status      string    // pending | sent | merged | skipped
	ItemCount   int
	Attempts    int
	LastError   string
	NextAttempt time.Time
	LeaseUntil  time.Time
	MergedInto  string
	CreatedAt   time.Time
	SentAt      *time.Time
	// IgnoredFuture is set by OpenAlertDigest (not stored): the number of
	// digest rows whose period ends more than DigestFutureTolerance after
	// now, ignored as left behind by a clock that was stepped forward.
	IgnoredFuture int
}

// DigestFutureTolerance: a digest period ending more than this after now
// can only come from a clock that was wrong (stepped forward, then back).
// OpenAlertDigest ignores such rows so digests resume at once instead of
// waiting until real time reaches the false date.
const DigestFutureTolerance = 25 * time.Hour

// DigestPeriod asks OpenAlertDigest for the period ending at End (the
// latest scheduled send time not after Now), keyed Key.
type DigestPeriod struct {
	Key string
	End time.Time
	Now time.Time
}

// DigestItem is one held alert of a digest with its review item and host.
// Review and host fields are empty when the review no longer exists.
type DigestItem struct {
	AlertID         string
	NetworkID       string
	ReviewItemID    string
	Severity        string
	Title           string
	CreatedAt       time.Time
	HostID          string
	HostName        string
	HostRole        string
	HostProtected   bool
	TargetType      string
	Target          string
	Proto           string
	Port            int
	ReasonsJSON     string
	EvidenceJSON    string
	Risk            int
	ReviewStatus    string
	Occurrences     int
	ReviewCreatedAt time.Time
}

// DigestStats is the context a digest reports besides its own items.
type DigestStats struct {
	// OpenReviews is the number of active review items (all networks).
	OpenReviews int
	// ConsoleOnly counts active review items with a sighting in the
	// period that never produced an alert (below notifications.min_severity,
	// e.g. medium): they are visible only in the Console.
	ConsoleOnly int
	// Immediate lists review alerts sent at once in the period at one of
	// the given severities, oldest first.
	Immediate []AlertOutboxRecord
}

type BaselineQuery struct {
	NetworkIDs []string
	HostID     string
	TargetType string
	Search     string
	Limit      int
	Offset     int
	// ExactTarget matches target exactly (indexed) instead of Search.
	ExactTarget string
	// FanoutOnly excludes DNS-only and exempt-only baselines (the keys an
	// asynchronous enrichment may escalate).
	FanoutOnly bool
	// ByID orders by the immutable id for keyset pagination after AfterID
	// (Offset is ignored).
	ByID    bool
	AfterID string
}

// PeerFlowQuery selects flow_summaries rows of one network that share a
// 5-tuple and whose started_at falls inside [From, To] (Phase 3D
// multi-sensor correlation). Results are ordered by started_at.
type PeerFlowQuery struct {
	NetworkID string
	SrcIP     string
	SrcPort   int
	DstIP     string
	DstPort   int
	L4Proto   string
	From      time.Time
	To        time.Time
	Limit     int
}

// FlowCounted reports whether a stored flow row was already credited as a
// flow (it carries counters, a duration or a close) rather than being an
// L7-only sighting row (zero counters, still "active").
func FlowCounted(r FlowSummaryRecord) bool {
	return r.BytesOut > 0 || r.BytesIn > 0 || r.DurationSec > 0 || r.State == "closed"
}

type FlowTimelineQuery struct {
	NetworkIDs []string
	HostID     string
	Target     string
	Since      *time.Time
	Until      *time.Time
	Limit      int
	Offset     int
}

type ReviewQuery struct {
	NetworkIDs []string
	HostID     string
	Target     string
	TargetType string
	// L4Proto / DstPort (when non-nil) restrict to the exact review key;
	// a non-nil empty L4Proto matches only reviews with a blank protocol.
	L4Proto *string
	DstPort *int
	// Role restricts to reviews whose host has this role (a missing host
	// counts as "unknown").
	Role string
	// Domains (Go-side filter; every entry must match) each match the
	// domain-dimension bucket (registrable domain, "(raw_ip)", "(other)") or
	// an exact domain target.
	Domains []string
	// IDSSID (Go-side filter, when non-nil) restricts to ids_alert reviews
	// whose winning evidence SID equals it (0 = unattributed).
	IDSSID *int
	// Search (Go-side filter) is a case-insensitive substring over target,
	// host id, host display name, network id, status and trigger reasons.
	Search        string
	Status        string
	TriggerReason string
	// TriggerReasons (AND, with TriggerReason) requires every listed reason.
	TriggerReasons []string
	MinRisk        int
	Limit          int
	Offset         int
	// ActiveOnly restricts to non-terminal statuses.
	ActiveOnly bool
	// ByID orders by the immutable id for keyset pagination after AfterID
	// (Offset is ignored), so concurrent updates cannot reorder pages.
	ByID    bool
	AfterID string
	// Statuses (when non-empty) restricts to any of these exact statuses
	// (combined with Status when both are set).
	Statuses []string
	// Order selects keyset ordering: ReviewOrderRisk (default: risk_score
	// DESC, updated_at DESC, id DESC) or ReviewOrderNewest (created_at DESC,
	// id DESC, immutable keys). Ignored when ByID is set.
	Order string
	// After (when non-nil) resumes keyset pagination strictly after this
	// row position in Order (Offset is ignored).
	After *ReviewCursor
}

// Review keyset orders.
const (
	ReviewOrderRisk   = "risk"
	ReviewOrderNewest = "newest"
)

// ReviewCursor is the keyset position of the last row of a page.
type ReviewCursor struct {
	Order     string    `json:"o"`
	RiskScore int       `json:"r,omitempty"`
	UpdatedAt time.Time `json:"u,omitempty"`
	CreatedAt time.Time `json:"c,omitempty"`
	ID        string    `json:"i"`
}

// CursorFor returns the keyset position of r in order.
func CursorFor(order string, r ReviewItemRecord) ReviewCursor {
	if order == ReviewOrderNewest {
		return ReviewCursor{Order: order, CreatedAt: r.CreatedAt, ID: r.ID}
	}
	return ReviewCursor{Order: ReviewOrderRisk, RiskScore: r.RiskScore, UpdatedAt: r.UpdatedAt, ID: r.ID}
}

// AllReviewStatuses lists every review status in lifecycle order.
var AllReviewStatuses = []string{"new", "enriching", "agent_triaged", "needs_human", "approved", "denied", "suppressed"}

// ResolveReviewStatusFilter maps a user-facing status filter onto exact
// statuses. "" means no filter; "open"/"pending"/"active" alias every active
// status (and "triaged" aliases agent_triaged); "resolved"/"closed" alias
// every terminal status. Unknown values return an error naming the accepted
// values instead of silently matching nothing.
func ResolveReviewStatusFilter(s string) ([]string, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	switch v {
	case "":
		return nil, nil
	case "open", "pending", "active":
		return append([]string(nil), ActiveReviewStatuses...), nil
	case "resolved", "closed":
		return []string{"approved", "denied", "suppressed"}, nil
	case "triaged":
		return []string{"agent_triaged"}, nil
	}
	for _, st := range AllReviewStatuses {
		if st == v {
			return []string{v}, nil
		}
	}
	return nil, fmt.Errorf("unknown review status %q: use one of %s, or the aliases open/pending/active (all active statuses), triaged (agent_triaged), resolved/closed (all terminal statuses)",
		s, strings.Join(AllReviewStatuses, ", "))
}

// ReviewSummaryQuery selects the review items aggregated by SummarizeReviews.
type ReviewSummaryQuery struct {
	NetworkID string
	// Statuses (empty = every status) restricts the aggregated rows.
	Statuses []string
	HostID   string
	// TopN bounds by_host and by_ids_sid (default 20, max 100).
	TopN int
}

// ReviewSummary is an exact aggregate over review items of one network.
type ReviewSummary struct {
	NetworkID       string              `json:"network_id"`
	Statuses        []string            `json:"statuses"`
	Total           int                 `json:"total"`
	ByStatus        map[string]int      `json:"by_status"`
	ByHost          []ReviewHostCount   `json:"by_host"`
	HostCount       int                 `json:"host_count"`
	ByTriggerReason []ReviewReasonCount `json:"by_trigger_reason"`
	ByIDSSID        []ReviewSIDCount    `json:"by_ids_sid"`
	IDSReviewCount  int                 `json:"ids_review_count"`
	// UnattributedIDSReviews counts ids_alert reviews whose current evidence
	// names no SID (reported under sid 0, grouped by signature).
	UnattributedIDSReviews int    `json:"unattributed_ids_reviews"`
	SIDAttributionNote     string `json:"sid_attribution_note"`
	TopN                   int    `json:"top_n"`
	byHostAll              map[string]*ReviewHostCount
	bySIDAll               map[string]*sidAcc
	byReasonAll            map[string]*ReviewReasonCount
}

type ReviewHostCount struct {
	HostID           string `json:"host_id"`
	DisplayName      string `json:"display_name,omitempty"`
	Role             string `json:"role,omitempty"`
	Count            int    `json:"count"`
	MaxRisk          int    `json:"max_risk"`
	TotalOccurrences int64  `json:"total_occurrences"`
}

type ReviewReasonCount struct {
	TriggerReason string `json:"trigger_reason"`
	Count         int    `json:"count"`
	MaxRisk       int    `json:"max_risk"`
}

type ReviewSIDCount struct {
	SID              int    `json:"sid"`
	Signature        string `json:"signature"`
	Count            int    `json:"count"`
	HostCount        int    `json:"host_count"`
	TotalOccurrences int64  `json:"total_occurrences"`
	MaxRisk          int    `json:"max_risk"`
}

type sidAcc struct {
	ReviewSIDCount
	hosts map[string]struct{}
}

// ActiveReviewFilter selects active (non-terminal) review items inside one
// network for bulk triage. Exactly one network is always required; IDs, when
// non-empty, restrict the selection to those review ids (other filters still
// apply). Results are ordered oldest-first (updated_at ASC, id ASC).
type ActiveReviewFilter struct {
	NetworkID     string
	IDs           []string
	HostID        string
	TriggerReason string
	TargetType    string
	MaxRisk       *int
	UpdatedBefore *time.Time
	// Status, when set, restricts the selection to one ACTIVE status
	// (new, enriching, agent_triaged, needs_human).
	Status string
	Limit  int
}

type RetentionStats struct {
	DNSDeleted             int64 `json:"dns_deleted"`
	FlowsDeleted           int64 `json:"flows_deleted"`
	ExternalSignalsDeleted int64 `json:"external_signals_deleted"`
	ResolvedReviewsDeleted int64 `json:"resolved_reviews_deleted"`
	IngestBatchesDeleted   int64 `json:"ingest_batches_deleted"`
	AlertsDeleted          int64 `json:"alerts_deleted"`
	NoncesDeleted          int64 `json:"nonces_deleted"`
	OrphanHostsDeleted     int64 `json:"orphan_hosts_deleted"`
	// ExternalDecisionsDeleted counts expired external TI decisions pruned.
	ExternalDecisionsDeleted int64 `json:"external_decisions_deleted"`
}

func (r RetentionStats) TotalDeleted() int64 {
	return r.DNSDeleted + r.FlowsDeleted + r.ExternalSignalsDeleted +
		r.ResolvedReviewsDeleted + r.IngestBatchesDeleted + r.AlertsDeleted +
		r.NoncesDeleted + r.OrphanHostsDeleted + r.ExternalDecisionsDeleted
}

// ErrBindingPrecedence is returned (wrapping ErrOverlapBinding) when a binding
// would close or overlap an open binding owned by a higher-provenance host.
var ErrBindingPrecedence = fmt.Errorf("%w: address held by a higher-provenance host", ErrOverlapBinding)

// Address-binding provenance ranks. A new binding may close/displace another
// host's open binding only when its rank is >= the holder's rank.
const (
	RankProvisional = 0 // unknown-<ip>
	RankAutoMAC     = 1 // auto-created mac-* (auto/DHCP-named)
	// RankK8sPod is a Kubernetes Pod IP binding (source k8s_pod) written by
	// the read-only Kubernetes adapter: it displaces provisional and auto
	// mac-* holders and other k8s_pod holders (Pod IP recycling), but never
	// a named/operator-owned or static_inventory binding.
	RankK8sPod = 2
	RankNamed  = 3 // static host (any source), or a claimed/protected/locked observed host
	RankStatic = 4 // static_inventory bindings from the server config
)

// SourceK8sPod is the host_address_bindings.source of Kubernetes Pod IP
// bindings (internal/adapters/k8s).
const SourceK8sPod = "k8s_pod"

// K8sHostPrefix prefixes host IDs auto-created by the Kubernetes adapter.
const K8sHostPrefix = "k8s-"

// BindingRank computes the provenance rank of a binding owned by hostID.
// A k8s_pod binding always ranks RankK8sPod, whatever host currently owns it
// (an operator edit or merge of a k8s-* host does not pin a recyclable Pod
// IP to it).
func BindingRank(hostID, source string, protected, modeLocked bool, nameSource string) int {
	switch {
	case source == "static_inventory":
		return RankStatic
	case source == SourceK8sPod:
		return RankK8sPod
	case !IsObservedHostID(hostID):
		return RankNamed
	case protected || modeLocked || nameSource == "operator":
		return RankNamed
	case strings.HasPrefix(hostID, "mac-"):
		return RankAutoMAC
	}
	return RankProvisional
}

// MergeHostStats reports what MergeHost moved from source to target.
type MergeHostStats struct {
	BindingsMoved    int64 `json:"bindings_moved"`
	BaselinesMoved   int64 `json:"baselines_moved"`
	BaselinesMerged  int64 `json:"baselines_merged"`
	ReviewsMoved     int64 `json:"reviews_moved"`
	ReviewsMerged    int64 `json:"reviews_merged"`
	FlowsMoved       int64 `json:"flows_moved"`
	DNSMoved         int64 `json:"dns_moved"`
	SignalsMoved     int64 `json:"signals_moved"`
	RulesReassigned  int64 `json:"rules_reassigned"`
	ReviewsRebound   int64 `json:"reviews_rebound"`
	AliasesRecorded  int64 `json:"mac_aliases_recorded"`
	ExemptionsMoved  int64 `json:"flow_exemptions_moved"`
	CIDRsMoved       int64 `json:"cidr_bindings_moved"`
	SourceHostDelete bool  `json:"source_host_deleted"`
	// ContextInherited is true when the target had no runtime-edited host
	// context (context_version 0) and inherited the source's context.
	ContextInherited bool `json:"context_inherited"`
}

// HostDeleteImpact is the exact, transaction-consistent impact of deleting a
// host (delete_host preview / confirmation / audit): the rows DeleteHost would
// remove plus the active host-scoped references that block the deletion.
type HostDeleteImpact struct {
	OpenBindings    int64 `json:"open_bindings"`
	TotalBindings   int64 `json:"total_bindings"`
	MACAliases      int64 `json:"mac_aliases"`
	CIDRBindings    int64 `json:"cidr_bindings"`
	Baselines       int64 `json:"baselines"`
	OpenReviews     int64 `json:"open_reviews"`
	TotalReviews    int64 `json:"total_reviews"`
	Flows           int64 `json:"flows"`
	DNSObservations int64 `json:"dns_observations"`
	ExternalSignals int64 `json:"external_signals"`
	MergeTombstones int64 `json:"merge_tombstones"`
	// Active host-scoped references: any non-zero count refuses deletion.
	ActivePolicyRules        int64 `json:"active_policy_rules"`
	ActiveSignalSuppressions int64 `json:"active_signal_suppressions"`
	ActiveFlowExemptions     int64 `json:"active_flow_exemptions"`
}

// ActiveReferences is the number of active references blocking deletion.
func (i HostDeleteImpact) ActiveReferences() int64 {
	return i.ActivePolicyRules + i.ActiveSignalSuppressions + i.ActiveFlowExemptions
}

// DeleteHostStats reports the rows DeleteHost removed.
type DeleteHostStats struct {
	Bindings        int64 `json:"bindings_deleted"`
	MACAliases      int64 `json:"mac_aliases_deleted"`
	CIDRBindings    int64 `json:"cidr_bindings_deleted"`
	Baselines       int64 `json:"baselines_deleted"`
	Reviews         int64 `json:"reviews_deleted"`
	Flows           int64 `json:"flows_deleted"`
	DNSObservations int64 `json:"dns_observations_deleted"`
	ExternalSignals int64 `json:"external_signals_deleted"`
	MergeTombstones int64 `json:"merge_tombstones_deleted"`
	HostDeleted     bool  `json:"host_deleted"`
}

// IsObservedHostID reports whether id is an auto-created inventory host
// (unknown-<ip> or mac-<hex>) that may be merged, renamed, or garbage-collected.
func IsObservedHostID(id string) bool {
	return strings.HasPrefix(id, "unknown-") || strings.HasPrefix(id, "mac-")
}

// IsMergeableHostID reports whether id may be the source of merge_host: an
// observed unknown-* / mac-* host or a Kubernetes workload host (k8s-*).
// k8s-* hosts are NOT observed hosts (never garbage-collected, ranked as
// named hosts for non-k8s_pod bindings) so static_hosts / create_host may
// keep using k8s-* ids; merging one is no more destructive than delete_host.
func IsMergeableHostID(id string) bool {
	return IsObservedHostID(id) || strings.HasPrefix(id, K8sHostPrefix)
}

// External decision scopes (canonicalized, lowercase).
const (
	ExternalScopeIP     = "ip"
	ExternalScopeRange  = "range"
	ExternalScopeDomain = "domain"
)

// ExternalDecisionRecord is one read-only threat-intel decision mirrored from
// an external engine (CrowdSec LAPI). It only drives ti_hit reviews; it never
// creates or alters egress policy.
type ExternalDecisionRecord struct {
	SourceInstance string    `json:"source_instance"`
	DecisionID     string    `json:"decision_id"`
	NetworkID      string    `json:"network_id"`
	Origin         string    `json:"origin"`
	Scope          string    `json:"scope"`
	Value          string    `json:"value"`
	DecisionType   string    `json:"decision_type"`
	Scenario       string    `json:"scenario"`
	ExpiresAt      time.Time `json:"expires_at"`
	SyncGeneration int64     `json:"sync_generation"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// FlowExemptionRecord is a DB-backed control-plane flow exemption: matching
// flow_summary / l7_observation events never raise reviews (and, with
// SkipBaseline, are not baselined at all). It never alters egress policy.
type FlowExemptionRecord struct {
	ID            string   `json:"id"`
	NetworkID     string   `json:"network_id"`
	ScopeType     string   `json:"scope_type"` // "host" | "role" | "network"
	ScopeID       string   `json:"scope_id"`
	Proto         string   `json:"proto"` // "any" | "tcp" | "udp" | "icmp" | "icmpv6"
	SrcPorts      []int    `json:"src_ports"`
	DstPorts      []int    `json:"dst_ports"`
	SrcPortRanges []string `json:"src_port_ranges"`
	DstPortRanges []string `json:"dst_port_ranges"`
	DstCIDRs      []string `json:"dst_cidrs,omitempty"` // empty = any destination IP
	// DstDomains, when set, limits the exemption to raw-IP flows whose
	// destination this host reached by one of these names (exact, or
	// "*.suffix") within the verification window; see dyntriage.
	DstDomains   []string   `json:"dst_domains,omitempty"`
	SkipBaseline bool       `json:"skip_baseline"`
	Reason       string     `json:"reason"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    string     `json:"revoked_by,omitempty"`
}

// IsActiveAt reports whether the exemption applies at now.
func (r FlowExemptionRecord) IsActiveAt(now time.Time) bool {
	if r.RevokedAt != nil {
		return false
	}
	return r.ExpiresAt == nil || now.Before(*r.ExpiresAt)
}

// FlowExemptionQuery filters ListFlowExemptions.
type FlowExemptionQuery struct {
	NetworkIDs      []string
	HostID          string // optional: only host-scoped exemptions for this host
	IncludeInactive bool
	Now             time.Time
	Limit           int
}

// NetworkTriageSettingsRecord stores one network's operational triage
// overrides (JSON, see internal/dyntriage.Overrides). A network without a row
// uses the static YAML triage defaults.
type NetworkTriageSettingsRecord struct {
	NetworkID    string    `json:"network_id"`
	SettingsJSON string    `json:"settings_json"`
	UpdatedAt    time.Time `json:"updated_at"`
	UpdatedBy    string    `json:"updated_by"`
}

// AgentAlertFilterRecord is a DB-backed L2 alert filter distributed to the
// network's exitward-agents (merged after their static alert_control.filters).
type AgentAlertFilterRecord struct {
	ID             string     `json:"id"`
	NetworkID      string     `json:"network_id"`
	Name           string     `json:"name"`
	Action         string     `json:"action"` // "drop" | "coalesce"
	SID            int64      `json:"sid"`
	SignatureExact string     `json:"signature_exact"`
	DomainExact    string     `json:"domain_exact"`
	DomainSuffix   string     `json:"domain_suffix"`
	SrcCIDRs       []string   `json:"src_cidrs"`
	DstPorts       []int      `json:"dst_ports"`
	L4Proto        string     `json:"l4_proto"`
	WindowSec      int        `json:"window_sec"`
	Reason         string     `json:"reason"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokedBy      string     `json:"revoked_by,omitempty"`
}

// AgentAlertFilterQuery filters ListAgentAlertFilters.
type AgentAlertFilterQuery struct {
	NetworkIDs      []string
	IncludeInactive bool
	Limit           int
}

// HostCIDRBinding maps a canonical masked prefix onto the logical host that
// owns every address inside it (cidr_map / pod networks), migration 0010.
type HostCIDRBinding struct {
	NetworkID string    `json:"network_id"`
	CIDR      string    `json:"cidr"`
	HostID    string    `json:"host_id"`
	Source    string    `json:"source"` // static_inventory | operator
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// HostMACAlias records durable MAC ownership (host_mac_aliases). Source is
// merge (a merged-away mac-* device), static_inventory (seeded from
// static_hosts) or operator (set_host_bindings / create_host).
type HostMACAlias struct {
	NetworkID string `json:"network_id"`
	MAC       string `json:"mac"`
	HostID    string `json:"host_id"`
	Source    string `json:"source"`
}

// Binding sources managed by operators / the static_hosts seed.
const (
	BindingSourceStatic   = "static_inventory"
	BindingSourceOperator = "operator"
	BindingSourceMerge    = "merge"
)
