package store

import (
	"context"
	"embed"
	"time"

	"github.com/bearice/exitward/internal/config"
)

//go:embed migrations/sqlite/*.sql migrations/postgres/*.sql
var MigrationsFS embed.FS

// Store defines the dialect-neutral persistence contract implemented by
// both internal/store/sqlite and internal/store/postgres.
type Store interface {
	Driver() string
	Close() error
	Migrate(ctx context.Context) error

	UpsertAgentHeartbeat(ctx context.Context, a AgentRecord) error
	ListAgents(ctx context.Context, networkIDs []string) ([]AgentRecord, error)
	// MarkAgentLost sets lost_at = lostAt (and lost_last_heartbeat_at to the
	// current last_heartbeat_at) only when the agent is not already lost and
	// its last heartbeat was received before silentBefore. It reports
	// whether this call made the transition (a compare-and-set, so one
	// outage is marked once even across restarts or several servers).
	MarkAgentLost(ctx context.Context, agentID string, silentBefore, lostAt time.Time) (bool, error)
	// ClearAgentLost clears the lost state when any heartbeat was received
	// after the gateway was declared lost (heartbeat_seq moved; wall-clock
	// independent), or unconditionally when force is set. It reports whether
	// this call cleared it.
	ClearAgentLost(ctx context.Context, agentID string, force bool) (bool, error)

	UpsertHost(ctx context.Context, h HostRecord) error
	GetHost(ctx context.Context, networkID, hostID string) (*HostRecord, error)
	ListHosts(ctx context.Context, networkIDs []string, limit int) ([]HostSummary, error)
	BindHostAddress(ctx context.Context, b AddressBinding) error
	ListActiveAddressBindings(ctx context.Context, networkID string) ([]AddressBinding, error)
	ResolveHostAt(ctx context.Context, networkID, ip string, at time.Time) (*HostRecord, error)
	// EnsureObservedHost inserts an auto-created inventory host (mac-*) if it
	// does not exist yet; an existing row is never modified. NameSource
	// defaults to "auto".
	EnsureObservedHost(ctx context.Context, h HostRecord) (created bool, err error)
	// SetObservedHostName refreshes display_name from a sanitized DHCP hostname
	// only for hosts whose name is still auto/dhcp-owned and whose posture is
	// not operator-locked (mode_locked = 0). Returns true when a row changed.
	SetObservedHostName(ctx context.Context, networkID, hostID, name string, at time.Time) (bool, error)
	// LookupMACAlias returns the host that durably owns mac (a merged mac-*
	// device, a static_hosts seed or an operator assignment; ErrNotFound if none).
	LookupMACAlias(ctx context.Context, networkID, mac string) (string, error)
	// ListHostCIDRBindings returns every CIDR-mapped host prefix of a network
	// (host_cidr_bindings). The correlator loads it at most once per batch.
	ListHostCIDRBindings(ctx context.Context, networkID string) ([]HostCIDRBinding, error)
	// SeedHostCIDRBinding inserts a static_hosts[].cidrs prefix if absent; an
	// existing binding (operator-owned or otherwise) is never modified.
	SeedHostCIDRBinding(ctx context.Context, b HostCIDRBinding) error
	// SeedHostMACAlias records static_hosts MAC ownership if absent; an
	// existing alias (merge / operator) is never modified.
	SeedHostMACAlias(ctx context.Context, a HostMACAlias, at time.Time) error
	// CurrentHost returns hostID's record, following host_merges tombstones
	// when the host was merged away (ErrNotFound when neither exists).
	CurrentHost(ctx context.Context, networkID, hostID string) (*HostRecord, error)
	// GetHostSummary returns one host with active IPs and counters.
	GetHostSummary(ctx context.Context, networkID, hostID string) (*HostSummary, error)
	// CloseHostAddress ends hostID's open binding for ip at `at` (lease
	// expiry/release). Returns true when a binding was closed.
	CloseHostAddress(ctx context.Context, networkID, ip, hostID string, at time.Time) (bool, error)
	// CloseSourceBinding ends hostID's (merge-resolved) open binding for ip
	// at `at` only when its source equals source (e.g. k8s_pod), so an
	// operator / static binding of the same host is never closed by an
	// adapter withdrawal. An open matching binding that starts at/after `at`
	// is deleted (half-open intervals). Returns true when a row changed.
	CloseSourceBinding(ctx context.Context, networkID, ip, hostID, source string, at time.Time) (bool, error)
	// ListActiveBindingsBySource returns every open host_address_bindings
	// row of networkID whose source equals source (ordered by ip, host_id).
	ListActiveBindingsBySource(ctx context.Context, networkID, source string) ([]AddressBinding, error)

	// WithBatchTx groups an ingest batch into a single atomic write transaction on
	// engines where per-event commits cause excessive fsync amplification (e.g. SQLite).
	WithBatchTx(ctx context.Context, fn func(ctx context.Context) error) error

	// Two-phase ingest batch lifecycle: Begin -> process events -> Commit (or Abort on error).
	BeginIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64, payloadSHA256 string, recordCount int) (duplicate bool, err error)
	CommitIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error
	AbortIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error

	InsertDNSObservation(ctx context.Context, obs DNSObservationRecord) error
	LookupRecentDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]DNSObservationRecord, error)
	// LookupStaleDNS is LookupRecentDNS without the TTL (expires_at) bound:
	// answers the host received within maxLookback before at, newest first.
	LookupStaleDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]DNSObservationRecord, error)

	UpsertFlowSummary(ctx context.Context, f FlowSummaryRecord) (FlowUpsertResult, error)
	// RecentFlowNames returns up to 50 distinct (sni, http_host, matched_domain)
	// tuples' non-empty names on the host's flows to dstIP over proto/dstPort
	// that started within [since, until], ordered by each tuple's newest start.
	RecentFlowNames(ctx context.Context, networkID, hostID, dstIP, proto string, dstPort int, since, until time.Time) ([]string, error)
	UpdateFlowMatchedDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID, matchedDomain string) error
	LookupFlowDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID string) (string, error)
	// LookupPeerFlows returns flow rows sharing q's 5-tuple within the time
	// window, from any sensor (the caller excludes its own row).
	LookupPeerFlows(ctx context.Context, q PeerFlowQuery) ([]FlowSummaryRecord, error)
	ListFlowTimeline(ctx context.Context, q FlowTimelineQuery) ([]FlowSummaryRecord, error)

	// DatabaseStats reports the on-disk database size (driver specific) and
	// row counts scoped to networkIDs (zero counts for an empty scope).
	DatabaseStats(ctx context.Context, networkIDs []string) (DatabaseStats, error)
	// EgressHourly aggregates flow_summaries of networkIDs started at or
	// after since into UTC hourly buckets (sparse, oldest first); use
	// FillHourlyBuckets to obtain a dense, zero-filled series.
	EgressHourly(ctx context.Context, networkIDs []string, since time.Time) ([]EgressHourBucket, error)

	InsertExternalSignal(ctx context.Context, s ExternalSignalRecord) (inserted bool, err error)
	// ListExternalSignalsForHost omits suppressed signals unless includeSuppressed is set.
	ListExternalSignalsForHost(ctx context.Context, networkID, hostID string, limit int, includeSuppressed bool) ([]ExternalSignalRecord, error)

	// ---- Signal suppressions (control-plane triage rules; never egress policy) ----

	CreateSignalSuppression(ctx context.Context, rec SignalSuppressionRecord) error
	GetSignalSuppression(ctx context.Context, networkID, id string) (*SignalSuppressionRecord, error)
	ListSignalSuppressions(ctx context.Context, q SignalSuppressionQuery) ([]SignalSuppressionRecord, error)
	// ListActiveSignalSuppressions returns non-revoked suppressions with expires_at NULL or > now.
	ListActiveSignalSuppressions(ctx context.Context, networkID string, now time.Time) ([]SignalSuppressionRecord, error)
	RevokeSignalSuppression(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error
	// RecordSignalSuppressionHit atomically increments hit_count and advances last_hit_at.
	RecordSignalSuppressionHit(ctx context.Context, id string, hitAt time.Time) error

	// ---- External threat-intel decisions (read-only CrowdSec LAPI sync) ----

	// ApplyExternalDecisionDelta atomically upserts decisions (stamped with
	// generation), deletes deletedIDs, and — when fullSync is set — removes
	// every decision of (sourceInstance, networkID) whose sync_generation is
	// older than generation.
	ApplyExternalDecisionDelta(ctx context.Context, sourceInstance, networkID string, upserts []ExternalDecisionRecord, deletedIDs []string, fullSync bool, generation int64, now time.Time) error
	// MatchExternalDecisions returns active (expires_at > now) decisions for
	// networkID matching targetIP exactly (scope ip), any CIDR containing
	// targetIP (scope range), or targetDomain exactly (scope domain).
	MatchExternalDecisions(ctx context.Context, networkID, targetIP, targetDomain string, now time.Time) ([]ExternalDecisionRecord, error)

	// ---- Dynamic triage (control-plane; never egress policy) ----

	GetFlowExemption(ctx context.Context, networkID, id string) (*FlowExemptionRecord, error)
	ListFlowExemptions(ctx context.Context, q FlowExemptionQuery) ([]FlowExemptionRecord, error)
	// ListActiveFlowExemptions returns non-revoked exemptions with expires_at NULL or > now (oldest first).
	ListActiveFlowExemptions(ctx context.Context, networkID string, now time.Time) ([]FlowExemptionRecord, error)
	// GetNetworkTriageSettings returns ErrNotFound when the network has no DB overrides.
	GetNetworkTriageSettings(ctx context.Context, networkID string) (*NetworkTriageSettingsRecord, error)
	GetAgentAlertFilter(ctx context.Context, networkID, id string) (*AgentAlertFilterRecord, error)
	ListAgentAlertFilters(ctx context.Context, q AgentAlertFilterQuery) ([]AgentAlertFilterRecord, error)
	// ListActiveAgentAlertFilters returns non-revoked filters ordered by (created_at, id).
	ListActiveAgentAlertFilters(ctx context.Context, networkID string) ([]AgentAlertFilterRecord, error)

	UpsertBaseline(ctx context.Context, b BaselineRecord) (isNew bool, err error)
	BaselineExists(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (bool, error)
	// BaselineFirstSeen returns the first_seen of a baseline key (ok false if absent).
	BaselineFirstSeen(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (time.Time, bool, error)
	CountNewBaselinesSince(ctx context.Context, networkID, hostID string, since time.Time) (int, error)
	ListBaselines(ctx context.Context, q BaselineQuery) ([]BaselineRecord, error)

	UpsertActiveReview(ctx context.Context, r ReviewItemRecord) (created bool, item *ReviewItemRecord, err error)
	CountActiveReviews(ctx context.Context, networkID, hostID string) (int, error)
	ListReviewItems(ctx context.Context, q ReviewQuery) ([]ReviewItemRecord, error)
	// CountReviewItems counts every row matching q's filters (cursor, limit
	// and offset are ignored).
	CountReviewItems(ctx context.Context, q ReviewQuery) (int, error)
	// SummarizeReviews returns exact aggregate counts over q's review items.
	SummarizeReviews(ctx context.Context, q ReviewSummaryQuery) (*ReviewSummary, error)
	// GroupReviews buckets every review matching q by q.GroupBy (exact
	// counts; q must be normalized by NormalizeReviewGroupQuery).
	GroupReviews(ctx context.Context, q ReviewGroupQuery) (*ReviewGroupResult, error)
	GetReviewDetail(ctx context.Context, networkIDs []string, reviewID string) (*ReviewDetail, error)

	InsertAssessment(ctx context.Context, a AssessmentRecord) error

	ListPolicyRules(ctx context.Context, networkIDs []string, scopeType, scopeID string) ([]PolicyRuleRecord, error)
	ListActivePolicyRules(ctx context.Context, networkID string, now time.Time) ([]PolicyRuleRecord, error)
	ListAuditLog(ctx context.Context, networkIDs []string, limit int) ([]PolicyAuditRecord, error)

	EnqueueAlert(ctx context.Context, a AlertOutboxRecord) (enqueued bool, err error)
	ClaimPendingAlerts(ctx context.Context, limit int, now time.Time, lease time.Duration) ([]AlertOutboxRecord, error)
	MarkAlertResult(ctx context.Context, id string, sent bool, errMsg string, nextRetry *time.Time) error
	// SupersedeAlert stops a still-undelivered alert (status pending) with
	// the given dedup key: it becomes failed with last_error
	// "superseded: <reason>" so it is never sent again. It returns whether a
	// row was stopped and that row's next_attempt, which is in the future
	// while a dispatcher holds its claim lease (it may be mid-send) or it is
	// waiting for a retry. A superseded alert that an in-flight send then
	// delivers is still recorded as sent.
	SupersedeAlert(ctx context.Context, dedupKey, reason string) (bool, time.Time, error)
	// OlderPendingAlert reports whether an alert created before a (by
	// created_at, then id) whose dedup key starts with one of prefixes is
	// still pending, and the earliest next_attempt among them.
	OlderPendingAlert(ctx context.Context, prefixes []string, a AlertOutboxRecord) (bool, time.Time, error)
	// DeferAlert puts a claimed, still pending alert back until next
	// without counting an attempt or touching last_error.
	DeferAlert(ctx context.Context, id string, next time.Time) error

	// HoldAlert turns a claimed pending alert into a held one, kept for the
	// daily digest (status held; never sent on its own).
	HoldAlert(ctx context.Context, id string) error
	// OpenAlertDigest creates the digest for p if no row has p.Key yet, in
	// one transaction. The first digest row ever is an anchor recorded as
	// skipped (held alerts wait for the next period, so enabling the digest
	// sends no burst). Otherwise the new row covers the time since the
	// previous period's end, takes every held alert created before p.End
	// and merges every unsent earlier digest (status merged, its alerts
	// move over), so at most one digest is ever outstanding. It does
	// nothing while an earlier digest is being sent (claim lease) or when
	// p.End is not after the latest period's end. A period with no held
	// alert is recorded as skipped. It returns the row created, or nil.
	OpenAlertDigest(ctx context.Context, p DigestPeriod) (*AlertDigestRecord, error)
	// ClaimAlertDigest leases the oldest pending digest whose retry is due.
	ClaimAlertDigest(ctx context.Context, now time.Time, lease time.Duration) (*AlertDigestRecord, error)
	// ListAlertDigestItems returns the held alerts of a digest.
	ListAlertDigestItems(ctx context.Context, digestID string) ([]DigestItem, error)
	// AlertDigestStats returns the open review count and the review alerts
	// at severities sent in [start, end).
	AlertDigestStats(ctx context.Context, start, end time.Time, severities []string) (DigestStats, error)
	// MarkAlertDigestResult records a send: sent marks the digest sent
	// (last_error = errMsg, e.g. a partial delivery note) and its held
	// alerts digested (sent_at = now); otherwise the digest stays pending
	// with last_error and is retried at next.
	MarkAlertDigestResult(ctx context.Context, id string, sent bool, errMsg string, next time.Time) error

	PruneRetention(ctx context.Context, cfg config.RetentionConfig, alertDedupWindow time.Duration, now time.Time) (RetentionStats, error)

	// ---- Phase 2 ----

	// WithPolicyTx runs fn inside one serializable write transaction (SQLite
	// BEGIN IMMEDIATE single writer; PostgreSQL row lock on network_state taken
	// by PolicyTx.LockNetwork). fn may be retried on transient busy errors and
	// must not perform external side effects.
	WithPolicyTx(ctx context.Context, fn func(tx PolicyTx) error) error
	// WithPolicyReadSnapshot presents one consistent read view without
	// changing policy-writer transaction isolation.
	WithPolicyReadSnapshot(ctx context.Context, fn func(tx PolicyTx) error) error
	GetNetworkStateVersion(ctx context.Context, networkID string) (int64, error)
	ListNetworksWithElapsedRules(ctx context.Context, now time.Time) ([]string, error)
	GetLatestRevision(ctx context.Context, networkID string) (*PolicyRevisionRecord, error)
	GetRevision(ctx context.Context, networkID string, revision int64) (*PolicyRevisionRecord, error)
	// LatestRevisionKeyIDs returns the Ed25519 and ML-DSA-65 key ids of the
	// most recently issued revision across all networks ("" when none).
	LatestRevisionKeyIDs(ctx context.Context) (ed25519KeyID, mldsa65KeyID string, err error)
	// ListSigningKeys returns the policy signing key registry (migration 0016).
	ListSigningKeys(ctx context.Context) ([]SigningKeyRecord, error)
	// RecordSigningKey inserts rec as the active key of its algorithm (no-op
	// if already present) and, when retireKeyID is set, marks that key of the
	// same algorithm retired, atomically.
	RecordSigningKey(ctx context.Context, rec SigningKeyRecord, retireKeyID string) error
	ListPendingPolicyOutbox(ctx context.Context, limit int) ([]PolicyOutboxRecord, error)
	MarkPolicyOutboxPublished(ctx context.Context, id string, at time.Time) error

	// UpdateBeaconStats folds flowStart into the key's inter-arrival
	// accumulator. A non-zero resetAtOrBefore (a beacon dismissal time)
	// restarts the accumulator when it was built only from samples at or
	// before that time and flowStart is strictly after it (see
	// ResetBeaconAfterDismissal).
	UpdateBeaconStats(ctx context.Context, key BaselineKey, flowStart time.Time, minIntervalSec int, resetAtOrBefore time.Time, score func(BeaconStats) float64) (BeaconStats, error)

	GetEnrichment(ctx context.Context, targetType, target string) (*EnrichmentRecord, error)
	UpsertEnrichment(ctx context.Context, rec EnrichmentRecord) error
	// UpdateReviewEvidence replaces an active review's evidence (compare-and-set
	// on expectedDigest), bumping version but not occurrence_count, trigger
	// reasons, or risk. Returns false when the review is no longer active or
	// its evidence changed concurrently.
	UpdateReviewEvidence(ctx context.Context, networkID, id, expectedDigest, evidenceJSON, newDigest string, at time.Time) (bool, error)
	// UpdateReviewReasonsEvidence atomically replaces an active review's
	// trigger reasons, risk score and evidence in one compare-and-set on
	// (expectedVersion, expectedDigest), bumping version but not
	// occurrence_count. Returns false when the review is no longer active or
	// changed concurrently (callers re-read, re-merge and retry).
	UpdateReviewReasonsEvidence(ctx context.Context, networkID, id string, expectedVersion int64, expectedDigest string, reasons []string, risk int, evidenceJSON, newDigest string, at time.Time) (bool, error)

	ConsumeLLMBudget(ctx context.Context, day string, limit int) (bool, error)
	ListReviewsPendingTriage(ctx context.Context, limit int) ([]ReviewItemRecord, error)
	// InsertAssessmentBound appends an assessment only if the review's current
	// evidence_digest still equals a.EvidenceDigest (stale assessments are refused).
	InsertAssessmentBound(ctx context.Context, a AssessmentRecord) (bool, error)
}

// PolicyTx is the narrow transactional surface used by the policy service.
type PolicyTx interface {
	ReadStateVersion(ctx context.Context, networkID string) (int64, error)
	// LockNetwork ensures a network_state row exists, serializes concurrent
	// policy writers for the network, and returns the current state_version.
	LockNetwork(ctx context.Context, networkID string) (int64, error)
	// BumpStateVersion performs compare-and-increment; ErrStateConflict on mismatch.
	BumpStateVersion(ctx context.Context, networkID string, expected int64) (int64, error)

	GetIdempotency(ctx context.Context, principal, networkID, operation, key string) (*IdempotencyRecord, error)
	PutIdempotency(ctx context.Context, rec IdempotencyRecord) error
	ConsumeNonce(ctx context.Context, nonce, principal, networkID string, expiresAt, now time.Time) error

	ListHosts(ctx context.Context, networkID string) ([]HostRecord, error)
	ListHostsSnapshot(ctx context.Context, networkID string) ([]HostRecord, error)
	ListActiveAddressBindings(ctx context.Context, networkID string) ([]AddressBinding, error)
	GetHost(ctx context.Context, networkID, hostID string) (*HostRecord, error)
	ListHostBaselines(ctx context.Context, networkID, hostID string) ([]BaselineRecord, error)
	ListHostActiveReviews(ctx context.Context, networkID, hostID string) ([]ReviewItemRecord, error)
	SetHostPosture(ctx context.Context, networkID, hostID, mode string, protected bool, autonomy, l7Inspect string, at time.Time) error
	// SetHostProfile sets operator-owned display_name/role/notes (name_source=operator)
	// and advances updated_at. A notes change also advances context_version
	// (and context_updated_at/by): notes are shared with the host context
	// editor, so its expected_context_version precondition catches the edit.
	// protected is written as given (callers pass the current value to keep it).
	SetHostProfile(ctx context.Context, networkID, hostID, displayName, role, notes string, protected bool, by string, at time.Time) error
	// CreateHost inserts an operator-created host (name_source=operator).
	// A non-empty context or notes starts at context_version 1. ErrHostExists
	// when the id is taken.
	CreateHost(ctx context.Context, h HostRecord, by string) error
	// TouchHost advances updated_at (optimistic-concurrency token).
	TouchHost(ctx context.Context, networkID, hostID string, at time.Time) error
	// ListCIDRBindings returns the network's host_cidr_bindings.
	ListCIDRBindings(ctx context.Context, networkID string) ([]HostCIDRBinding, error)
	// ListMACAliases returns the network's host_mac_aliases.
	ListMACAliases(ctx context.Context, networkID string) ([]HostMACAlias, error)
	// ListOpenBindings returns open (valid_to IS NULL) address bindings whose
	// ip is in ips or whose mac is in macs.
	ListOpenBindings(ctx context.Context, networkID string, ips, macs []string) ([]AddressBinding, error)
	// ListHostStaticIPs returns hostID's open static_inventory addresses.
	ListHostStaticIPs(ctx context.Context, networkID, hostID string) ([]string, error)
	// ReplaceHostStaticIPs makes ips exactly hostID's open static_inventory
	// addresses at `at`: removed ones are closed, new ones are bound (taking
	// over provisional unknown-* bindings; callers must reject other owners).
	ReplaceHostStaticIPs(ctx context.Context, networkID, hostID string, ips []string, at time.Time) error
	// ReplaceHostMACs makes macs exactly hostID's static_inventory/operator
	// MAC aliases (new rows get source=operator; merge aliases are kept).
	ReplaceHostMACs(ctx context.Context, networkID, hostID string, macs []string, at time.Time) error
	// ReplaceHostCIDRs makes cidrs exactly hostID's host_cidr_bindings
	// (new rows get source=operator).
	ReplaceHostCIDRs(ctx context.Context, networkID, hostID string, cidrs []string, by string, at time.Time) error
	// SetHostContext replaces the structured advisory context (and, when
	// setNotes, the legacy notes) with compare-and-set on context_version,
	// incrementing it and advancing updated_at (so the profile editor's
	// expected_updated_at precondition catches the edit). Returns false when
	// the version no longer matches.
	// It never touches policy rules, state_version, or revisions.
	SetHostContext(ctx context.Context, networkID, hostID, contextJSON string, setNotes bool, notes string, expectedVersion int64, by string, at time.Time) (bool, error)
	// MergeHost folds every row owned by sourceID (address bindings, baselines,
	// reviews, flows, DNS observations, external signals, host-scoped policy
	// rules) into targetID and deletes the source host. Colliding baselines are
	// aggregated; colliding active reviews are folded into the target's active
	// review and the source duplicate is closed as suppressed/merged.
	MergeHost(ctx context.Context, networkID, sourceID, targetID string, at time.Time) (MergeHostStats, error)
	// InspectHostDelete counts what DeleteHost would remove for hostID and
	// the active (at now) host-scoped policy rules, signal suppressions and
	// flow exemptions that block it. ErrNotFound when the host is absent.
	InspectHostDelete(ctx context.Context, networkID, hostID string, now time.Time) (HostDeleteImpact, error)
	// DeleteHost permanently removes hostID and every row it owns (review
	// items + their assessments, baselines, flows, DNS observations,
	// external signals, merge tombstones naming it, address bindings, MAC
	// aliases, CIDR bindings). Callers must refuse active references first
	// (InspectHostDelete). ErrNotFound when the host is absent.
	DeleteHost(ctx context.Context, networkID, hostID string) (DeleteHostStats, error)

	ListActiveRules(ctx context.Context, networkID string, now time.Time) ([]PolicyRuleRecord, error)
	ListTempGrantsForKey(ctx context.Context, networkID, hostID, pattern, l4Proto string, dstPort int, since time.Time) ([]PolicyRuleRecord, error)
	GetRule(ctx context.Context, networkID, id string) (*PolicyRuleRecord, error)
	InsertRule(ctx context.Context, r PolicyRuleRecord) error
	RevokeRule(ctx context.Context, networkID, id string, at time.Time) error
	MarkExpiredRules(ctx context.Context, networkID string, now time.Time) ([]PolicyRuleRecord, error)

	GetReview(ctx context.Context, networkID, id string) (*ReviewItemRecord, error)
	ResolveReview(ctx context.Context, networkID, id string, expectedVersion int64, expectedDigest, status, resolution, note, by string, at time.Time) error
	// SelectActiveReviews returns up to f.Limit active reviews in f.NetworkID
	// matching f (oldest first) plus the total number of matching active
	// reviews. On PostgreSQL the returned rows are locked FOR UPDATE.
	SelectActiveReviews(ctx context.Context, f ActiveReviewFilter) (items []ReviewItemRecord, total int, err error)

	InsertAudit(ctx context.Context, a PolicyAuditRecord) error
	LatestRevision(ctx context.Context, networkID string) (*PolicyRevisionRecord, error)
	InsertRevision(ctx context.Context, rev PolicyRevisionRecord) error
	InsertOutbox(ctx context.Context, o PolicyOutboxRecord) error

	InsertSignalSuppression(ctx context.Context, rec SignalSuppressionRecord) error
	GetSignalSuppression(ctx context.Context, networkID, id string) (*SignalSuppressionRecord, error)
	RevokeSignalSuppression(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error
	// ExpireSignalSuppressions marks every elapsed, non-revoked suppression as
	// revoked by "expiry-reaper" at now and returns the transitioned rows.
	ExpireSignalSuppressions(ctx context.Context, now time.Time) ([]SignalSuppressionRecord, error)

	InsertFlowExemption(ctx context.Context, rec FlowExemptionRecord) error
	GetFlowExemption(ctx context.Context, networkID, id string) (*FlowExemptionRecord, error)
	RevokeFlowExemption(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error
	// ExpireFlowExemptions marks every elapsed, non-revoked exemption as
	// revoked by "expiry-reaper" at now and returns the transitioned rows.
	ExpireFlowExemptions(ctx context.Context, now time.Time) ([]FlowExemptionRecord, error)

	GetNetworkTriageSettings(ctx context.Context, networkID string) (*NetworkTriageSettingsRecord, error)
	PutNetworkTriageSettings(ctx context.Context, rec NetworkTriageSettingsRecord) error

	InsertAgentAlertFilter(ctx context.Context, rec AgentAlertFilterRecord) error
	GetAgentAlertFilter(ctx context.Context, networkID, id string) (*AgentAlertFilterRecord, error)
	RevokeAgentAlertFilter(ctx context.Context, networkID, id, revokedBy string, revokedAt time.Time) error
}
