package store

import (
	"context"
	"embed"
	"time"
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

	UpsertHost(ctx context.Context, h HostRecord) error
	GetHost(ctx context.Context, networkID, hostID string) (*HostRecord, error)
	ListHosts(ctx context.Context, networkIDs []string, limit int) ([]HostSummary, error)
	BindHostAddress(ctx context.Context, b AddressBinding) error
	ResolveHostAt(ctx context.Context, networkID, ip string, at time.Time) (*HostRecord, error)

	// Two-phase ingest batch lifecycle: Begin -> process events -> Commit (or Abort on error).
	BeginIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64, payloadSHA256 string, recordCount int) (duplicate bool, err error)
	CommitIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error
	AbortIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error

	InsertDNSObservation(ctx context.Context, obs DNSObservationRecord) error
	LookupRecentDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]DNSObservationRecord, error)

	UpsertFlowSummary(ctx context.Context, f FlowSummaryRecord) (FlowUpsertResult, error)
	UpdateFlowMatchedDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID, matchedDomain string) error
	ListFlowTimeline(ctx context.Context, q FlowTimelineQuery) ([]FlowSummaryRecord, error)

	InsertExternalSignal(ctx context.Context, s ExternalSignalRecord) (inserted bool, err error)
	ListExternalSignalsForHost(ctx context.Context, networkID, hostID string, limit int) ([]ExternalSignalRecord, error)

	UpsertBaseline(ctx context.Context, b BaselineRecord) (isNew bool, err error)
	BaselineExists(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (bool, error)
	CountNewBaselinesSince(ctx context.Context, networkID, hostID string, since time.Time) (int, error)
	ListBaselines(ctx context.Context, q BaselineQuery) ([]BaselineRecord, error)

	UpsertActiveReview(ctx context.Context, r ReviewItemRecord) (created bool, item *ReviewItemRecord, err error)
	CountActiveReviews(ctx context.Context, networkID, hostID string) (int, error)
	ListReviewItems(ctx context.Context, q ReviewQuery) ([]ReviewItemRecord, error)
	GetReviewDetail(ctx context.Context, networkIDs []string, reviewID string) (*ReviewDetail, error)

	InsertAssessment(ctx context.Context, a AssessmentRecord) error

	ListPolicyRules(ctx context.Context, networkIDs []string, scopeType, scopeID string) ([]PolicyRuleRecord, error)
	ListActivePolicyRules(ctx context.Context, networkID string, now time.Time) ([]PolicyRuleRecord, error)
	ListAuditLog(ctx context.Context, networkIDs []string, limit int) ([]PolicyAuditRecord, error)

	EnqueueAlert(ctx context.Context, a AlertOutboxRecord) (enqueued bool, err error)
	ClaimPendingAlerts(ctx context.Context, limit int, now time.Time, lease time.Duration) ([]AlertOutboxRecord, error)
	MarkAlertResult(ctx context.Context, id string, sent bool, errMsg string, nextRetry *time.Time) error
}
