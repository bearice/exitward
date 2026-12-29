package store

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/domain"
)

// Review group_by dimensions (GroupReviews, GET /api/v1/reviews/groups, MCP
// group_reviews).
const (
	GroupByHost          = "host"
	GroupByRole          = "role"
	GroupByTarget        = "target"
	GroupByDomain        = "domain"
	GroupByPort          = "port"
	GroupByTriggerReason = "trigger_reason"
	GroupByIDSSID        = "ids_sid"
	GroupByHostPort      = "host_port"
	GroupByHostSID       = "host_sid"
)

// ReviewGroupDimensions lists every accepted group_by value.
var ReviewGroupDimensions = []string{GroupByHost, GroupByRole, GroupByTarget, GroupByDomain, GroupByPort,
	GroupByTriggerReason, GroupByIDSSID, GroupByHostPort, GroupByHostSID}

// Review group sorts.
const (
	GroupSortCount       = "count"
	GroupSortRisk        = "risk"
	GroupSortOccurrences = "occurrences"
	GroupSortRecent      = "recent"
)

// ReviewGroupSorts lists every accepted group sort.
var ReviewGroupSorts = []string{GroupSortCount, GroupSortRisk, GroupSortOccurrences, GroupSortRecent}

// HostRoles lists every host role (hosts.role CHECK constraint).
var HostRoles = []string{"server", "workstation", "mobile", "infra", "iot", "container", "vpn_client", "unknown"}

// ReviewTargetTypes lists every review target_type.
var ReviewTargetTypes = []string{"domain", "raw_ip"}

// Domain-dimension buckets for targets without a registrable domain.
const (
	DomainBucketRawIP = "(raw_ip)"
	DomainBucketOther = "(other)"
)

// ReviewGroupSampleTargets bounds each group's sample_targets.
const ReviewGroupSampleTargets = 5

// MaxReviewSearchLen bounds the free-text review search filter.
const MaxReviewSearchLen = 200

// ErrInvalidReviewQuery marks review list/group parameter validation failures
// (REST 400, MCP -32602).
var ErrInvalidReviewQuery = errors.New("invalid review query")

func invalidReviewQuery(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidReviewQuery, fmt.Sprintf(format, args...))
}

// ReviewGroupQuery selects and buckets review items for GroupReviews.
type ReviewGroupQuery struct {
	NetworkIDs []string
	GroupBy    string
	// Filters (same semantics as ReviewQuery).
	HostID        string
	Role          string
	Statuses      []string
	TargetType    string
	TriggerReason string
	L4Proto       string
	DstPort       *int
	Search        string
	MinRisk       int
	// Nested drill-down filters (a group's filter re-grouped by another
	// dimension): exact target, domain bucket / exact domain, ids SID.
	Target string
	Domain string
	IDSSID *int
	Sort   string
	Limit  int
	Offset int
}

// ReviewGroupFilter is a group's structured drill-down: these ReviewQuery
// filters (combined with the query's own filters) select exactly the group's
// review items via ListReviewItems / GET /api/v1/reviews / list_review_items.
type ReviewGroupFilter struct {
	NetworkID     string `json:"network_id,omitempty"`
	HostID        string `json:"host_id,omitempty"`
	Role          string `json:"role,omitempty"`
	TargetType    string `json:"target_type,omitempty"`
	Target        string `json:"target,omitempty"`
	Domain        string `json:"domain,omitempty"`
	L4Proto       string `json:"l4_proto,omitempty"`
	DstPort       *int   `json:"dst_port,omitempty"`
	TriggerReason string `json:"trigger_reason,omitempty"`
	IDSSID        *int   `json:"ids_sid,omitempty"`
}

// ReviewGroup is one bucket of GroupReviews.
type ReviewGroup struct {
	Key              string            `json:"key"`
	Label            string            `json:"label"`
	Subtitle         string            `json:"subtitle"`
	ReviewCount      int               `json:"review_count"`
	TotalOccurrences int64             `json:"total_occurrences"`
	HostCount        int               `json:"host_count"`
	MaxRisk          int               `json:"max_risk"`
	OldestCreatedAt  time.Time         `json:"oldest_created_at"`
	NewestUpdatedAt  time.Time         `json:"newest_updated_at"`
	SampleTargets    []string          `json:"sample_targets"`
	Filter           ReviewGroupFilter `json:"filter"`
}

// ReviewGroupResult is a page of groups plus exact totals.
type ReviewGroupResult struct {
	GroupBy  string   `json:"group_by"`
	Sort     string   `json:"sort"`
	Statuses []string `json:"statuses"`
	Limit    int      `json:"limit"`
	Offset   int      `json:"offset"`
	// TotalReviews counts the review items matching the filters;
	// GroupedReviews counts those that fell into at least one bucket
	// (ids_sid / host_sid only bucket ids_alert reviews).
	TotalReviews   int           `json:"total_reviews"`
	GroupedReviews int           `json:"grouped_reviews"`
	TotalGroups    int           `json:"total_groups"`
	HasMore        bool          `json:"has_more"`
	Groups         []ReviewGroup `json:"groups"`
	Note           string        `json:"note,omitempty"`
}

// ReviewGroupSIDNote explains the ids_sid / host_sid buckets.
const ReviewGroupSIDNote = "ids_sid/host_sid bucket only ids_alert reviews, by the SID of each review's current (winning) evidence snapshot " +
	"(evidence.sid, else a 'SID:<n>' signature prefix); sid 0 collects every unattributed ids_alert review. " +
	"trigger_reason counts a multi-reason review in each of its buckets."

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ValidateReviewFilters checks the drill-down/list filters shared by
// ReviewQuery and ReviewGroupQuery.
func ValidateReviewFilters(role, targetType string, dstPort *int, minRisk int, search string, idsSID *int) error {
	if role != "" && !contains(HostRoles, role) {
		return invalidReviewQuery("unknown role %q: use one of %s", role, strings.Join(HostRoles, ", "))
	}
	if targetType != "" && !contains(ReviewTargetTypes, targetType) {
		return invalidReviewQuery("unknown target_type %q: use domain or raw_ip", targetType)
	}
	if dstPort != nil && (*dstPort < 0 || *dstPort > 65535) {
		return invalidReviewQuery("dst_port must be 0-65535")
	}
	if minRisk < 0 || minRisk > 100 {
		return invalidReviewQuery("min_risk must be 0-100")
	}
	if len(search) > MaxReviewSearchLen {
		return invalidReviewQuery("search must be at most %d bytes", MaxReviewSearchLen)
	}
	if idsSID != nil && *idsSID < 0 {
		return invalidReviewQuery("ids_sid must be >= 0 (0 = unattributed ids_alert reviews)")
	}
	return nil
}

// NormalizeReviewGroupQuery validates q and applies defaults (sort=count,
// limit 50, max 200).
func NormalizeReviewGroupQuery(q *ReviewGroupQuery) error {
	q.GroupBy = strings.ToLower(strings.TrimSpace(q.GroupBy))
	if q.GroupBy == "" {
		return invalidReviewQuery("group_by is required: use one of %s", strings.Join(ReviewGroupDimensions, ", "))
	}
	if !contains(ReviewGroupDimensions, q.GroupBy) {
		return invalidReviewQuery("unknown group_by %q: use one of %s", q.GroupBy, strings.Join(ReviewGroupDimensions, ", "))
	}
	q.Sort = strings.ToLower(strings.TrimSpace(q.Sort))
	if q.Sort == "" {
		q.Sort = GroupSortCount
	}
	if !contains(ReviewGroupSorts, q.Sort) {
		return invalidReviewQuery("unknown sort %q: use one of %s", q.Sort, strings.Join(ReviewGroupSorts, ", "))
	}
	if q.Limit < 0 || q.Limit > 200 {
		return invalidReviewQuery("limit must be 1-200")
	}
	if q.Offset < 0 {
		return invalidReviewQuery("offset must be >= 0")
	}
	q.Limit = NormalizeLimit(q.Limit, 50, 200)
	q.Search = strings.TrimSpace(q.Search)
	for _, st := range q.Statuses {
		if !contains(AllReviewStatuses, st) {
			return invalidReviewQuery("unknown review status %q", st)
		}
	}
	q.Domain = strings.TrimSpace(q.Domain)
	return ValidateReviewFilters(q.Role, q.TargetType, q.DstPort, q.MinRisk, q.Search, q.IDSSID)
}

// RowQuery is the ReviewQuery selecting every review item GroupReviews
// aggregates (no pagination).
func (q ReviewGroupQuery) RowQuery() ReviewQuery {
	return ReviewQuery{NetworkIDs: q.NetworkIDs, HostID: q.HostID, Role: q.Role, Statuses: q.Statuses, TargetType: q.TargetType,
		TriggerReason: q.TriggerReason, L4Proto: q.L4Proto, DstPort: q.DstPort, Search: q.Search, MinRisk: q.MinRisk,
		Target: q.Target, Domain: q.Domain, IDSSID: q.IDSSID}
}

// NeedsIDSEvidence reports whether the grouping buckets by ids SID.
func (q ReviewGroupQuery) NeedsIDSEvidence() bool {
	return q.GroupBy == GroupByIDSSID || q.GroupBy == GroupByHostSID
}

// ReadsIDSEvidence reports whether GroupReviews must load ids_alert evidence
// (SID buckets or an ids_sid filter).
func (q ReviewGroupQuery) ReadsIDSEvidence() bool {
	return q.NeedsIDSEvidence() || q.IDSSID != nil
}

// ---------------------------------------------------------------- row-level predicates

// HostRoleOf maps a host role ("" when the host row is missing) to its
// role bucket.
func HostRoleOf(role string) string {
	if strings.TrimSpace(role) == "" {
		return "unknown"
	}
	return role
}

// canonicalDomainTarget is the domain-dimension spelling of a target.
func canonicalDomainTarget(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// ReviewDomainKey is a review's domain-dimension bucket: the registrable
// domain (eTLD+1, internal/domain) of a domain target, DomainBucketRawIP for
// raw-IP targets, DomainBucketOther otherwise.
func ReviewDomainKey(targetType, target string) string {
	switch targetType {
	case "domain":
		t := canonicalDomainTarget(target)
		if t == "" {
			return DomainBucketOther
		}
		return domain.ETLDPlusOne(t)
	case "raw_ip":
		return DomainBucketRawIP
	}
	return DomainBucketOther
}

// ReviewMatchesDomain reports whether r matches the domain drill-down d: its
// domain bucket equals d, or (for domain targets) its exact target equals d.
func ReviewMatchesDomain(r ReviewItemRecord, d string) bool {
	if d == DomainBucketRawIP || d == DomainBucketOther {
		return ReviewDomainKey(r.TargetType, r.Target) == d
	}
	d = canonicalDomainTarget(d)
	if ReviewDomainKey(r.TargetType, r.Target) == d {
		return true
	}
	return r.TargetType == "domain" && canonicalDomainTarget(r.Target) == d
}

func hasReason(reasons []string, want string) bool {
	return contains(reasons, want)
}

// ReviewIDSSID returns (sid, signature, true) for an ids_alert review (sid 0
// = unattributed), using the same extraction as SummarizeReviews.
func ReviewIDSSID(r ReviewItemRecord) (int, string, bool) {
	if !hasReason(r.TriggerReasons, "ids_alert") {
		return 0, "", false
	}
	sid, sig := ReviewEvidenceSID(r.EvidenceJSON)
	return sid, sig, true
}

// NeedsPostFilter reports whether q has filters evaluated in Go after the SQL
// prefilter (domain, ids_sid, search): both stores then stream candidate rows
// in order and paginate in Go so counts and pages stay exact.
func (q ReviewQuery) NeedsPostFilter() bool {
	return q.Domain != "" || q.IDSSID != nil || strings.TrimSpace(q.Search) != ""
}

// ReviewMatchesPost applies q's Go-side filters to r; displayName is r's
// host display name ("" when unknown).
func ReviewMatchesPost(q ReviewQuery, r ReviewItemRecord, displayName string) bool {
	if q.Domain != "" && !ReviewMatchesDomain(r, q.Domain) {
		return false
	}
	if q.IDSSID != nil {
		sid, _, ok := ReviewIDSSID(r)
		if !ok || sid != *q.IDSSID {
			return false
		}
	}
	if s := strings.ToLower(strings.TrimSpace(q.Search)); s != "" {
		hay := strings.ToLower(strings.Join(append([]string{r.Target, r.HostID, displayName, r.NetworkID, r.Status}, r.TriggerReasons...), "\x00"))
		if !strings.Contains(hay, s) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- aggregation

type groupAcc struct {
	ReviewGroup
	hosts   map[string]struct{}
	targets map[string]int
	sigs    map[string]int
	host    string // network_id/host_id for host-scoped dimensions
}

// ReviewGrouper is the dialect-neutral GroupReviews aggregate: both stores
// stream every matching row (with its host display name and role) into Add
// and then call Finish, so SQLite and PostgreSQL bucket identically.
type ReviewGrouper struct {
	q       ReviewGroupQuery
	groups  map[string]*groupAcc
	total   int
	grouped int
	names   map[string]string
}

// NewReviewGrouper starts a GroupReviews aggregate for a normalized q.
func NewReviewGrouper(q ReviewGroupQuery) *ReviewGrouper {
	return &ReviewGrouper{q: q, groups: map[string]*groupAcc{}, names: map[string]string{}}
}

func intPtr(v int) *int { return &v }

// Add folds one review row (already matching q's filters) into the aggregate.
func (g *ReviewGrouper) Add(r ReviewItemRecord, displayName, role string) {
	g.total++
	role = HostRoleOf(role)
	hostKey := r.NetworkID + "/" + r.HostID
	if displayName != "" {
		g.names[hostKey] = displayName
	}
	hostLabel := func() string {
		if displayName != "" {
			return displayName
		}
		return r.HostID
	}
	type bucket struct {
		key, label, subtitle string
		filter               ReviewGroupFilter
		sig                  string
	}
	var buckets []bucket
	proto := r.L4Proto
	portLabel := fmt.Sprintf("%s/%d", proto, r.DstPort)
	hostFilter := ReviewGroupFilter{NetworkID: r.NetworkID, HostID: r.HostID}
	switch g.q.GroupBy {
	case GroupByHost:
		buckets = append(buckets, bucket{key: "host:" + hostKey, label: hostLabel(),
			subtitle: fmt.Sprintf("%s · %s · %s", r.HostID, r.NetworkID, role), filter: hostFilter})
	case GroupByRole:
		buckets = append(buckets, bucket{key: "role:" + role, label: role, subtitle: "host role", filter: ReviewGroupFilter{Role: role}})
	case GroupByTarget:
		buckets = append(buckets, bucket{key: "target:" + r.TargetType + ":" + r.Target, label: r.Target, subtitle: r.TargetType,
			filter: ReviewGroupFilter{TargetType: r.TargetType, Target: r.Target}})
	case GroupByDomain:
		d := ReviewDomainKey(r.TargetType, r.Target)
		sub := "registrable domain (eTLD+1)"
		switch d {
		case DomainBucketRawIP:
			sub = "raw IP targets (no domain)"
		case DomainBucketOther:
			sub = "targets without a domain"
		}
		buckets = append(buckets, bucket{key: "domain:" + d, label: d, subtitle: sub, filter: ReviewGroupFilter{Domain: d}})
	case GroupByPort:
		buckets = append(buckets, bucket{key: "port:" + portLabel, label: portLabel, subtitle: "protocol / destination port",
			filter: ReviewGroupFilter{L4Proto: proto, DstPort: intPtr(r.DstPort)}})
	case GroupByTriggerReason:
		seen := map[string]struct{}{}
		for _, reason := range r.TriggerReasons {
			if _, dup := seen[reason]; dup || reason == "" {
				continue
			}
			seen[reason] = struct{}{}
			buckets = append(buckets, bucket{key: "reason:" + reason, label: reason, subtitle: "trigger reason",
				filter: ReviewGroupFilter{TriggerReason: reason}})
		}
	case GroupByHostPort:
		f := hostFilter
		f.L4Proto, f.DstPort = proto, intPtr(r.DstPort)
		buckets = append(buckets, bucket{key: "host_port:" + hostKey + "/" + portLabel, label: hostLabel() + " · " + portLabel,
			subtitle: fmt.Sprintf("%s · %s · %s", r.HostID, r.NetworkID, role), filter: f})
	case GroupByIDSSID, GroupByHostSID:
		sid, sig, ok := ReviewIDSSID(r)
		if !ok {
			break
		}
		sidLabel := "SID " + strconv.Itoa(sid)
		if sid == 0 {
			sidLabel = "Unattributed (no SID)"
		}
		if g.q.GroupBy == GroupByIDSSID {
			buckets = append(buckets, bucket{key: "sid:" + strconv.Itoa(sid), label: sidLabel, filter: ReviewGroupFilter{IDSSID: intPtr(sid)}, sig: sig})
		} else {
			f := hostFilter
			f.IDSSID = intPtr(sid)
			buckets = append(buckets, bucket{key: "host_sid:" + hostKey + "/" + strconv.Itoa(sid), label: hostLabel() + " · " + sidLabel,
				filter: f, sig: sig})
		}
	}
	if len(buckets) > 0 {
		g.grouped++
	}
	for _, b := range buckets {
		a := g.groups[b.key]
		if a == nil {
			a = &groupAcc{ReviewGroup: ReviewGroup{Key: b.key, Label: b.label, Subtitle: b.subtitle, Filter: b.filter,
				OldestCreatedAt: r.CreatedAt, NewestUpdatedAt: r.UpdatedAt},
				hosts: map[string]struct{}{}, targets: map[string]int{}, sigs: map[string]int{}}
			switch g.q.GroupBy {
			case GroupByHost, GroupByHostPort, GroupByHostSID:
				a.host = hostKey
			}
			g.groups[b.key] = a
		}
		a.ReviewCount++
		a.TotalOccurrences += r.OccurrenceCount
		a.MaxRisk = max(a.MaxRisk, r.RiskScore)
		if r.CreatedAt.Before(a.OldestCreatedAt) {
			a.OldestCreatedAt = r.CreatedAt
		}
		if r.UpdatedAt.After(a.NewestUpdatedAt) {
			a.NewestUpdatedAt = r.UpdatedAt
		}
		a.hosts[hostKey] = struct{}{}
		a.targets[r.Target]++
		if b.sig != "" {
			a.sigs[b.sig]++
		}
	}
}

// topKeys returns up to n keys of m by count desc, then key asc.
func topKeys(m map[string]int, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

// Finish sorts (deterministic tie-breakers), pages, and returns the result.
func (g *ReviewGrouper) Finish() *ReviewGroupResult {
	all := make([]ReviewGroup, 0, len(g.groups))
	for _, a := range g.groups {
		a.HostCount = len(a.hosts)
		a.SampleTargets = topKeys(a.targets, ReviewGroupSampleTargets)
		if a.host != "" && g.names[a.host] != "" && g.q.GroupBy == GroupByHost {
			a.Label = g.names[a.host]
		}
		if len(a.sigs) > 0 {
			sigs := topKeys(a.sigs, 1)
			a.Subtitle = sigs[0]
			if len(a.sigs) > 1 {
				a.Subtitle += fmt.Sprintf(" (+%d more signatures)", len(a.sigs)-1)
			}
		} else if g.q.NeedsIDSEvidence() && a.Subtitle == "" {
			a.Subtitle = "no signature recorded"
		}
		all = append(all, a.ReviewGroup)
	}
	metric := func(x ReviewGroup) (int64, time.Time) {
		switch g.q.Sort {
		case GroupSortRisk:
			return int64(x.MaxRisk), time.Time{}
		case GroupSortOccurrences:
			return x.TotalOccurrences, time.Time{}
		case GroupSortRecent:
			return 0, x.NewestUpdatedAt
		}
		return int64(x.ReviewCount), time.Time{}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		ma, ta := metric(a)
		mb, tb := metric(b)
		if ma != mb {
			return ma > mb
		}
		if !ta.Equal(tb) {
			return ta.After(tb)
		}
		if a.ReviewCount != b.ReviewCount {
			return a.ReviewCount > b.ReviewCount
		}
		if a.MaxRisk != b.MaxRisk {
			return a.MaxRisk > b.MaxRisk
		}
		if a.TotalOccurrences != b.TotalOccurrences {
			return a.TotalOccurrences > b.TotalOccurrences
		}
		return a.Key < b.Key
	})
	res := &ReviewGroupResult{GroupBy: g.q.GroupBy, Sort: g.q.Sort, Statuses: append([]string{}, g.q.Statuses...),
		Limit: g.q.Limit, Offset: g.q.Offset, TotalReviews: g.total, GroupedReviews: g.grouped, TotalGroups: len(all)}
	if g.q.NeedsIDSEvidence() || g.q.GroupBy == GroupByTriggerReason {
		res.Note = ReviewGroupSIDNote
	}
	start := min(g.q.Offset, len(all))
	end := min(start+g.q.Limit, len(all))
	res.Groups = all[start:end]
	res.HasMore = end < len(all)
	return res
}

// ---------------------------------------------------------------- shared SQL

// ReviewHostNameSQL / ReviewHostRoleSQL are the (dialect-neutral) correlated
// sub-selects reading a review row's host display name and role bucket.
const (
	ReviewHostNameSQL = `COALESCE((SELECT h.display_name FROM hosts h WHERE h.network_id = review_items.network_id AND h.id = review_items.host_id), '')`
	ReviewHostRoleSQL = `COALESCE(NULLIF((SELECT h.role FROM hosts h WHERE h.network_id = review_items.network_id AND h.id = review_items.host_id), ''), 'unknown')`
)

// ReviewDomainPrefilterSQL is a dialect-neutral SQL superset of the Go-side
// domain filter d (narrowing by target_type only).
func ReviewDomainPrefilterSQL(d string) string {
	switch d {
	case DomainBucketRawIP:
		return "target_type = 'raw_ip'"
	case DomainBucketOther:
		return "target_type NOT IN ('domain', 'raw_ip')"
	}
	return "target_type = 'domain'"
}
