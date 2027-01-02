package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bearice/exitward/internal/domain"
)

// FixedWidthUTC is a 27-character fixed-width UTC timestamp with microsecond precision
// matching PostgreSQL TIMESTAMPTZ precision and preserving strict lexicographical order in SQLite.
const FixedWidthUTC = "2006-01-02T15:04:05.000000Z"

func NewID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.NewString()
	}
	return id.String()
}

func FormatTime(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(FixedWidthUTC)
}

func ParseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(FixedWidthUTC, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func MergeStringSlices(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, v := range a {
		v = strings.TrimSpace(v)
		if v != "" {
			set[v] = struct{}{}
		}
	}
	for _, v := range b {
		v = strings.TrimSpace(v)
		if v != "" {
			set[v] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func MergeCSV(a, b string) string {
	var parts []string
	if a != "" {
		parts = append(parts, strings.Split(a, ",")...)
	}
	if b != "" {
		parts = append(parts, strings.Split(b, ",")...)
	}
	return strings.Join(MergeStringSlices(parts, nil), ",")
}

func MarshalStringSlice(s []string) string {
	if len(s) == 0 {
		return "[]"
	}
	b, err := json.Marshal(MergeStringSlices(s, nil))
	if err != nil {
		return "[]"
	}
	return string(b)
}

func UnmarshalStringSlice(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func NormalizeLimit(limit, def, max int) int {
	if limit <= 0 {
		return def
	}
	if limit > max {
		return max
	}
	return limit
}

// ResetBeaconAfterDismissal restarts a beacon accumulator after an operator
// dismissed beacon_suspected at cutoff: when flowStart is strictly after
// cutoff and the newest accumulated sample is at or before it, the stats
// (and score) are discarded so only post-dismissal samples count toward a
// re-raise. A zero cutoff, an empty accumulator, an accumulator already
// restarted after cutoff, or a historical flowStart leave st unchanged.
func ResetBeaconAfterDismissal(st BeaconStats, flowStart, cutoff time.Time) BeaconStats {
	if cutoff.IsZero() || st.LastStart == nil {
		return st
	}
	fs := flowStart.UTC().Truncate(time.Microsecond)
	if !fs.After(cutoff) || st.LastStart.After(cutoff) {
		return st
	}
	return BeaconStats{}
}

// AccumulateBeacon folds one flow start into the Welford inter-arrival
// accumulator. Out-of-order starts are ignored; starts closer than
// minIntervalSec to the previous one are treated as a burst of parallel
// connections and do not advance the reference point.
func AccumulateBeacon(st BeaconStats, flowStart time.Time, minIntervalSec int) BeaconStats {
	fs := flowStart.UTC().Truncate(time.Microsecond)
	if st.LastStart == nil {
		st.LastStart = &fs
		return st
	}
	if !fs.After(*st.LastStart) {
		return st
	}
	iv := fs.Sub(*st.LastStart).Seconds()
	if iv < float64(minIntervalSec) {
		return st
	}
	st.Samples++
	delta := iv - st.MeanSec
	st.MeanSec += delta / float64(st.Samples)
	st.M2 += delta * (iv - st.MeanSec)
	st.LastStart = &fs
	return st
}

// PickFlowDomain selects the canonical domain for a flow_summaries row in
// strict priority order: direct L7 SNI > HTTP Host (strict :port stripping) >
// matched_domain. Each candidate is validated via domain.Normalize so an
// IP-literal or malformed SNI/Host never shadows a valid lower-priority value.
func PickFlowDomain(sni, httpHost, matchedDomain string) string {
	if norm, err := domain.Normalize(sni); err == nil {
		return norm
	}
	if norm, err := domain.Normalize(domain.StripOptionalPort(httpHost)); err == nil {
		return norm
	}
	if norm, err := domain.Normalize(matchedDomain); err == nil {
		return norm
	}
	return ""
}

// NormalizeObservedHost fills defaults for an auto-created inventory host.
func NormalizeObservedHost(h HostRecord) HostRecord {
	now := time.Now().UTC()
	if h.CreatedAt.IsZero() {
		h.CreatedAt = now
	}
	if h.UpdatedAt.IsZero() {
		h.UpdatedAt = h.CreatedAt
	}
	if h.Role == "" {
		h.Role = "unknown"
	}
	if h.Mode == "" {
		h.Mode = "observe"
	}
	if h.AgentAutonomy == "" {
		h.AgentAutonomy = "suggest_only"
	}
	if h.DisplayName == "" {
		h.DisplayName = h.ID
	}
	if h.NameSource == "" {
		h.NameSource = "auto"
	}
	return h
}

// ReviewDigest binds a review decision to its owning host, evidence and
// trigger reasons. Any change to the owner or evidence changes the digest, so
// approvals or assessments computed against an older state are rejected.
func ReviewDigest(hostID, evidenceJSON string, reasons []string) string {
	return SHA256Hex([]byte(hostID + "\x00" + evidenceJSON + "\x00" + strings.Join(MergeStringSlices(reasons, nil), ",")))
}

// MergeReviewEvidence folds a merged-away review's evidence into the target's.
func MergeReviewEvidence(targetJSON, sourceJSON, sourceReviewID, sourceHostID string) string {
	tgt := map[string]any{}
	if err := json.Unmarshal([]byte(targetJSON), &tgt); err != nil || tgt == nil {
		tgt = map[string]any{"original_evidence": targetJSON}
	}
	var src any
	if err := json.Unmarshal([]byte(sourceJSON), &src); err != nil {
		src = sourceJSON
	}
	merged, _ := tgt["merged_evidence"].([]any)
	merged = append(merged, map[string]any{"review_id": sourceReviewID, "host_id": sourceHostID, "evidence": src})
	tgt["merged_evidence"] = merged
	b, _ := json.Marshal(tgt)
	return string(b)
}

// RebindReviewEvidence annotates a review moved from sourceHostID.
func RebindReviewEvidence(evidenceJSON, sourceHostID string) string {
	ev := map[string]any{}
	if err := json.Unmarshal([]byte(evidenceJSON), &ev); err != nil || ev == nil {
		ev = map[string]any{"original_evidence": evidenceJSON}
	}
	prev, _ := ev["merged_from_hosts"].([]any)
	ev["merged_from_hosts"] = append(prev, sourceHostID)
	b, _ := json.Marshal(ev)
	return string(b)
}

// MACFromHostID recovers the MAC of an auto-created mac-<12hex> host.
func MACFromHostID(id string) (string, bool) {
	h, ok := strings.CutPrefix(id, "mac-")
	if !ok || len(h) != 12 {
		return "", false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", false
	}
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = strings.ToLower(h[2*i : 2*i+2])
	}
	return strings.Join(parts, ":"), true
}

// MarshalIntSlice encodes ints as a JSON array ("[]" for nil).
func MarshalIntSlice(v []int) string {
	if len(v) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// UnmarshalIntSlice decodes a JSON int array, returning an empty slice on error.
func UnmarshalIntSlice(raw string) []int {
	out := []int{}
	_ = json.Unmarshal([]byte(raw), &out)
	if out == nil {
		out = []int{}
	}
	return out
}

// MarshalStringList encodes strings as a JSON array preserving order ("[]" for nil).
func MarshalStringList(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// UnmarshalStringList decodes a JSON string array, returning an empty slice on error.
func UnmarshalStringList(raw string) []string {
	out := []string{}
	_ = json.Unmarshal([]byte(raw), &out)
	if out == nil {
		out = []string{}
	}
	return out
}

// HostContextRaw converts a stored hosts.context_json value to the API form
// (an empty value reads back as the empty object).
func HostContextRaw(s string) json.RawMessage {
	if strings.TrimSpace(s) == "" || !json.Valid([]byte(s)) {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(s)
}

// HostContextText converts HostRecord.Context to its stored form ("{}" when unset).
func HostContextText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	return string(raw)
}

// NameSet collects distinct non-empty names in first-seen order.
type NameSet struct {
	seen map[string]bool
	list []string
}

// Add records each non-empty name once.
func (n *NameSet) Add(names ...string) {
	for _, v := range names {
		if v == "" || n.seen[v] {
			continue
		}
		if n.seen == nil {
			n.seen = map[string]bool{}
		}
		n.seen[v] = true
		n.list = append(n.list, v)
	}
}

// List returns the collected names (never nil).
func (n *NameSet) List() []string {
	if n.list == nil {
		return []string{}
	}
	return n.list
}
