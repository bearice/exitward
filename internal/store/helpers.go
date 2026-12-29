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
