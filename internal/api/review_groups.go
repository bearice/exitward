package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/store"
)

// registerReviewGroups adds the read-only review aggregate endpoints. Both are
// literal paths, so http.ServeMux matches them ahead of GET /api/v1/reviews/{id}.
func (s *Server) registerReviewGroups(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/reviews/summary", s.handleReviewSummary)
	mux.HandleFunc("GET /api/v1/reviews/groups", s.handleReviewGroups)
}

// strictQuery rejects query parameters outside allowed (400).
func strictQuery(w http.ResponseWriter, r *http.Request, allowed ...string) (url.Values, bool) {
	q := r.URL.Query()
	var unknown []string
	for k := range q {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown query parameter(s): %s (accepted: %s)", strings.Join(unknown, ", "), strings.Join(allowed, ", ")))
		return nil, false
	}
	return q, true
}

// strictInt parses an optional integer query parameter (400 on garbage).
func strictInt(w http.ResponseWriter, q url.Values, key string) (*int, bool) {
	v := strings.TrimSpace(q.Get(key))
	if v == "" {
		return nil, true
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%s must be an integer", key))
		return nil, false
	}
	return &n, true
}

// reviewStatuses resolves a status parameter; defOpen selects every active
// status when empty. "all"/"any" select every status.
func reviewStatuses(raw string, defOpen bool) ([]string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "all", "any":
		return nil, nil
	case "":
		if defOpen {
			return append([]string(nil), store.ActiveReviewStatuses...), nil
		}
		return nil, nil
	default:
		return store.ResolveReviewStatusFilter(v)
	}
}

// handleReviewSummary: GET /api/v1/reviews/summary (read, network-scoped).
func (s *Server) handleReviewSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	q, ok := strictQuery(w, r, "network_id", "status", "host_id", "top_n")
	if !ok {
		return
	}
	netID := strings.TrimSpace(q.Get("network_id"))
	if netID == "" {
		nets := p.AllowedNetworks()
		if len(nets) != 1 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("network_id is required (token spans %d networks)", len(nets)))
			return
		}
		netID = nets[0]
	}
	if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	statuses, err := reviewStatuses(q.Get("status"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error()+" (or all)")
		return
	}
	topN, ok := strictInt(w, q, "top_n")
	if !ok {
		return
	}
	n := 0
	if topN != nil {
		if *topN < 1 || *topN > 100 {
			writeError(w, http.StatusBadRequest, "top_n must be 1-100")
			return
		}
		n = *topN
	}
	sum, err := s.store.SummarizeReviews(r.Context(), store.ReviewSummaryQuery{NetworkID: netID, Statuses: statuses,
		HostID: strings.TrimSpace(q.Get("host_id")), TopN: n})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

// reviewGroupParams are the accepted GET /api/v1/reviews/groups parameters.
var reviewGroupParams = []string{"network_id", "group_by", "sort", "status", "host_id", "role", "target_type", "trigger_reason",
	"l4_proto", "dst_port", "search", "min_risk", "limit", "offset", "target", "domain", "ids_sid"}

// handleReviewGroups: GET /api/v1/reviews/groups (read, network-scoped).
func (s *Server) handleReviewGroups(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	q, ok := strictQuery(w, r, reviewGroupParams...)
	if !ok {
		return
	}
	nets, ok := readNetworks(w, r, p)
	if !ok {
		return
	}
	statuses, err := reviewStatuses(q.Get("status"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error()+" (or all)")
		return
	}
	gq := store.ReviewGroupQuery{NetworkIDs: nets, GroupBy: q.Get("group_by"), Sort: q.Get("sort"), Statuses: statuses,
		HostID: strings.TrimSpace(q.Get("host_id")), Role: strings.TrimSpace(q.Get("role")), TargetType: strings.TrimSpace(q.Get("target_type")),
		TriggerReasons: listParam(q, "trigger_reason"), L4Proto: l4ProtoParam(q), Search: q.Get("search"),
		Target: q.Get("target"), Domains: listParam(q, "domain")}
	if gq.DstPort, ok = strictInt(w, q, "dst_port"); !ok {
		return
	}
	if gq.IDSSID, ok = strictInt(w, q, "ids_sid"); !ok {
		return
	}
	for _, f := range []struct {
		key string
		dst *int
	}{{"min_risk", &gq.MinRisk}, {"limit", &gq.Limit}, {"offset", &gq.Offset}} {
		v, ok := strictInt(w, q, f.key)
		if !ok {
			return
		}
		if v != nil {
			*f.dst = *v
		}
	}
	if q.Has("limit") && gq.Limit == 0 {
		writeError(w, http.StatusBadRequest, "limit must be 1-200")
		return
	}
	if err := store.NormalizeReviewGroupQuery(&gq); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.store.GroupReviews(r.Context(), gq)
	if errors.Is(err, store.ErrInvalidReviewQuery) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// listParam reads a multi-valued (AND) filter: repeated and/or
// comma-separated values; empty entries are ignored.
func listParam(q url.Values, key string) []string {
	var out []string
	for _, v := range store.SplitFilterValues(q[key]) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// l4ProtoParam distinguishes an absent l4_proto (nil = any protocol) from an
// exact protocol value. The value is matched exactly with no aliases:
// "l4_proto=" selects a blank protocol, "l4_proto=none" the literal stored
// protocol "none", "l4_proto=udp" udp.
func l4ProtoParam(q url.Values) *string {
	if !q.Has("l4_proto") {
		return nil
	}
	v := strings.TrimSpace(q.Get("l4_proto"))
	return &v
}

// reviewListFilters parses every GET /api/v1/reviews filter into q (strict:
// 400 on malformed integers, out-of-range values, or unknown enums).
func reviewListFilters(w http.ResponseWriter, r *http.Request, q *store.ReviewQuery) bool {
	v := r.URL.Query()
	statuses, err := reviewStatuses(v.Get("status"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error()+" (or all)")
		return false
	}
	q.Statuses = statuses
	q.HostID = v.Get("host_id")
	q.TargetType = v.Get("target_type")
	q.Role = strings.TrimSpace(v.Get("role"))
	q.L4Proto = l4ProtoParam(v)
	q.Target = v.Get("target")
	q.Search = strings.TrimSpace(v.Get("search"))
	if q.TriggerReasons, err = store.CleanFilterList("trigger_reason", listParam(v, "trigger_reason")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if q.Domains, err = store.CleanFilterList("domain", listParam(v, "domain")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	var ok bool
	if q.DstPort, ok = strictInt(w, v, "dst_port"); !ok {
		return false
	}
	if q.IDSSID, ok = strictInt(w, v, "ids_sid"); !ok {
		return false
	}
	q.Limit = 50
	for _, f := range []struct {
		key      string
		dst      *int
		min, max int
	}{{"min_risk", &q.MinRisk, 0, 100}, {"limit", &q.Limit, 1, 200}, {"offset", &q.Offset, 0, 1 << 30}} {
		n, ok := strictInt(w, v, f.key)
		if !ok {
			return false
		}
		if n == nil {
			continue
		}
		if *n < f.min || *n > f.max {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%s must be %d-%d", f.key, f.min, f.max))
			return false
		}
		*f.dst = *n
	}
	if err := store.ValidateReviewFilters(q.Role, q.TargetType, q.DstPort, q.MinRisk, q.Search, q.IDSSID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}
