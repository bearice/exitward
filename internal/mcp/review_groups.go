package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/store"
)

// reviewGroupTools: group_reviews (read, network-scoped).
func (s *Server) reviewGroupTools() []map[string]any {
	return []map[string]any{
		toolDef("group_reviews", "Exact review-item group_by aggregate (mirrors GET /api/v1/reviews/groups). group_by: host, role, target, domain (registrable eTLD+1; '(raw_ip)' for raw-IP targets), port (l4_proto/dst_port; l4_proto \"\" = blank protocol), trigger_reason (a multi-reason review counts in each bucket), ids_sid (ids_alert reviews by winning-evidence SID; 0 = unattributed), host_port, host_sid. Each group has key, label, subtitle, review_count, total_occurrences, host_count, max_risk, oldest_created_at, newest_updated_at, sample_targets, and filter: pass filter's fields to list_review_items (with the same status/filters) to list exactly that group's reviews (trigger_reasons and domains already include this query's own values). label/subtitle/sample_targets are display strings bounded to 256 characters; filter is never shortened. status defaults to open (all active); use all for every status. Pages are trimmed to the response budget (truncated=true; continue with next_offset).", map[string]any{
			"group_by":        map[string]any{"type": "string", "enum": store.ReviewGroupDimensions},
			"network_id":      map[string]any{"type": "string", "description": "Restrict to one network (default: every network the token can read)."},
			"status":          map[string]any{"type": "string", "description": "Exact status, open/pending/active (default), triaged, resolved/closed, or all."},
			"sort":            map[string]any{"type": "string", "enum": store.ReviewGroupSorts, "default": "count"},
			"host_id":         map[string]any{"type": "string"},
			"role":            map[string]any{"type": "string", "enum": store.HostRoles},
			"target_type":     map[string]any{"type": "string", "enum": store.ReviewTargetTypes},
			"trigger_reason":  map[string]any{"type": "string"},
			"trigger_reasons": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": store.MaxFilterListLen, "description": "Every listed reason is required (AND, with trigger_reason)."},
			"l4_proto":        map[string]any{"type": "string", "description": "Exact protocol; \"\" selects reviews with a blank protocol. Omit for any protocol."},
			"dst_port":        map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
			"search":          map[string]any{"type": "string", "maxLength": store.MaxReviewSearchLen, "description": "Case-insensitive substring over target, host id/name, network, status, reasons."},
			"min_risk":        map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
			"target":          map[string]any{"type": "string", "description": "Exact target (nested drill-down)."},
			"domain":          map[string]any{"type": "string", "description": "Registrable domain bucket, '(raw_ip)', '(other)', or exact domain target (nested drill-down)."},
			"domains":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": store.MaxFilterListLen, "description": "Every listed domain filter must match (AND, with domain)."},
			"ids_sid":         map[string]any{"type": "integer", "minimum": 0, "description": "ids_alert reviews with this winning SID (0 = unattributed; nested drill-down)."},
			"limit":           map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
			"offset":          map[string]any{"type": "integer", "minimum": 0},
		}, []string{"group_by"}),
	}
}

type groupReviewsArgs struct {
	GroupBy        string   `json:"group_by"`
	NetworkID      string   `json:"network_id"`
	Status         string   `json:"status"`
	Sort           string   `json:"sort"`
	HostID         string   `json:"host_id"`
	Role           string   `json:"role"`
	TargetType     string   `json:"target_type"`
	TriggerReason  string   `json:"trigger_reason"`
	TriggerReasons []string `json:"trigger_reasons"`
	L4Proto        *string  `json:"l4_proto"`
	DstPort        *int     `json:"dst_port"`
	Search         string   `json:"search"`
	MinRisk        int      `json:"min_risk"`
	Target         string   `json:"target"`
	Domain         string   `json:"domain"`
	Domains        []string `json:"domains"`
	IDSSID         *int     `json:"ids_sid"`
	Limit          *int     `json:"limit"`
	Offset         int      `json:"offset"`
}

// reviewStatusesArg resolves a status argument (empty = every active status,
// all/any = every status).
func reviewStatusesArg(raw string) ([]string, error) {
	switch st := strings.ToLower(strings.TrimSpace(raw)); st {
	case "all", "any":
		return nil, nil
	case "":
		return append([]string(nil), store.ActiveReviewStatuses...), nil
	default:
		statuses, err := store.ResolveReviewStatusFilter(st)
		if err != nil {
			return nil, invalidArgs("%v (or all)", err)
		}
		return statuses, nil
	}
}

// maxGroupDisplayRunes bounds group_reviews display strings (label,
// subtitle, sample_targets). key and filter are never shortened.
const maxGroupDisplayRunes = 256

func boundDisplay(s string) string {
	if utf8.RuneCountInString(s) <= maxGroupDisplayRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxGroupDisplayRunes-1]) + "…"
}

func boundGroup(g store.ReviewGroup) store.ReviewGroup {
	g.Label, g.Subtitle = boundDisplay(g.Label), boundDisplay(g.Subtitle)
	samples := make([]string, len(g.SampleTargets))
	for i, t := range g.SampleTargets {
		samples[i] = boundDisplay(t)
	}
	g.SampleTargets = samples
	return g
}

func (s *Server) groupReviews(ctx context.Context, p *authz.Principal, rawArgs json.RawMessage) (any, error) {
	var a groupReviewsArgs
	if err := decodeStrictArgs(rawArgs, &a); err != nil {
		return nil, err
	}
	nets := p.AllowedNetworks()
	if n := strings.TrimSpace(a.NetworkID); n != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, n); err != nil {
			return nil, err
		}
		nets = []string{n}
	}
	statuses, err := reviewStatusesArg(a.Status)
	if err != nil {
		return nil, err
	}
	reasons, err := mergeList("trigger_reason", a.TriggerReason, a.TriggerReasons)
	if err != nil {
		return nil, invalidArgs("%v", err)
	}
	domains, err := mergeList("domain", a.Domain, a.Domains)
	if err != nil {
		return nil, invalidArgs("%v", err)
	}
	if a.L4Proto != nil {
		v := strings.TrimSpace(*a.L4Proto)
		a.L4Proto = &v
	}
	q := store.ReviewGroupQuery{NetworkIDs: nets, GroupBy: a.GroupBy, Sort: a.Sort, Statuses: statuses,
		HostID: strings.TrimSpace(a.HostID), Role: strings.TrimSpace(a.Role), TargetType: strings.TrimSpace(a.TargetType),
		TriggerReasons: reasons, L4Proto: a.L4Proto, DstPort: a.DstPort,
		Search: a.Search, MinRisk: a.MinRisk, Offset: a.Offset, Target: a.Target, Domains: domains, IDSSID: a.IDSSID}
	if a.Limit != nil {
		if *a.Limit < 1 {
			return nil, invalidArgs("limit must be 1-200")
		}
		q.Limit = *a.Limit
	}
	if err := store.NormalizeReviewGroupQuery(&q); err != nil {
		return nil, invalidArgs("%v", err)
	}
	res, err := s.store.GroupReviews(ctx, q)
	if err != nil {
		return nil, err
	}
	groups := make([]store.ReviewGroup, len(res.Groups))
	for i, g := range res.Groups {
		groups[i] = boundGroup(g)
	}
	page := func(n int) map[string]any {
		out := map[string]any{
			"group_by": res.GroupBy, "sort": res.Sort, "statuses": res.Statuses, "limit": res.Limit, "offset": res.Offset,
			"total_reviews": res.TotalReviews, "grouped_reviews": res.GroupedReviews, "total_groups": res.TotalGroups,
			"groups": groups[:n], "count": n, "truncated": n < len(groups),
			"has_more": res.HasMore || n < len(groups),
		}
		if res.HasMore || n < len(groups) {
			out["next_offset"] = res.Offset + n
		}
		if res.Note != "" {
			out["note"] = res.Note
		}
		return out
	}
	if envelopeSize(ctx, page(len(groups))) <= responseBudget {
		return page(len(groups)), nil
	}
	lo, hi := 0, len(groups)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if envelopeSize(ctx, page(mid)) <= responseBudget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 {
		// Never hand out a non-advancing next_offset.
		return nil, invalidArgs("group %d alone exceeds the %d byte response budget (its drill-down filter cannot be shortened); use GET /api/v1/reviews/groups or narrow the query (e.g. a different group_by)",
			res.Offset, maxResponseBytes)
	}
	return page(lo), nil
}
