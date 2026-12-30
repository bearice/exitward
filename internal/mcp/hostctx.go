package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

// errInvalidArgs marks MCP argument validation failures (JSON-RPC -32602).
var errInvalidArgs = errors.New("invalid arguments")

func invalidArgs(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalidArgs, fmt.Sprintf(format, args...))
}

// responseBudget is the byte budget tools trim responses to. envelopeSize
// measures the real JSON-RPC envelope (including the actual request id), so
// only a small safety margin is reserved.
const responseBudget = maxResponseBytes - 64

// hostContextTools are the host-context and review-ergonomics tools
// (migration 0008). get_host and summarize_reviews need only read;
// update_host_context is visible to triage or policy_admin tokens.
func (s *Server) hostContextTools(p *authz.Principal) []map[string]any {
	tools := []map[string]any{
		toolDef("get_host", "Get one host: full record, structured advisory context (summary, os, owner, tags, services, expected_egress, triage_guidance), context_version, active IPs/MACs, operator-managed static_ips / macs / cidrs (CIDR-mapped prefixes), and baseline/pending-review counts. Follows host merges.", map[string]any{
			"network_id": map[string]any{"type": "string"},
			"host_id":    map[string]any{"type": "string"},
		}, []string{"network_id", "host_id"}),
		toolDef("summarize_reviews", "Exact aggregate review counts for one network: total, by_status, top by_host, by_trigger_reason, and top by_ids_sid (sid, signature, count, host_count, total_occurrences). by_ids_sid counts REVIEW ITEMS by the SID of each review's current winning evidence snapshot (not raw per-signal counts; a review that absorbed several triggers/SIDs is attributed to its winning SID only, and its total_occurrences covers all of them); sid 0 = no SID in the snapshot (unattributed_ids_reviews). status defaults to open (all active statuses); use all for every status.", map[string]any{
			"network_id": map[string]any{"type": "string"},
			"status":     map[string]any{"type": "string", "description": "Exact status, open/pending/active, triaged, resolved/closed, or all."},
			"host_id":    map[string]any{"type": "string"},
			"top_n":      map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
		}, nil),
	}
	if p.HasCapability(authz.CapTriage) || p.HasCapability(authz.CapPolicyAdmin) {
		tools = append(tools, toolDef("update_host_context", "Replace a host's structured ADVISORY context (works on static and observed hosts). Documentation only: never creates or changes egress policy, state_version, or signed revisions. Pass expected_context_version from get_host for optimistic concurrency. Omit context to update notes only; pass {} to clear it.", map[string]any{
			"network_id": map[string]any{"type": "string"},
			"host_id":    map[string]any{"type": "string"},
			"context": map[string]any{"type": "object", "properties": map[string]any{
				"summary":         map[string]any{"type": "string", "maxLength": hostctx.MaxSummaryRunes},
				"os":              map[string]any{"type": "string", "maxLength": hostctx.MaxOSRunes},
				"owner":           map[string]any{"type": "string", "maxLength": hostctx.MaxOwnerRunes},
				"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": hostctx.MaxTags},
				"services":        map[string]any{"type": "array", "maxItems": hostctx.MaxServices, "items": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "description": map[string]any{"type": "string"}}, "required": []string{"name"}}},
				"expected_egress": map[string]any{"type": "array", "maxItems": hostctx.MaxExpectedEgress, "items": map[string]any{"type": "object", "properties": map[string]any{"target": map[string]any{"type": "string"}, "target_type": map[string]any{"type": "string", "enum": []string{hostctx.TargetDomain, hostctx.TargetDomainSuffix, hostctx.TargetIP, hostctx.TargetCIDR, "ip"}, "description": "ip is accepted as an alias of raw_ip."}, "proto": map[string]any{"type": "string", "enum": []string{"any", "tcp", "udp", "icmp", "icmpv6"}}, "ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "purpose": map[string]any{"type": "string"}}, "required": []string{"target"}}},
				"triage_guidance": map[string]any{"type": "string", "maxLength": hostctx.MaxGuidanceRunes},
			}},
			"notes":                    map[string]any{"type": "string", "maxLength": hostctx.MaxNotesBytes},
			"expected_context_version": map[string]any{"type": "integer", "minimum": 0},
			"reason":                   map[string]any{"type": "string", "maxLength": 1000},
			"idempotency_key":          map[string]any{"type": "string", "maxLength": 200},
		}, []string{"network_id", "host_id", "reason"}))
	}
	return tools
}

func (s *Server) executeHostContextTool(ctx context.Context, p *authz.Principal, name string, rawArgs json.RawMessage) (any, bool, error) {
	switch name {
	case "get_host":
		var a struct {
			NetworkID string `json:"network_id"`
			HostID    string `json:"host_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, true, err
		}
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, true, err
		}
		if strings.TrimSpace(a.HostID) == "" {
			return nil, true, invalidArgs("host_id is required")
		}
		out := map[string]any{}
		hs, err := s.store.GetHostSummary(ctx, a.NetworkID, a.HostID)
		if errors.Is(err, store.ErrNotFound) {
			cur, cerr := s.store.CurrentHost(ctx, a.NetworkID, a.HostID)
			if cerr != nil {
				return nil, true, cerr
			}
			out["merged_from"] = a.HostID
			hs, err = s.store.GetHostSummary(ctx, a.NetworkID, cur.ID)
		}
		if err != nil {
			return nil, true, err
		}
		// The structured context is returned once, as host.context.
		out["host"] = hs
		out["context_version"] = hs.ContextVersion
		out["static"] = !store.IsObservedHostID(hs.ID)
		out["note"] = "context is advisory operator documentation; it never changes egress policy"
		return out, true, nil

	case "update_host_context":
		if s.policy == nil {
			return nil, true, errors.New("policy service not configured")
		}
		var a struct {
			NetworkID              string          `json:"network_id"`
			HostID                 string          `json:"host_id"`
			Context                json.RawMessage `json:"context"`
			Notes                  *string         `json:"notes"`
			ExpectedContextVersion *int64          `json:"expected_context_version"`
			Reason                 string          `json:"reason"`
			IdempotencyKey         string          `json:"idempotency_key"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, true, err
		}
		if err := policy.AuthorizeHostContext(p, strings.TrimSpace(a.NetworkID)); err != nil {
			return nil, true, err
		}
		req := policy.HostContextRequest{NetworkID: a.NetworkID, HostID: a.HostID, Notes: a.Notes,
			ExpectedContextVersion: a.ExpectedContextVersion, Reason: a.Reason, IdempotencyKey: a.IdempotencyKey, RequestID: "mcp-" + store.NewID()}
		if raw := strings.TrimSpace(string(a.Context)); raw != "" && raw != "null" {
			c, err := hostctx.Parse(a.Context)
			if err != nil {
				return nil, true, err
			}
			req.Context = c
		}
		res, err := s.policy.UpdateHostContext(ctx, p, req)
		return res, true, err

	case "summarize_reviews":
		var a struct {
			NetworkID string `json:"network_id"`
			Status    string `json:"status"`
			HostID    string `json:"host_id"`
			TopN      int    `json:"top_n"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, true, err
		}
		netID := strings.TrimSpace(a.NetworkID)
		if netID == "" {
			if nets := p.AllowedNetworks(); len(nets) == 1 {
				netID = nets[0]
			} else {
				return nil, true, invalidArgs("network_id is required (token spans %d networks)", len(nets))
			}
		}
		if err := authz.RequireNetwork(p, authz.CapRead, netID); err != nil {
			return nil, true, err
		}
		var statuses []string
		switch st := strings.ToLower(strings.TrimSpace(a.Status)); st {
		case "all", "any":
		case "":
			statuses = append([]string(nil), store.ActiveReviewStatuses...)
		default:
			var err error
			if statuses, err = store.ResolveReviewStatusFilter(st); err != nil {
				return nil, true, invalidArgs("%v (or all)", err)
			}
		}
		if a.TopN < 0 || a.TopN > 100 {
			return nil, true, invalidArgs("top_n must be 1-100")
		}
		sum, err := s.store.SummarizeReviews(ctx, store.ReviewSummaryQuery{NetworkID: netID, Statuses: statuses, HostID: strings.TrimSpace(a.HostID), TopN: a.TopN})
		return sum, true, err
	}
	return nil, false, nil
}

// ---------------------------------------------------------------- list_review_items

type listReviewArgs struct {
	NetworkID      string   `json:"network_id"`
	HostID         string   `json:"host_id"`
	Status         string   `json:"status"`
	TriggerReason  string   `json:"trigger_reason"`
	TriggerReasons []string `json:"trigger_reasons"`
	MinRisk        int      `json:"min_risk"`
	Role           string   `json:"role"`
	TargetType     string   `json:"target_type"`
	Target         string   `json:"target"`
	Domain         string   `json:"domain"`
	Domains        []string `json:"domains"`
	L4Proto        *string  `json:"l4_proto"`
	DstPort        *int     `json:"dst_port"`
	IDSSID         *int     `json:"ids_sid"`
	Search         string   `json:"search"`
	Limit          *int     `json:"limit"`
	Cursor         string   `json:"cursor"`
	Compact        *bool    `json:"compact"`
	Order          string   `json:"order"`
	// Sort is an alias of Order.
	Sort string `json:"sort"`
}

// decodeStrictArgs decodes tool arguments rejecting unknown fields and
// explicit JSON null values (omit an argument instead) with -32602.
func decodeStrictArgs(raw json.RawMessage, dst any) error {
	// Omitted arguments arrive as "{}" (executeTool); an explicit
	// "arguments": null is rejected like a null field.
	if strings.TrimSpace(string(raw)) == "null" {
		return invalidArgs("arguments must be a JSON object, not null (omit it instead)")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return invalidArgs("arguments must be a JSON object: %v", err)
	}
	for k, v := range fields {
		if strings.TrimSpace(string(v)) == "null" {
			return invalidArgs("argument %q must not be null (omit it instead)", k)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return invalidArgs("%v", err)
	}
	return nil
}

// mergeList merges a single-valued and a multi-valued (AND) argument.
func mergeList(name, one string, many []string) ([]string, error) {
	vals := append([]string{}, many...)
	if strings.TrimSpace(one) != "" {
		vals = append(vals, one)
	}
	return store.CleanFilterList(name, vals)
}

// reviewPageCursor is the opaque list_review_items cursor: a keyset position
// bound to the filter set it was issued for.
type reviewPageCursor struct {
	C store.ReviewCursor `json:"c"`
	F string             `json:"f"`
}

func filterFingerprint(nets []string, q store.ReviewQuery, order string) string {
	b, _ := json.Marshal([]any{nets, q.HostID, q.Statuses, q.TriggerReasons, q.MinRisk, order,
		q.Role, q.TargetType, q.Target, q.Domains, q.L4Proto, q.DstPort, q.IDSSID, q.Search})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func encodeCursor(c reviewPageCursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (*reviewPageCursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, invalidArgs("malformed cursor")
	}
	var c reviewPageCursor
	if err := json.Unmarshal(b, &c); err != nil || c.C.ID == "" {
		return nil, invalidArgs("malformed cursor")
	}
	return &c, nil
}

// compactReview is the list_review_items compact row: every key field, a
// bounded evidence summary, and no raw evidence_json blob.
type compactReview struct {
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
	OccurrenceCount int64      `json:"occurrence_count"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy      string     `json:"resolved_by,omitempty"`
	Resolution      string     `json:"resolution,omitempty"`
	ResolutionNote  string     `json:"resolution_note,omitempty"`
	// LastOccurrenceAt is the newest real sighting (updated_at also moves on
	// enrichment refreshes and triage activity).
	LastOccurrenceAt *time.Time     `json:"last_occurrence_at,omitempty"`
	EvidenceSummary  map[string]any `json:"evidence_summary,omitempty"`
	EvidenceBytes    int            `json:"evidence_bytes"`
}

// evidenceSummaryKeys are preferred evidence fields, in priority order.
var evidenceSummaryKeys = []string{"source", "sid", "signature", "category", "severity", "indicator", "dst_ip", "domain_source",
	"sni", "http_host", "matched_domain", "app_proto", "reason", "score", "bytes_out", "duration_sec"}

const (
	maxSummaryFields = 10
	maxSummaryRunes  = 120
)

func summarizeEvidence(raw string) map[string]any {
	var ev map[string]any
	if json.Unmarshal([]byte(raw), &ev) != nil || len(ev) == 0 {
		return nil
	}
	out := map[string]any{}
	add := func(k string, v any) {
		if len(out) >= maxSummaryFields {
			return
		}
		switch t := v.(type) {
		case string:
			if t == "" {
				return
			}
			if utf8.RuneCountInString(t) > maxSummaryRunes {
				t = string([]rune(t)[:maxSummaryRunes]) + "…"
			}
			out[k] = t
		case float64, bool:
			out[k] = t
		}
	}
	for _, k := range evidenceSummaryKeys {
		if v, ok := ev[k]; ok {
			add(k, v)
		}
	}
	rest := make([]string, 0, len(ev))
	for k := range ev {
		if _, done := out[k]; !done {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		add(k, ev[k])
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func compactOf(r store.ReviewItemRecord) compactReview {
	note := r.ResolutionNote
	if utf8.RuneCountInString(note) > 200 {
		note = string([]rune(note)[:200]) + "…"
	}
	return compactReview{
		ID: r.ID, NetworkID: r.NetworkID, HostID: r.HostID, TargetType: r.TargetType, Target: r.Target, L4Proto: r.L4Proto,
		DstPort: r.DstPort, TriggerReasons: r.TriggerReasons, Status: r.Status, RiskScore: r.RiskScore, Version: r.Version,
		EvidenceDigest: r.EvidenceDigest, OccurrenceCount: r.OccurrenceCount, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		ResolvedAt: r.ResolvedAt, ResolvedBy: r.ResolvedBy, Resolution: r.Resolution, ResolutionNote: note,
		LastOccurrenceAt: r.LastOccurrenceAt,
		EvidenceSummary:  summarizeEvidence(r.EvidenceJSON), EvidenceBytes: len(r.EvidenceJSON),
	}
}

// envelopeSize is the serialized size of result wrapped exactly as
// handleToolCall/writeBoundedRPC would send it (text content, re-escaped).
func envelopeSize(ctx context.Context, result any) int {
	b, err := json.Marshal(result)
	if err != nil {
		return maxResponseBytes + 1
	}
	env, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: rpcIDFrom(ctx), Result: map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}}, "isError": false,
	}})
	return len(env)
}

func (s *Server) listReviewItems(ctx context.Context, p *authz.Principal, rawArgs json.RawMessage) (any, error) {
	var a listReviewArgs
	if err := decodeStrictArgs(rawArgs, &a); err != nil {
		return nil, err
	}
	nets := p.AllowedNetworks()
	if a.NetworkID != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, err
		}
		nets = []string{a.NetworkID}
	}
	var statuses []string
	switch st := strings.ToLower(strings.TrimSpace(a.Status)); st {
	case "all", "any":
	default:
		var err error
		if statuses, err = store.ResolveReviewStatusFilter(st); err != nil {
			return nil, invalidArgs("%v (or all)", err)
		}
	}
	if strings.TrimSpace(a.Order) == "" {
		a.Order = a.Sort
	} else if s := strings.TrimSpace(a.Sort); s != "" && !strings.EqualFold(s, strings.TrimSpace(a.Order)) {
		return nil, invalidArgs("order and sort disagree")
	}
	order := strings.ToLower(strings.TrimSpace(a.Order))
	switch order {
	case "":
		order = store.ReviewOrderRisk
	case store.ReviewOrderRisk, store.ReviewOrderNewest:
	default:
		return nil, invalidArgs("order (sort) must be risk or newest")
	}
	limit := 50
	if a.Limit != nil {
		if *a.Limit < 1 || *a.Limit > 200 {
			return nil, invalidArgs("limit must be 1-200")
		}
		limit = *a.Limit
	}
	compact := a.Compact == nil || *a.Compact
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
	a.Role, a.TargetType, a.Search = strings.TrimSpace(a.Role), strings.TrimSpace(a.TargetType), strings.TrimSpace(a.Search)
	if err := store.ValidateReviewFilters(a.Role, a.TargetType, a.DstPort, a.MinRisk, a.Search, a.IDSSID); err != nil {
		return nil, invalidArgs("%v", err)
	}
	q := store.ReviewQuery{NetworkIDs: nets, HostID: a.HostID, Statuses: statuses, TriggerReasons: reasons,
		MinRisk: a.MinRisk, Order: order, Limit: limit, Role: a.Role, TargetType: a.TargetType, Target: a.Target,
		Domains: domains, L4Proto: a.L4Proto, DstPort: a.DstPort, IDSSID: a.IDSSID, Search: a.Search}
	fp := filterFingerprint(nets, q, order)
	if a.Cursor != "" {
		c, err := decodeCursor(a.Cursor)
		if err != nil {
			return nil, err
		}
		if c.F != fp || c.C.Order != order {
			return nil, invalidArgs("cursor was issued for different filters or order; restart without cursor")
		}
		q.After = &c.C
	}
	total, err := s.store.CountReviewItems(ctx, q)
	if err != nil {
		return nil, err
	}
	items, err := s.store.ListReviewItems(ctx, q)
	if err != nil {
		return nil, err
	}
	// Exact has_more: a full page peeks one matching row past its last item,
	// so a terminal page never hands out a cursor to an empty page.
	more := false
	if len(items) == limit {
		peek := q
		c := store.CursorFor(order, items[len(items)-1])
		peek.After, peek.Limit = &c, 1
		next, err := s.store.ListReviewItems(ctx, peek)
		if err != nil {
			return nil, err
		}
		more = len(next) > 0
	}
	rows := make([]any, len(items))
	for i, it := range items {
		if compact {
			rows[i] = compactOf(it)
		} else {
			rows[i] = it
		}
	}
	page := func(n int) map[string]any {
		hasMore := n < len(rows) || more
		out := map[string]any{
			"items": rows[:n], "count": n, "total_count": total, "compact": compact, "order": order,
			"truncated": n < len(rows), "has_more": hasMore, "statuses": statuses,
		}
		if n > 0 && hasMore {
			out["next_cursor"] = encodeCursor(reviewPageCursor{C: store.CursorFor(order, items[n-1]), F: fp})
		}
		return out
	}
	if envelopeSize(ctx, page(len(rows))) <= responseBudget {
		return page(len(rows)), nil
	}
	// Largest prefix that fits the response budget (size grows with n).
	lo, hi := 0, len(rows)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if envelopeSize(ctx, page(mid)) <= responseBudget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 {
		return nil, invalidArgs("a single review item exceeds the %d byte response budget; retry with compact=true", maxResponseBytes)
	}
	return page(lo), nil
}

// ---------------------------------------------------------------- bounded review detail

// boundedReviewDetail is get_review_detail's result when the full record
// would exceed the response budget: item.evidence_json is replaced by a
// bounded preview (still a string, possibly not valid JSON).
type boundedReviewDetail struct {
	*store.ReviewDetail
	EvidenceTruncated bool   `json:"evidence_truncated,omitempty"`
	EvidenceBytes     int    `json:"evidence_bytes,omitempty"`
	EvidenceHint      string `json:"evidence_hint,omitempty"`
}

// boundReviewDetail returns d unchanged when it fits the response budget;
// otherwise the largest evidence_json prefix (on a UTF-8 boundary) that fits,
// flagged with evidence_truncated / evidence_bytes and a REST hint.
func boundReviewDetail(ctx context.Context, d *store.ReviewDetail) any {
	if envelopeSize(ctx, d) <= responseBudget {
		return d
	}
	full := d.Item.EvidenceJSON
	cp := *d
	out := &boundedReviewDetail{ReviewDetail: &cp, EvidenceTruncated: true, EvidenceBytes: len(full),
		EvidenceHint: "evidence_json is a truncated preview; fetch GET /api/v1/reviews/{id} for the full evidence"}
	withPrefix := func(n int) *boundedReviewDetail {
		if n > len(full) {
			n = len(full)
		}
		for n > 0 && n < len(full) && !utf8.RuneStart(full[n]) {
			n--
		}
		cp.Item.EvidenceJSON = full[:n]
		return out
	}
	lo, hi := 0, len(full)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if envelopeSize(ctx, withPrefix(mid)) <= responseBudget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return withPrefix(lo)
}
