package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/gatewayhealth"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

const (
	ProtocolVersion  = "2025-11-25"
	maxResponseBytes = 64 * 1024
	// maxRPCIDBytes bounds the serialized JSON-RPC request id so every
	// response (including errors, which echo the id) stays under the cap.
	maxRPCIDBytes = 4096
)

type rpcIDKey struct{}

// rpcIDFrom returns the request id handleToolCall stored in ctx (or 0).
func rpcIDFrom(ctx context.Context) json.RawMessage {
	if id, ok := ctx.Value(rpcIDKey{}).(json.RawMessage); ok && len(id) > 0 {
		return id
	}
	return json.RawMessage(`0`)
}

type Server struct {
	store          store.Store
	auth           *authz.Authorizer
	trustedOrigins map[string]struct{}
	policy         *policy.Service
	enricher       Enqueuer
}

// Enqueuer is the enrichment queue surface used by trigger_enrichment.
type Enqueuer interface {
	Enqueue(targetType, target string, force bool) bool
}

// WithPolicy enables Phase 2 write tools (still hidden per token capability).
func (s *Server) WithPolicy(svc *policy.Service) *Server { s.policy = svc; return s }

// WithEnricher enables trigger_enrichment.
func (s *Server) WithEnricher(e Enqueuer) *Server { s.enricher = e; return s }

func NewServer(st store.Store, auth *authz.Authorizer, trustedOrigins []string) *Server {
	origins := make(map[string]struct{}, len(trustedOrigins))
	for _, o := range trustedOrigins {
		o = strings.TrimSpace(strings.TrimRight(o, "/"))
		if o != "" {
			origins[o] = struct{}{}
		}
	}
	return &Server{
		store:          st,
		auth:           auth,
		trustedOrigins: origins,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/"); origin != "" {
		if _, ok := s.trustedOrigins[origin]; !ok {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}

	if ver := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); ver != "" && ver != ProtocolVersion {
		http.Error(w, fmt.Sprintf("unsupported MCP-Protocol-Version %q (supported: %s)", ver, ProtocolVersion), http.StatusBadRequest)
		return
	}

	principal, err := s.auth.AuthenticateAPI(authz.ExtractBearer(r.Header.Get("Authorization")), time.Now().UTC())
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := authz.RequireCap(principal, authz.CapRead); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "invalid request body"}})
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	if len(req.ID) > maxRPCIDBytes {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage(`null`), Error: &rpcError{Code: -32600, Message: fmt.Sprintf("request id exceeds %d bytes", maxRPCIDBytes)}})
		return
	}
	if req.JSONRPC != "2.0" {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid jsonrpc version"}})
		return
	}

	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.dispatch(r.Context(), principal, req)
	w.Header().Set("MCP-Protocol-Version", ProtocolVersion)
	writeBoundedRPC(w, resp)
}

func (s *Server) dispatch(ctx context.Context, p *authz.Principal, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "exitward-mcp",
					"version": "0.2.0",
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": s.visibleTools(p)}}
	case "tools/call":
		return s.handleToolCall(ctx, p, req)
	case "resources/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []map[string]any{
					{"uri": "exitward://health", "name": "Gateway Health", "mimeType": "application/json"},
					{"uri": "exitward://reviews/pending", "name": "Pending Review Inbox", "mimeType": "application/json"},
				},
			},
		}
	case "resources/read":
		return s.handleResourceRead(ctx, p, req)
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

func (s *Server) visibleTools(p *authz.Principal) []map[string]any {
	tools := []map[string]any{
		toolDef("list_hosts", "List managed and observed hosts within allowed networks.", map[string]any{
			"limit": map[string]any{"type": "integer", "maximum": 200},
		}, nil),
		toolDef("get_host_baseline", "List observed outbound domain and raw-IP baselines for a host.", map[string]any{
			"network_id":  map[string]any{"type": "string"},
			"host_id":     map[string]any{"type": "string"},
			"target_type": map[string]any{"type": "string", "enum": []string{"domain", "raw_ip"}},
			"search":      map[string]any{"type": "string"},
			"limit":       map[string]any{"type": "integer", "maximum": 200},
			"offset":      map[string]any{"type": "integer", "minimum": 0},
		}, []string{"network_id", "host_id"}),
		toolDef("get_flow_timeline", "Query bounded outbound flow timeline by host or target.", map[string]any{
			"network_id": map[string]any{"type": "string"},
			"host_id":    map[string]any{"type": "string"},
			"target":     map[string]any{"type": "string"},
			"limit":      map[string]any{"type": "integer", "maximum": 200},
			"offset":     map[string]any{"type": "integer", "minimum": 0},
		}, nil),
		toolDef("explain_decision", "Simulate effective policy verdict for a host and target using all active control-plane rules.", map[string]any{
			"network_id":  map[string]any{"type": "string"},
			"host_id":     map[string]any{"type": "string"},
			"target_type": map[string]any{"type": "string", "enum": []string{"domain", "raw_ip"}},
			"target":      map[string]any{"type": "string"},
			"l4_proto":    map[string]any{"type": "string"},
			"dst_port":    map[string]any{"type": "integer"},
		}, []string{"network_id", "host_id", "target_type", "target"}),
		toolDef("list_review_items", "List egress review items scoped to allowed networks with keyset pagination. Accepts every group_reviews drill-down filter (role, target_type, target, domain/domains, trigger_reasons, l4_proto, dst_port, ids_sid, search). Unknown or null arguments are rejected. has_more is exact (next_cursor only when more rows exist). compact (default true) omits raw evidence_json but keeps every key field plus a bounded evidence_summary; pages are trimmed to the response budget (truncated=true) and continue via next_cursor. Returns total_count for the filter set. order/sort=risk (default) is a LIVE view: risk scores and updates that change between pages can shift rows (a promoted review may be skipped or repeated); for a complete walk use order/sort=newest (immutable created_at, id keys).", map[string]any{
			"network_id":      map[string]any{"type": "string"},
			"host_id":         map[string]any{"type": "string"},
			"status":          map[string]any{"type": "string", "description": "Exact status (new, enriching, agent_triaged, needs_human, approved, denied, suppressed) or alias open/pending/active (all active), triaged (agent_triaged), resolved/closed (all terminal), all (every status, same as omitting it). Unknown values are rejected."},
			"trigger_reason":  map[string]any{"type": "string"},
			"trigger_reasons": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": store.MaxFilterListLen, "description": "Every listed reason is required (AND, with trigger_reason); group_reviews filter.trigger_reasons."},
			"domains":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": store.MaxFilterListLen, "description": "Every listed domain filter must match (AND, with domain); group_reviews filter.domains."},
			"min_risk":        map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
			"role":            map[string]any{"type": "string", "enum": store.HostRoles, "description": "Host role (a missing host counts as unknown)."},
			"target_type":     map[string]any{"type": "string", "enum": store.ReviewTargetTypes},
			"target":          map[string]any{"type": "string", "description": "Exact target."},
			"domain":          map[string]any{"type": "string", "description": "Registrable domain (eTLD+1) bucket, '(raw_ip)', or an exact domain target (group_reviews group_by=domain drill-down)."},
			"l4_proto":        map[string]any{"type": "string", "description": "Exact protocol; \"\" selects reviews with a blank protocol. Omit for any protocol."},
			"dst_port":        map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
			"ids_sid":         map[string]any{"type": "integer", "minimum": 0, "description": "ids_alert reviews whose winning evidence SID equals this (0 = unattributed)."},
			"search":          map[string]any{"type": "string", "maxLength": store.MaxReviewSearchLen},
			"limit":           map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"cursor":          map[string]any{"type": "string", "description": "next_cursor from the previous page (same filters)."},
			"compact":         map[string]any{"type": "boolean", "default": true},
			"order":           map[string]any{"type": "string", "enum": []string{"risk", "newest"}, "default": "risk", "description": "risk = live view (may shift between pages); newest = immutable keys, use for complete walks."},
			"sort":            map[string]any{"type": "string", "enum": []string{"risk", "newest"}, "description": "Alias of order."},
		}, nil),
		toolDef("get_review_detail", "Get evidence, correlated external signals, and assessments for one review item.", map[string]any{
			"review_item_id": map[string]any{"type": "string"},
		}, []string{"review_item_id"}),
		toolDef("list_policies", "List policy rules scoped to allowed networks.", map[string]any{
			"scope_type": map[string]any{"type": "string"},
			"scope_id":   map[string]any{"type": "string"},
		}, nil),
		toolDef("list_audit_log", "List immutable policy audit log entries scoped to allowed networks.", map[string]any{
			"limit": map[string]any{"type": "integer", "maximum": 200},
		}, nil),
		toolDef("get_gateway_health", "Inspect connected gateway agents, revision convergence, and drop/spool counters. Each agent carries health_summary: overall status, reasons (adapter silence, recent capture drop rate, stale heartbeat, gateway lost), per-adapter reason/last_event_at (status unknown with reported_status when the agent stopped reporting), last_seen_at (server receive time), lost/lost_since/lost_declared_at and the windowed capture drop rate.", map[string]any{}, nil),
		toolDef("get_latest_revision", "Get the latest signed policy revision and its signing public keys (Ed25519 and ML-DSA-65, with key ids and algorithms).", map[string]any{"network_id": map[string]any{"type": "string"}}, []string{"network_id"}),
		toolDef("draft_host_whitelist", "Generate a read-only proposed allowlist draft from a host's observed domain baseline.", map[string]any{
			"network_id": map[string]any{"type": "string"},
			"host_id":    map[string]any{"type": "string"},
			"limit":      map[string]any{"type": "integer", "maximum": 200},
		}, []string{"network_id", "host_id"}),
	}
	tools = append(tools, s.phase2Tools(p)...)
	if s.policy != nil && p.HasCapability(authz.CapPolicyAdmin) {
		tools = append(tools, toolDef("bootstrap_host_allowlist", "Preview or commit host baseline allowlist candidates atomically.", map[string]any{"network_id": map[string]any{"type": "string"}, "host_id": map[string]any{"type": "string"}, "dry_run": map[string]any{"type": "boolean"}, "min_observations": map[string]any{"type": "integer"}, "min_age_sec": map[string]any{"type": "integer"}, "include_raw_ip": map[string]any{"type": "boolean"}, "exclude_unresolved_reviews": map[string]any{"type": "boolean"}, "exclude_dns_only": map[string]any{"type": "boolean"}, "max_rules": map[string]any{"type": "integer"}, "only_keys": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "expected_state_version": map[string]any{"type": "integer"}, "expected_candidate_digest": map[string]any{"type": "string"}, "reason": map[string]any{"type": "string"}, "confirmation_token": map[string]any{"type": "string"}, "idempotency_key": map[string]any{"type": "string"}}, []string{"network_id", "host_id"}))
	}
	tools = append(tools, s.suppressionTools(p)...)
	tools = append(tools, s.dynamicTriageTools(p)...)
	tools = append(tools, s.bulkTools(p)...)
	tools = append(tools, s.hostContextTools(p)...)
	tools = append(tools, s.reviewGroupTools()...)
	if p.HasCapability(authz.CapTriage) {
		tools = append(tools, toolDef("submit_triage_note", "Attach a recommendation-only assessment bound to expected_evidence_digest (does not mutate live policy).", map[string]any{
			"review_item_id":           map[string]any{"type": "string"},
			"expected_evidence_digest": map[string]any{"type": "string"},
			"recommended_action":       map[string]any{"type": "string", "enum": []string{"approve", "approve_temp", "deny", "block", "escalate"}},
			"risk_score":               map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
			"confidence":               map[string]any{"type": "number", "minimum": 0, "maximum": 1},
			"reasoning":                map[string]any{"type": "string"},
		}, []string{"review_item_id", "expected_evidence_digest", "recommended_action", "risk_score", "confidence", "reasoning"}))
	}
	return tools
}

func toolDef(name, desc string, props map[string]any, required []string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return map[string]any{
		"name":        name,
		"description": desc,
		"inputSchema": schema,
	}
}

func (s *Server) handleToolCall(ctx context.Context, p *authz.Principal, req rpcRequest) rpcResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
	}

	ctx = context.WithValue(ctx, rpcIDKey{}, req.ID)
	result, err := s.executeTool(ctx, p, params.Name, params.Arguments)
	if err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: toolError(err)}
	}

	b, err := json.Marshal(result)
	if err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: err.Error()}}
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(b)},
			},
			"isError": false,
		},
	}
}

func (s *Server) executeTool(ctx context.Context, p *authz.Principal, name string, rawArgs json.RawMessage) (any, error) {
	if len(rawArgs) == 0 {
		rawArgs = []byte("{}")
	}
	switch name {
	case "bootstrap_host_allowlist":
		return s.bootstrapTool(ctx, p, rawArgs)
	case "get_latest_revision":
		var a struct {
			NetworkID string `json:"network_id"`
		}
		if err := decodeStrictArgs(rawArgs, &a); err != nil {
			return nil, err
		}
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, err
		}
		if s.policy == nil {
			return nil, errors.New("policy service unavailable")
		}
		rev, err := s.policy.LatestRevision(ctx, a.NetworkID)
		sg := s.policy.Signer()
		out := map[string]any{"network_id": a.NetworkID, "key_id": sg.KeyID(), "public_key_b64": sg.PublicKeyBase64(), "revision": int64(0),
			"algorithms": []string{policy.AlgorithmEd25519, policy.AlgorithmMLDSA65}, "mldsa65_key_id": sg.MLDSA65KeyID(),
			"mldsa65_public_key_b64": sg.MLDSA65PublicKeyBase64(), "signing_keys": sg.PublicKeys()}
		if err == nil {
			out["revision"] = rev.Revision
			out["latest"] = rev
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		return out, nil
	case "list_hosts":
		var a struct {
			Limit int `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		hosts, err := s.store.ListHosts(ctx, p.AllowedNetworks(), a.Limit)
		return map[string]any{"hosts": hosts}, err

	case "get_host_baseline":
		var a struct {
			NetworkID  string `json:"network_id"`
			HostID     string `json:"host_id"`
			TargetType string `json:"target_type"`
			Search     string `json:"search"`
			Limit      int    `json:"limit"`
			Offset     int    `json:"offset"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, err
		}
		if strings.TrimSpace(a.HostID) == "" {
			return nil, errors.New("host_id is required")
		}
		rows, err := s.store.ListBaselines(ctx, store.BaselineQuery{
			NetworkIDs: []string{a.NetworkID},
			HostID:     a.HostID,
			TargetType: a.TargetType,
			Search:     a.Search,
			Limit:      a.Limit,
			Offset:     a.Offset,
		})
		return map[string]any{"baselines": rows}, err

	case "get_flow_timeline":
		var a struct {
			NetworkID string `json:"network_id"`
			HostID    string `json:"host_id"`
			Target    string `json:"target"`
			Limit     int    `json:"limit"`
			Offset    int    `json:"offset"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		nets := p.AllowedNetworks()
		if a.NetworkID != "" {
			if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
				return nil, err
			}
			nets = []string{a.NetworkID}
		}
		flows, err := store.ListFlowTimelineBounded(ctx, s.store, store.FlowTimelineQuery{
			NetworkIDs: nets,
			HostID:     a.HostID,
			Target:     a.Target,
			Limit:      a.Limit,
			Offset:     a.Offset,
		}, store.FlowTimelineReadTimeout)
		if err != nil {
			return nil, err
		}
		return map[string]any{"flows": flows}, nil

	case "explain_decision":
		var a struct {
			NetworkID  string `json:"network_id"`
			HostID     string `json:"host_id"`
			TargetType string `json:"target_type"`
			Target     string `json:"target"`
			L4Proto    string `json:"l4_proto"`
			DstPort    int    `json:"dst_port"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, err
		}
		if a.TargetType != "domain" && a.TargetType != "raw_ip" {
			return nil, errors.New("target_type must be domain or raw_ip")
		}
		h, err := s.store.GetHost(ctx, a.NetworkID, a.HostID)
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		rulesRec, err := s.store.ListActivePolicyRules(ctx, a.NetworkID, now)
		if err != nil {
			return nil, err
		}
		evalRules := make([]eval.PolicyRule, 0, len(rulesRec))
		for _, r := range rulesRec {
			evalRules = append(evalRules, eval.PolicyRule{
				ID:        r.ID,
				NetworkID: r.NetworkID,
				ScopeType: r.ScopeType,
				ScopeID:   r.ScopeID,
				Action:    r.Action,
				MatchType: r.MatchType,
				Pattern:   r.Pattern,
				L4Proto:   r.L4Proto,
				DstPort:   r.DstPort,
				ExpiresAt: r.ExpiresAt,
				Enabled:   r.Enabled,
			})
		}
		dec := eval.Evaluate(eval.Query{
			Host: eval.HostContext{
				ID:        h.ID,
				NetworkID: h.NetworkID,
				Role:      h.Role,
				Mode:      h.Mode,
				Protected: h.Protected,
			},
			TargetType: a.TargetType,
			Target:     a.Target,
			L4Proto:    a.L4Proto,
			DstPort:    a.DstPort,
			Now:        now,
		}, evalRules)
		return map[string]any{"decision": dec, "note": "control-plane policy simulation (passive phase)"}, nil

	case "list_review_items":
		return s.listReviewItems(ctx, p, rawArgs)

	case "group_reviews":
		return s.groupReviews(ctx, p, rawArgs)

	case "get_review_detail":
		var a struct {
			ReviewItemID string `json:"review_item_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if strings.TrimSpace(a.ReviewItemID) == "" {
			return nil, errors.New("review_item_id is required")
		}
		d, err := s.store.GetReviewDetail(ctx, p.AllowedNetworks(), a.ReviewItemID)
		if err != nil {
			return nil, err
		}
		return boundReviewDetail(ctx, d), nil

	case "list_policies":
		var a struct {
			ScopeType string `json:"scope_type"`
			ScopeID   string `json:"scope_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		rules, err := s.store.ListPolicyRules(ctx, p.AllowedNetworks(), a.ScopeType, a.ScopeID)
		return map[string]any{"rules": rules}, err

	case "list_audit_log":
		var a struct {
			Limit int `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		logs, err := s.store.ListAuditLog(ctx, p.AllowedNetworks(), a.Limit)
		return map[string]any{"audit": logs}, err

	case "get_gateway_health":
		agents, err := s.store.ListAgents(ctx, p.AllowedNetworks())
		return map[string]any{"agents": gatewayhealth.List(agents, time.Now().UTC())}, err

	case "draft_host_whitelist":
		var a struct {
			NetworkID string `json:"network_id"`
			HostID    string `json:"host_id"`
			Limit     int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, err
		}
		if strings.TrimSpace(a.HostID) == "" {
			return nil, errors.New("host_id is required")
		}
		baselines, err := s.store.ListBaselines(ctx, store.BaselineQuery{
			NetworkIDs: []string{a.NetworkID},
			HostID:     a.HostID,
			Limit:      store.NormalizeLimit(a.Limit, 100, 200),
		})
		if err != nil {
			return nil, err
		}
		var proposed []map[string]any
		var rawIPWarnings []string
		for _, b := range baselines {
			if b.TargetType == "raw_ip" {
				rawIPWarnings = append(rawIPWarnings, fmt.Sprintf("%s (%s/%d)", b.Target, b.L4Proto, b.DstPort))
				continue
			}
			proposed = append(proposed, map[string]any{
				"scope_type": "host",
				"scope_id":   a.HostID,
				"action":     "allow",
				"match_type": "exact_domain",
				"pattern":    b.Target,
				"l4_proto":   b.L4Proto,
				"dst_port":   b.DstPort,
				"hits":       b.HitCount,
			})
		}
		return map[string]any{
			"dry_run":              true,
			"proposed_allow_rules": proposed,
			"excluded_raw_ips":     rawIPWarnings,
		}, nil

	case "submit_triage_note":
		if err := authz.RequireCap(p, authz.CapTriage); err != nil {
			return nil, err
		}
		var a struct {
			ReviewItemID           string  `json:"review_item_id"`
			ExpectedEvidenceDigest string  `json:"expected_evidence_digest"`
			RecommendedAction      string  `json:"recommended_action"`
			RiskScore              int     `json:"risk_score"`
			Confidence             float64 `json:"confidence"`
			Reasoning              string  `json:"reasoning"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if strings.TrimSpace(a.ExpectedEvidenceDigest) == "" {
			return nil, errors.New("expected_evidence_digest is required")
		}
		if len(strings.TrimSpace(a.Reasoning)) == 0 || len(a.Reasoning) > 1000 {
			return nil, errors.New("reasoning must be 1..1000 chars")
		}
		detail, err := s.store.GetReviewDetail(ctx, p.AllowedNetworks(), a.ReviewItemID)
		if err != nil {
			return nil, err
		}
		if detail.Item.EvidenceDigest != a.ExpectedEvidenceDigest {
			return nil, errors.New("stale evidence_digest; re-fetch review detail before submitting triage note")
		}
		rec := store.AssessmentRecord{
			ReviewItemID:      detail.Item.ID,
			ActorType:         "mcp_agent",
			ActorID:           p.TokenID + ":" + p.Name,
			EvidenceDigest:    detail.Item.EvidenceDigest,
			RecommendedAction: a.RecommendedAction,
			RiskScore:         a.RiskScore,
			Confidence:        a.Confidence,
			Reasoning:         strings.TrimSpace(a.Reasoning),
			CreatedAt:         time.Now().UTC(),
		}
		inserted, err := s.store.InsertAssessmentBound(ctx, rec)
		if err != nil {
			return nil, err
		}
		if !inserted {
			return nil, store.ErrStaleReview
		}
		return map[string]any{"recorded": true, "note": "recommendation saved; live policy unchanged"}, nil

	default:
		if out, handled, err := s.executePhase2Tool(ctx, p, name, rawArgs); handled {
			return out, err
		}
		if out, handled, err := s.executeSuppressionTool(ctx, p, name, rawArgs); handled {
			return out, err
		}
		if out, handled, err := s.executeDynamicTriageTool(ctx, p, name, rawArgs); handled {
			return out, err
		}
		if out, handled, err := s.executeBulkTool(ctx, p, name, rawArgs); handled {
			return out, err
		}
		if out, handled, err := s.executeHostContextTool(ctx, p, name, rawArgs); handled {
			return out, err
		}
		return nil, fmt.Errorf("unknown or disabled tool %q", name)
	}
}

func (s *Server) handleResourceRead(ctx context.Context, p *authz.Principal, req rpcRequest) rpcResponse {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
	}
	var payload any
	var err error
	switch params.URI {
	case "exitward://health":
		payload, err = s.store.ListAgents(ctx, p.AllowedNetworks())
	case "exitward://reviews/pending":
		payload, err = s.store.ListReviewItems(ctx, store.ReviewQuery{
			NetworkIDs: p.AllowedNetworks(),
			Status:     "needs_human",
			Limit:      50,
		})
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32002, Message: "resource not found"}}
	}
	if err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: err.Error()}}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: err.Error()}}
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"contents": []map[string]any{
				{"uri": params.URI, "mimeType": "application/json", "text": string(b)},
			},
		},
	}
}

// writeBoundedRPC enforces the final serialized response byte cap after full JSON escaping.
func writeBoundedRPC(w http.ResponseWriter, resp rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: resp.ID, Error: &rpcError{Code: -32603, Message: "marshal response failed"}})
		return
	}
	if len(b) > maxResponseBytes {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      resp.ID,
			Error:   &rpcError{Code: -32000, Message: fmt.Sprintf("serialized response %d bytes exceeds %d byte cap; reduce limit or add filters", len(b), maxResponseBytes)},
		})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
