package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

func intList() map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}}
}

func strList() map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
}

// dynamicTriageTools returns the dynamic triage tools the principal may call.
// Write tools are hidden from tools/list for tokens lacking policy_admin.
func (s *Server) dynamicTriageTools(p *authz.Principal) []map[string]any {
	var tools []map[string]any
	if p.HasCapability(authz.CapRead) {
		tools = append(tools,
			toolDef("list_flow_exemptions", "List DB-backed flow exemptions (matching flows never raise reviews; never egress policy). Static YAML triage.exempt_flows still apply first.",
				map[string]any{
					"network_id":       map[string]any{"type": "string"},
					"host_id":          map[string]any{"type": "string"},
					"include_inactive": map[string]any{"type": "boolean"},
					"limit":            map[string]any{"type": "integer", "maximum": 500},
				}, nil),
			toolDef("get_triage_settings", "Get a network's effective operational triage settings (DB overrides merged over YAML defaults).",
				map[string]any{"network_id": map[string]any{"type": "string"}}, []string{"network_id"}),
			toolDef("list_agent_alert_filters", "List DB-backed L2 agent alert filters distributed to the network's exitward-agents.",
				map[string]any{
					"network_id":       map[string]any{"type": "string"},
					"include_inactive": map[string]any{"type": "boolean"},
					"limit":            map[string]any{"type": "integer", "maximum": 500},
				}, nil))
	}
	if s.policy == nil || !p.HasCapability(authz.CapPolicyAdmin) {
		return tools
	}
	tools = append(tools,
		toolDef("create_flow_exemption", "Create a flow exemption (policy_admin). Requires at least one port or port range. Protected hosts, network scope, and infra/iot/server role scopes require two-step confirmation. Egress policy is never changed.",
			map[string]any{
				"network_id":         map[string]any{"type": "string"},
				"scope_type":         map[string]any{"type": "string", "enum": []string{"host", "role", "network"}},
				"scope_id":           map[string]any{"type": "string"},
				"proto":              map[string]any{"type": "string", "enum": []string{"", "any", "tcp", "udp", "icmp", "icmpv6"}},
				"src_ports":          intList(),
				"dst_ports":          intList(),
				"src_port_ranges":    strList(),
				"dst_port_ranges":    strList(),
				"dst_cidrs":          map[string]any{"type": "array", "maxItems": 64, "items": map[string]any{"type": "string"}, "description": "optional destination IP prefixes (e.g. 203.0.113.0/24); the flow dst_ip must fall in one. Empty = any destination IP. Ports are still required."},
				"dst_domains":        map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"type": "string"}, "description": "optional destination names (exact, or *.example.com for subdomains). The rule then applies only to raw-IP flows (no SNI/HTTP Host/in-TTL DNS name of their own) whose destination address the same host reached by one of these names over the same protocol and port in the last 24h (+5s skew tolerance). Covers rotating addresses without a provider range; never matches on the address alone. Suppresses raw_ip and beacon_suspected (e.g. periodic gateway reconnects), while explicit policy denies, large_upload, IDS signals, and TI hits remain active. Ports are still required."},
				"skip_baseline":      map[string]any{"type": "boolean", "description": "default true: matching flows are not baselined at all"},
				"ttl_sec":            map[string]any{"type": "integer", "minimum": 0, "description": "0 = permanent"},
				"reason":             map[string]any{"type": "string", "maxLength": 1000},
				"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
				"confirmation_token": map[string]any{"type": "string"},
			}, []string{"network_id", "scope_type", "scope_id", "reason"}),
		toolDef("revoke_flow_exemption", "Revoke an active flow exemption (policy_admin; same confirmation rules as creation).",
			map[string]any{
				"network_id":         map[string]any{"type": "string"},
				"exemption_id":       map[string]any{"type": "string"},
				"reason":             map[string]any{"type": "string", "maxLength": 1000},
				"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
				"confirmation_token": map[string]any{"type": "string"},
			}, []string{"network_id", "exemption_id"}),
		toolDef("update_triage_settings", "Replace a network's triage overrides (policy_admin, audited). Omitted fields fall back to YAML; {} reverts everything.",
			map[string]any{
				"network_id":      map[string]any{"type": "string"},
				"settings":        map[string]any{"type": "object", "description": "raw_ip_low_risk_ports, suppress_zero_reply_raw_ip, suppress_quic_no_sni, review_first_seen_in_observe, beacon{enabled,min_samples,min_interval_sec,max_cv,score_threshold,long_tunnel_sec}"},
				"reason":          map[string]any{"type": "string", "maxLength": 1000},
				"idempotency_key": map[string]any{"type": "string", "maxLength": 200},
			}, []string{"network_id", "settings", "reason"}),
		toolDef("create_agent_alert_filter", "Create an L2 agent alert filter (policy_admin). Needs sid, signature_exact, domain_exact, or domain_suffix. Filters without narrow src_cidrs require two-step confirmation.",
			map[string]any{
				"network_id":         map[string]any{"type": "string"},
				"name":               map[string]any{"type": "string"},
				"action":             map[string]any{"type": "string", "enum": []string{"drop", "coalesce"}},
				"sid":                map[string]any{"type": "integer", "minimum": 0},
				"signature_exact":    map[string]any{"type": "string"},
				"domain_exact":       map[string]any{"type": "string"},
				"domain_suffix":      map[string]any{"type": "string"},
				"src_cidrs":          strList(),
				"dst_ports":          intList(),
				"l4_proto":           map[string]any{"type": "string", "enum": []string{"", "any", "tcp", "udp", "icmp", "icmpv6"}},
				"window_sec":         map[string]any{"type": "integer", "minimum": 0},
				"reason":             map[string]any{"type": "string", "maxLength": 1000},
				"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
				"confirmation_token": map[string]any{"type": "string"},
			}, []string{"network_id", "action", "reason"}),
		toolDef("revoke_agent_alert_filter", "Revoke an active agent alert filter (policy_admin).",
			map[string]any{
				"network_id":         map[string]any{"type": "string"},
				"filter_id":          map[string]any{"type": "string"},
				"reason":             map[string]any{"type": "string", "maxLength": 1000},
				"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
				"confirmation_token": map[string]any{"type": "string"},
			}, []string{"network_id", "filter_id"}))
	return tools
}

// executeDynamicTriageTool dispatches dynamic triage tools; capability checks
// run before argument parsing or store access.
func (s *Server) executeDynamicTriageTool(ctx context.Context, p *authz.Principal, name string, raw json.RawMessage) (any, bool, error) {
	switch name {
	case "list_flow_exemptions", "list_agent_alert_filters":
		if err := authz.RequireCap(p, authz.CapRead); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID       string `json:"network_id"`
			HostID          string `json:"host_id"`
			IncludeInactive bool   `json:"include_inactive"`
			Limit           int    `json:"limit"`
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		nets := p.AllowedNetworks()
		if a.NetworkID != "" {
			if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
				return nil, true, err
			}
			nets = []string{a.NetworkID}
		}
		if name == "list_agent_alert_filters" {
			if a.HostID != "" {
				return nil, true, fmt.Errorf("host_id is not supported for agent alert filters")
			}
			items, err := s.store.ListAgentAlertFilters(ctx, store.AgentAlertFilterQuery{NetworkIDs: nets, IncludeInactive: a.IncludeInactive, Limit: a.Limit})
			return map[string]any{"filters": items}, true, err
		}
		items, err := s.store.ListFlowExemptions(ctx, store.FlowExemptionQuery{
			NetworkIDs: nets, HostID: a.HostID, IncludeInactive: a.IncludeInactive, Now: time.Now().UTC(), Limit: a.Limit,
		})
		return map[string]any{"exemptions": items, "note": policy.DynamicTriageNote}, true, err

	case "get_triage_settings":
		if err := authz.RequireCap(p, authz.CapRead); err != nil {
			return nil, true, err
		}
		var a struct {
			NetworkID string `json:"network_id"`
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		if err := authz.RequireNetwork(p, authz.CapRead, a.NetworkID); err != nil {
			return nil, true, err
		}
		if s.policy == nil {
			return nil, true, fmt.Errorf("unknown or disabled tool %q", name)
		}
		view, err := s.policy.GetTriageSettings(ctx, a.NetworkID)
		return map[string]any{"triage_settings": view, "note": policy.DynamicTriageNote}, true, err

	case "create_flow_exemption", "revoke_flow_exemption", "update_triage_settings", "create_agent_alert_filter", "revoke_agent_alert_filter":
		if s.policy == nil {
			return nil, true, fmt.Errorf("unknown or disabled tool %q", name)
		}
		if err := authz.RequireCap(p, authz.CapPolicyAdmin); err != nil {
			return nil, true, err
		}
		req := policy.TriageRequest{RequestID: "mcp-" + store.NewID()}
		switch name {
		case "create_flow_exemption":
			var a struct {
				NetworkID string `json:"network_id"`
				dyntriage.ExemptionSpec
				Reason            string `json:"reason"`
				IdempotencyKey    string `json:"idempotency_key"`
				ConfirmationToken string `json:"confirmation_token"`
			}
			if err := strictUnmarshal(raw, &a); err != nil {
				return nil, true, err
			}
			req.NetworkID, req.Reason, req.IdempotencyKey, req.ConfirmationToken = a.NetworkID, a.Reason, a.IdempotencyKey, a.ConfirmationToken
			spec := a.ExemptionSpec
			req.Exemption = &spec
			res, err := s.policy.CreateFlowExemption(ctx, p, req)
			return res, true, err
		case "revoke_flow_exemption":
			var a struct {
				NetworkID         string `json:"network_id"`
				ExemptionID       string `json:"exemption_id"`
				Reason            string `json:"reason"`
				IdempotencyKey    string `json:"idempotency_key"`
				ConfirmationToken string `json:"confirmation_token"`
			}
			if err := strictUnmarshal(raw, &a); err != nil {
				return nil, true, err
			}
			req.NetworkID, req.Reason, req.IdempotencyKey, req.ConfirmationToken = a.NetworkID, a.Reason, a.IdempotencyKey, a.ConfirmationToken
			req.ExemptionID = a.ExemptionID
			res, err := s.policy.RevokeFlowExemption(ctx, p, req)
			return res, true, err
		case "update_triage_settings":
			var a struct {
				NetworkID      string               `json:"network_id"`
				Settings       *dyntriage.Overrides `json:"settings"`
				Reason         string               `json:"reason"`
				IdempotencyKey string               `json:"idempotency_key"`
			}
			if err := strictUnmarshal(raw, &a); err != nil {
				return nil, true, err
			}
			req.NetworkID, req.Reason, req.IdempotencyKey = a.NetworkID, a.Reason, a.IdempotencyKey
			req.Settings = a.Settings
			res, err := s.policy.UpdateTriageSettings(ctx, p, req)
			return res, true, err
		case "create_agent_alert_filter":
			var a struct {
				NetworkID string `json:"network_id"`
				dyntriage.AlertFilterSpec
				Reason            string `json:"reason"`
				IdempotencyKey    string `json:"idempotency_key"`
				ConfirmationToken string `json:"confirmation_token"`
			}
			if err := strictUnmarshal(raw, &a); err != nil {
				return nil, true, err
			}
			req.NetworkID, req.Reason, req.IdempotencyKey, req.ConfirmationToken = a.NetworkID, a.Reason, a.IdempotencyKey, a.ConfirmationToken
			spec := a.AlertFilterSpec
			req.AlertFilter = &spec
			res, err := s.policy.CreateAgentAlertFilter(ctx, p, req)
			return res, true, err
		default: // revoke_agent_alert_filter
			var a struct {
				NetworkID         string `json:"network_id"`
				FilterID          string `json:"filter_id"`
				Reason            string `json:"reason"`
				IdempotencyKey    string `json:"idempotency_key"`
				ConfirmationToken string `json:"confirmation_token"`
			}
			if err := strictUnmarshal(raw, &a); err != nil {
				return nil, true, err
			}
			req.NetworkID, req.Reason, req.IdempotencyKey, req.ConfirmationToken = a.NetworkID, a.Reason, a.IdempotencyKey, a.ConfirmationToken
			req.AlertFilterID = a.FilterID
			res, err := s.policy.RevokeAgentAlertFilter(ctx, p, req)
			return res, true, err
		}
	}
	return nil, false, nil
}
