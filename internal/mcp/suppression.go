package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/suppression"
)

func suppressionSpecProps() map[string]any {
	return map[string]any{
		"network_id":         map[string]any{"type": "string"},
		"source":             map[string]any{"type": "string", "enum": []string{"suricata", "crowdsec", "generic"}},
		"match_kind":         map[string]any{"type": "string", "enum": []string{suppression.MatchSID, suppression.MatchScenarioExact, suppression.MatchSignaturePrefix}},
		"match_value":        map[string]any{"type": "string", "description": "Positive integer SID; the exact scenario/signature string; or, for signature_prefix, a case-insensitive literal signature prefix of at least 4 characters (a leading \"SID:<n> \" on the signal is ignored; no regex), e.g. \"ET TOR Known Tor Relay\" to cover a rotating-SID family."},
		"scope_type":         map[string]any{"type": "string", "enum": []string{suppression.ScopeHost, suppression.ScopeRole, suppression.ScopeNetwork}},
		"scope_id":           map[string]any{"type": "string"},
		"target_type":        map[string]any{"type": "string", "enum": []string{suppression.TargetDomainExact, suppression.TargetDomainSuffix, suppression.TargetIP, suppression.TargetAny}},
		"target_value":       map[string]any{"type": "string"},
		"l4_proto":           map[string]any{"type": "string", "enum": []string{"", "any", "tcp", "udp", "icmp", "icmpv6"}},
		"dst_port":           map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
		"ttl_sec":            map[string]any{"type": "integer", "minimum": 0, "description": "0 = permanent"},
		"dismiss_review_id":  map[string]any{"type": "string", "description": "Atomically dismiss this active review, noting the suppression id."},
		"reason":             map[string]any{"type": "string", "maxLength": 1000},
		"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
		"confirmation_token": map[string]any{"type": "string", "description": "Token from a prior -32010 response when the scope is protected."},
	}
}

// suppressionTools returns the suppression tools the principal may call.
// Write tools are hidden from tools/list for tokens lacking triage/policy_admin.
func (s *Server) suppressionTools(p *authz.Principal) []map[string]any {
	var tools []map[string]any
	if p.HasCapability(authz.CapRead) {
		tools = append(tools, toolDef("list_signal_suppressions",
			"List control-plane signal suppressions (silence review/alert creation for matching IDS/TI signals; never egress policy).",
			map[string]any{
				"network_id":       map[string]any{"type": "string"},
				"host_id":          map[string]any{"type": "string"},
				"include_inactive": map[string]any{"type": "boolean"},
				"limit":            map[string]any{"type": "integer", "maximum": 500},
			}, nil))
	}
	if s.policy == nil || !hasAny(p, authz.CapTriage, authz.CapPolicyAdmin) {
		return tools
	}
	tools = append(tools, toolDef("create_signal_suppression",
		"Suppress review/alert creation for an exact SID, an exact scenario, or a signature prefix (rotating-SID families). triage: host scope with domain_exact/domain_suffix/ip target only; policy_admin: any scope/target. Protected hosts, network scope, and infra/iot/server role scopes require two-step confirmation. Suppressed signals are still recorded; egress policy is never changed.",
		suppressionSpecProps(), []string{"network_id", "source", "match_kind", "match_value", "scope_type", "scope_id", "target_type", "reason"}))
	tools = append(tools, toolDef("revoke_signal_suppression",
		"Revoke an active signal suppression (same capability and protected-scope confirmation rules as creation).",
		map[string]any{
			"network_id":         map[string]any{"type": "string"},
			"suppression_id":     map[string]any{"type": "string"},
			"reason":             map[string]any{"type": "string", "maxLength": 1000},
			"idempotency_key":    map[string]any{"type": "string", "maxLength": 200},
			"confirmation_token": map[string]any{"type": "string"},
		}, []string{"network_id", "suppression_id"}))
	return tools
}

// executeSuppressionTool dispatches suppression tools; capability checks run
// before argument parsing or store access.
func (s *Server) executeSuppressionTool(ctx context.Context, p *authz.Principal, name string, raw json.RawMessage) (any, bool, error) {
	switch name {
	case "list_signal_suppressions":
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
		items, err := s.store.ListSignalSuppressions(ctx, store.SignalSuppressionQuery{
			NetworkIDs: nets, HostID: a.HostID, IncludeInactive: a.IncludeInactive, Now: time.Now().UTC(), Limit: a.Limit,
		})
		return map[string]any{"suppressions": items, "note": policy.SuppressionNote}, true, err

	case "create_signal_suppression", "revoke_signal_suppression":
		if s.policy == nil {
			return nil, true, fmt.Errorf("unknown or disabled tool %q", name)
		}
		if err := requireAnyCap(p, authz.CapTriage, authz.CapPolicyAdmin); err != nil {
			return nil, true, err
		}
		if name == "create_signal_suppression" {
			var a struct {
				NetworkID string `json:"network_id"`
				suppression.Spec
				DismissReviewID   string `json:"dismiss_review_id"`
				Reason            string `json:"reason"`
				IdempotencyKey    string `json:"idempotency_key"`
				ConfirmationToken string `json:"confirmation_token"`
			}
			if err := strictUnmarshal(raw, &a); err != nil {
				return nil, true, err
			}
			spec := a.Spec
			res, err := s.policy.CreateSuppression(ctx, p, policy.SuppressionRequest{
				NetworkID: a.NetworkID, Suppression: &spec, DismissReviewID: a.DismissReviewID, Reason: a.Reason,
				IdempotencyKey: a.IdempotencyKey, ConfirmationToken: a.ConfirmationToken, RequestID: "mcp-" + store.NewID(),
			})
			return res, true, err
		}
		var a struct {
			NetworkID         string `json:"network_id"`
			SuppressionID     string `json:"suppression_id"`
			Reason            string `json:"reason"`
			IdempotencyKey    string `json:"idempotency_key"`
			ConfirmationToken string `json:"confirmation_token"`
		}
		if err := strictUnmarshal(raw, &a); err != nil {
			return nil, true, err
		}
		res, err := s.policy.RevokeSuppression(ctx, p, policy.SuppressionRequest{
			NetworkID: a.NetworkID, SuppressionID: a.SuppressionID, Reason: a.Reason,
			IdempotencyKey: a.IdempotencyKey, ConfirmationToken: a.ConfirmationToken, RequestID: "mcp-" + store.NewID(),
		})
		return res, true, err
	}
	return nil, false, nil
}
