package mcp

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

// bulkTools returns bulk_dismiss_reviews for principals holding triage or
// policy_admin (hidden from read-only tokens).
func (s *Server) bulkTools(p *authz.Principal) []map[string]any {
	if s.policy == nil || !hasAny(p, authz.CapTriage, authz.CapPolicyAdmin) {
		return nil
	}
	return []map[string]any{toolDef("bulk_dismiss_reviews",
		fmt.Sprintf("Dismiss (suppress) many ACTIVE review items in ONE network atomically. Never creates allow/deny/temp rules and never changes egress policy. "+
			"Select EITHER review_ids (max %d) OR filter fields (host_id, status, trigger_reason, target_type, max_risk, older_than_sec; limit max %d) — "+
			"filter mode needs at least one filter or confirm_all_in_network=true. Use dry_run=true first to see matched_count/sample_ids with zero writes. "+
			"Reviews on protected hosts require two-step confirmation (-32010 with a token).", policy.BulkDismissMaxIDs, policy.BulkDismissMaxLimit),
		map[string]any{
			"network_id":                map[string]any{"type": "string"},
			"review_ids":                map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": policy.BulkDismissMaxIDs},
			"host_id":                   map[string]any{"type": "string"},
			"status":                    map[string]any{"type": "string", "enum": []string{"new", "enriching", "agent_triaged", "needs_human"}, "description": "Restrict to ONE active status (omit for every active status)."},
			"trigger_reason":            map[string]any{"type": "string"},
			"target_type":               map[string]any{"type": "string", "enum": []string{"domain", "raw_ip"}},
			"max_risk":                  map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
			"older_than_sec":            map[string]any{"type": "integer", "minimum": 0},
			"confirm_all_in_network":    map[string]any{"type": "boolean"},
			"limit":                     map[string]any{"type": "integer", "minimum": 1, "maximum": policy.BulkDismissMaxLimit},
			"expected_count":            map[string]any{"type": "integer", "minimum": 0, "description": "Fail with a conflict unless exactly this many reviews are selected (use the dry-run selected_count)."},
			"dry_run":                   map[string]any{"type": "boolean"},
			"reason":                    map[string]any{"type": "string", "maxLength": 1000},
			"idempotency_key":           map[string]any{"type": "string", "maxLength": 200},
			"confirmation_token":        map[string]any{"type": "string"},
			"expected_selection_digest": map[string]any{"type": "string", "description": "selection_digest from the dry run; execution fails with a conflict if the exact selected rows (id, host, version, evidence) changed."},
		}, []string{"network_id", "reason"})}
}

func (s *Server) executeBulkTool(ctx context.Context, p *authz.Principal, name string, raw json.RawMessage) (any, bool, error) {
	if name != "bulk_dismiss_reviews" {
		return nil, false, nil
	}
	if s.policy == nil {
		return nil, true, fmt.Errorf("unknown or disabled tool %q", name)
	}
	if err := requireAnyCap(p, authz.CapTriage, authz.CapPolicyAdmin); err != nil {
		return nil, true, err
	}
	var a struct {
		NetworkID           string   `json:"network_id"`
		ReviewIDs           []string `json:"review_ids"`
		HostID              string   `json:"host_id"`
		Status              string   `json:"status"`
		TriggerReason       string   `json:"trigger_reason"`
		TargetType          string   `json:"target_type"`
		MaxRisk             *int     `json:"max_risk"`
		OlderThanSec        int      `json:"older_than_sec"`
		ConfirmAllInNetwork bool     `json:"confirm_all_in_network"`
		Limit               int      `json:"limit"`
		ExpectedCount       int      `json:"expected_count"`
		DryRun              bool     `json:"dry_run"`
		Reason              string   `json:"reason"`
		IdempotencyKey      string   `json:"idempotency_key"`
		ConfirmationToken   string   `json:"confirmation_token"`
		ExpectedSelection   string   `json:"expected_selection_digest"`
	}
	if err := strictUnmarshal(raw, &a); err != nil {
		return nil, true, err
	}
	req := policy.BulkDismissRequest{
		NetworkID: a.NetworkID, ReviewIDs: a.ReviewIDs, ConfirmAllInNetwork: a.ConfirmAllInNetwork, Limit: a.Limit,
		ExpectedCount: a.ExpectedCount, Reason: a.Reason, DryRun: a.DryRun, IdempotencyKey: a.IdempotencyKey,
		ConfirmationToken: a.ConfirmationToken, RequestID: "mcp-" + store.NewID(),
		ExpectedSelectionDigest: a.ExpectedSelection,
	}
	if a.HostID != "" || a.Status != "" || a.TriggerReason != "" || a.TargetType != "" || a.MaxRisk != nil || a.OlderThanSec != 0 {
		req.Filter = &policy.BulkDismissFilter{HostID: a.HostID, Status: a.Status, TriggerReason: a.TriggerReason, TargetType: a.TargetType,
			MaxRisk: a.MaxRisk, OlderThanSec: a.OlderThanSec}
	}
	res, err := s.policy.BulkDismissReviews(ctx, p, req)
	return res, true, err
}
