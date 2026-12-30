package mcp

import (
	"context"
	"encoding/json"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
)

func (s *Server) bootstrapTool(ctx context.Context, p *authz.Principal, raw json.RawMessage) (any, error) {
	if s.policy == nil {
		return nil, errInvalidArgs
	}
	var a struct {
		NetworkID string `json:"network_id"`
		policy.HostBootstrapSpec
		Reason            string `json:"reason"`
		DryRun            bool   `json:"dry_run"`
		ConfirmationToken string `json:"confirmation_token"`
		IdempotencyKey    string `json:"idempotency_key"`
	}
	if err := decodeStrictArgs(raw, &a); err != nil {
		return nil, err
	}
	return s.policy.BootstrapAllowlist(ctx, p, policy.BootstrapRequest{NetworkID: a.NetworkID, HostBootstrapSpec: a.HostBootstrapSpec, Reason: a.Reason, ConfirmationToken: a.ConfirmationToken, IdempotencyKey: a.IdempotencyKey, RequestID: store.NewID()}, a.DryRun)
}
