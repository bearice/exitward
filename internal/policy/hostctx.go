package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/hostctx"
	"github.com/bearice/exitward/internal/store"
)

// OpUpdateHostContext replaces a host's structured advisory context
// (migration 0008). It is allowed on every host (static_hosts and observed
// mac-*/unknown-* hosts alike), requires triage OR policy_admin on the
// host's network, and never touches policy_rules, network state_version, or
// signed policy revisions.
const OpUpdateHostContext = "update_host_context"

// HostContextNote labels every host context result.
const HostContextNote = "Host context is advisory operator documentation only; egress policy is unchanged (no policy rule, no state_version bump, no signed revision)"

// HostContextRequest is one host context update. Context replaces the whole
// structured context (PUT semantics); nil keeps the stored context (a
// notes-only update). Notes, when non-nil, replaces the legacy notes.
type HostContextRequest struct {
	Operation              string           `json:"operation"`
	NetworkID              string           `json:"network_id"`
	HostID                 string           `json:"host_id"`
	Context                *hostctx.Context `json:"context,omitempty"`
	Notes                  *string          `json:"notes,omitempty"`
	ExpectedContextVersion *int64           `json:"expected_context_version,omitempty"`
	Reason                 string           `json:"reason"`

	IdempotencyKey string `json:"-"`
	RequestID      string `json:"-"`
}

// Digest is the canonical SHA-256 of the normalized request.
func (r HostContextRequest) Digest() string {
	b, _ := json.Marshal(r)
	return store.SHA256Hex(b)
}

// HostContextResult is the committed outcome (cached for idempotent replay).
type HostContextResult struct {
	NetworkID      string            `json:"network_id"`
	HostID         string            `json:"host_id"`
	Operation      string            `json:"operation"`
	Replayed       bool              `json:"replayed"`
	PolicyChanged  bool              `json:"policy_changed"`
	ContextVersion int64             `json:"context_version"`
	Host           *store.HostRecord `json:"host"`
	AuditID        string            `json:"audit_id"`
	Summary        string            `json:"summary"`
	CommittedAt    time.Time         `json:"committed_at"`
	Note           string            `json:"note"`
}

// AuthorizeHostContext requires triage or policy_admin scoped to networkID.
func AuthorizeHostContext(p *authz.Principal, networkID string) error {
	if p == nil || p.Revoked {
		return authz.ErrUnauthenticated
	}
	if strings.TrimSpace(networkID) == "" {
		return invalidf("network_id is required")
	}
	if !p.CanAccessNetwork(networkID) {
		return fmt.Errorf("%w: network %q outside token scope", authz.ErrForbidden, networkID)
	}
	if !p.HasCapability(authz.CapTriage) && !isPolicyAdmin(p) {
		return fmt.Errorf("%w: host context updates require capability triage or policy_admin", authz.ErrForbidden)
	}
	return nil
}

// UpdateHostContext validates and persists a host's structured context
// (audit + idempotency + compare-and-set on context_version).
func (s *Service) UpdateHostContext(ctx context.Context, p *authz.Principal, req HostContextRequest) (*HostContextResult, error) {
	req.Operation = OpUpdateHostContext
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	req.HostID = strings.TrimSpace(req.HostID)
	if err := AuthorizeHostContext(p, req.NetworkID); err != nil {
		return nil, err
	}
	if req.HostID == "" {
		return nil, invalidf("host_id is required")
	}
	if len(req.IdempotencyKey) > 200 {
		return nil, invalidf("idempotency_key too long")
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" {
		return nil, invalidf("reason is required")
	}
	if len(req.Reason) > 1000 {
		return nil, invalidf("reason too long")
	}
	if req.Context == nil && req.Notes == nil {
		return nil, invalidf("context or notes is required")
	}
	if req.ExpectedContextVersion != nil && *req.ExpectedContextVersion < 0 {
		return nil, invalidf("expected_context_version must be >= 0")
	}
	if req.Context != nil {
		c := *req.Context
		if err := hostctx.Normalize(&c); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		req.Context = &c
	}
	if req.Notes != nil {
		n, err := hostctx.ValidateNotes(*req.Notes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		req.Notes = &n
	}

	var out *HostContextResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		// Serializes writers of this network (idempotency replay included);
		// state_version is read for nothing and never bumped.
		if _, err := tx.LockNetwork(ctx, req.NetworkID); err != nil {
			return err
		}
		if req.IdempotencyKey != "" {
			prev, err := tx.GetIdempotency(ctx, principalRef(p), req.NetworkID, req.Operation, req.IdempotencyKey)
			switch {
			case err == nil:
				if prev.RequestDigest != req.Digest() {
					return store.ErrIdempotencyConflict
				}
				var cached HostContextResult
				if err := json.Unmarshal([]byte(prev.ResponseJSON), &cached); err != nil {
					return err
				}
				cached.Replayed = true
				out = &cached
				return nil
			case !errors.Is(err, store.ErrNotFound):
				return err
			}
		}
		cur, err := tx.GetHost(ctx, req.NetworkID, req.HostID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: host %s", store.ErrNotFound, req.HostID)
			}
			return err
		}
		if req.ExpectedContextVersion != nil && *req.ExpectedContextVersion != cur.ContextVersion {
			return fmt.Errorf("%w: host %s context_version is %d (expected %d)", ErrHostChanged, cur.ID, cur.ContextVersion, *req.ExpectedContextVersion)
		}
		oldCtx := hostctx.ParseStored(string(cur.Context))
		newCtx := oldCtx
		if req.Context != nil {
			newCtx = req.Context
		}
		newJSON := hostctx.Canonical(newCtx)
		setNotes, notes := req.Notes != nil, cur.Notes
		if setNotes {
			notes = *req.Notes
		}
		ok, err := tx.SetHostContext(ctx, req.NetworkID, cur.ID, newJSON, setNotes, notes, cur.ContextVersion, principalRef(p), now)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: host %s context changed concurrently", ErrHostChanged, cur.ID)
		}
		updated, err := tx.GetHost(ctx, req.NetworkID, cur.ID)
		if err != nil {
			return err
		}
		var revNo int64
		if latest, err := tx.LatestRevision(ctx, req.NetworkID); err == nil {
			revNo = latest.Revision
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		oldJSON, _ := json.Marshal(map[string]any{"context": oldCtx, "notes": cur.Notes, "context_version": cur.ContextVersion})
		newValJSON, _ := json.Marshal(map[string]any{"context": newCtx, "notes": notes, "context_version": updated.ContextVersion})
		auditID := store.NewID()
		if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{
			ID: auditID, NetworkID: req.NetworkID, Revision: revNo, ActorType: actorType(p), ActorID: principalRef(p),
			TokenID: p.TokenID, RequestID: req.RequestID, IdempotencyKey: req.IdempotencyKey, Action: req.Operation,
			TargetRef: "host:" + cur.ID, OldValueJSON: string(oldJSON), NewValueJSON: string(newValJSON),
			Reason: req.Reason, CreatedAt: now, ProposalHash: req.Digest(),
		}); err != nil {
			return err
		}
		res := &HostContextResult{
			NetworkID: req.NetworkID, HostID: cur.ID, Operation: req.Operation, ContextVersion: updated.ContextVersion,
			Host: updated, AuditID: auditID, CommittedAt: now, Note: HostContextNote,
			Summary: fmt.Sprintf("update host context %s (context_version %d -> %d)", cur.ID, cur.ContextVersion, updated.ContextVersion),
		}
		if req.IdempotencyKey != "" {
			rb, _ := json.Marshal(res)
			if err := tx.PutIdempotency(ctx, store.IdempotencyRecord{
				Principal: principalRef(p), NetworkID: req.NetworkID, Operation: req.Operation, IdempotencyKey: req.IdempotencyKey,
				RequestDigest: req.Digest(), ResponseJSON: string(rb), CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
