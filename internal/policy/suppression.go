package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/suppression"
)

// Signal suppression operations. These are control-plane triage rules: they
// silence review/notification creation for matching IDS/TI signals and never
// touch policy_rules, network state_version, or signed policy revisions.
const (
	OpCreateSuppression = "create_signal_suppression"
	OpRevokeSuppression = "revoke_signal_suppression"
)

// SuppressionNote labels every suppression result.
const SuppressionNote = "Signal suppression silences review/alert creation only; egress policy is unchanged and suppressed signals are still recorded"

// SuppressionRequest is a single suppression mutation. Fields tagged json:"-"
// are transport metadata excluded from the canonical request digest.
type SuppressionRequest struct {
	Operation       string            `json:"operation"`
	NetworkID       string            `json:"network_id"`
	Suppression     *suppression.Spec `json:"suppression,omitempty"`
	SuppressionID   string            `json:"suppression_id,omitempty"`
	DismissReviewID string            `json:"dismiss_review_id,omitempty"`
	Reason          string            `json:"reason,omitempty"`

	IdempotencyKey    string `json:"-"`
	RequestID         string `json:"-"`
	ConfirmationToken string `json:"-"`
}

// Digest is the canonical SHA-256 of the request (excluding transport metadata).
func (r SuppressionRequest) Digest() string {
	b, _ := json.Marshal(r)
	return store.SHA256Hex(b)
}

// SuppressionResult is the committed outcome (cached for idempotent replay).
type SuppressionResult struct {
	NetworkID         string                         `json:"network_id"`
	Operation         string                         `json:"operation"`
	Replayed          bool                           `json:"replayed"`
	PolicyChanged     bool                           `json:"policy_changed"`
	Suppression       *store.SignalSuppressionRecord `json:"suppression"`
	DismissedReviewID string                         `json:"dismissed_review_id,omitempty"`
	ReviewStatus      string                         `json:"review_status,omitempty"`
	AuditID           string                         `json:"audit_id"`
	Summary           string                         `json:"summary"`
	CommittedAt       time.Time                      `json:"committed_at"`
	Note              string                         `json:"note"`
}

func isPolicyAdmin(p *authz.Principal) bool { return p.HasCapability(authz.CapPolicyAdmin) }

// authorizeSuppression enforces least privilege: triage may only manage
// narrow host-scoped domain/IP suppressions; policy_admin may manage any.
func authorizeSuppression(p *authz.Principal, networkID, scopeType, targetType string) error {
	if p == nil || p.Revoked {
		return authz.ErrUnauthenticated
	}
	if !p.CanAccessNetwork(networkID) {
		return fmt.Errorf("%w: network %q outside token scope", authz.ErrForbidden, networkID)
	}
	if isPolicyAdmin(p) {
		return nil
	}
	if !p.HasCapability(authz.CapTriage) {
		return fmt.Errorf("%w: signal suppressions require capability triage or policy_admin", authz.ErrForbidden)
	}
	if !suppression.IsNarrow(scopeType, targetType) {
		return fmt.Errorf("%w: triage may only manage host-scoped domain_exact/domain_suffix/ip suppressions (scope %s, target %s requires policy_admin)",
			authz.ErrForbidden, scopeType, targetType)
	}
	return nil
}

func suppressionSummary(r store.SignalSuppressionRecord) string {
	target := r.TargetType
	if r.TargetValue != "" {
		target += " " + r.TargetValue
	}
	s := fmt.Sprintf("%s %s=%s scope=%s:%s target=%s", r.Source, r.MatchKind, r.MatchValue, r.ScopeType, r.ScopeID, target)
	if r.L4Proto != "" || r.DstPort > 0 {
		s += fmt.Sprintf(" (%s/%d)", nonEmpty(r.L4Proto, "any"), r.DstPort)
	}
	if r.ExpiresAt != nil {
		s += " until " + r.ExpiresAt.UTC().Format(time.RFC3339)
	} else {
		s += " (permanent)"
	}
	return s
}

// truncateUTF8 shortens s to at most maxBytes without splitting a UTF-8 rune.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// roleScopeHosts loads the network's hosts only when a role scope needs the
// indirect protected-host check.
func roleScopeHosts(ctx context.Context, tx store.PolicyTx, networkID, scopeType string) ([]store.HostRecord, error) {
	if scopeType != suppression.ScopeRole {
		return nil, nil
	}
	return tx.ListHosts(ctx, networkID)
}

func nonEmpty(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// confirmSuppression enforces the Phase 2 two-step confirmation for protected
// scopes, reusing the HMAC-bound token and one-time nonce ledger. It returns
// ConfirmationRequiredError (with a fresh token) when no token was supplied.
func (s *Service) confirmSuppression(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req SuppressionRequest, sv int64, subject, summary string, now time.Time) error {
	digest := req.Digest()
	protected := []string{subject}
	if strings.TrimSpace(req.ConfirmationToken) == "" {
		nb := make([]byte, 16)
		_, _ = rand.Read(nb)
		exp := now.Add(time.Duration(s.cfg.ConfirmationTTLSec) * time.Second)
		tok := s.issueToken(confirmClaims{
			V: 1, Nonce: hex.EncodeToString(nb), Principal: principalRef(p), NetworkID: req.NetworkID,
			OpDigest: digest, AffectedHosts: protected, StateVersion: sv, ExpiresAt: exp.Unix(),
		})
		return &ConfirmationRequiredError{Preview: &PreviewResult{
			NetworkID: req.NetworkID, Operation: req.Operation, OperationDigest: digest, StateVersion: sv,
			PolicyChanged: false, AffectedHosts: []HostImpact{}, ProtectedHosts: protected, RequiresConfirmation: true,
			ConfirmationToken: tok, ConfirmationExpires: &exp, Summary: summary, Note: SuppressionNote,
		}}
	}
	c, err := s.parseToken(req.ConfirmationToken)
	if err != nil {
		return err
	}
	if c.Principal != principalRef(p) || c.NetworkID != req.NetworkID || c.OpDigest != digest ||
		c.StateVersion != sv || now.Unix() >= c.ExpiresAt || !sameStrings(c.AffectedHosts, protected) {
		return ErrConfirmationInvalid
	}
	return tx.ConsumeNonce(ctx, c.Nonce, principalRef(p), req.NetworkID, time.Unix(c.ExpiresAt, 0).UTC(), now)
}

// replayIdempotent returns a cached result when the idempotency key was used.
func replayIdempotent(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req SuppressionRequest) (*SuppressionResult, error) {
	if req.IdempotencyKey == "" {
		return nil, nil
	}
	prev, err := tx.GetIdempotency(ctx, principalRef(p), req.NetworkID, req.Operation, req.IdempotencyKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prev.RequestDigest != req.Digest() {
		return nil, store.ErrIdempotencyConflict
	}
	var cached SuppressionResult
	if err := json.Unmarshal([]byte(prev.ResponseJSON), &cached); err != nil {
		return nil, err
	}
	cached.Replayed = true
	return &cached, nil
}

func (s *Service) finishSuppression(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req SuppressionRequest, res *SuppressionResult,
	action, targetRef string, oldValue, newValue any, now time.Time) error {
	var revNo int64
	if latest, err := tx.LatestRevision(ctx, req.NetworkID); err == nil {
		revNo = latest.Revision
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	auditID := store.NewID()
	oldJSON, _ := json.Marshal(nz(oldValue))
	newJSON, _ := json.Marshal(nz(newValue))
	if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{
		ID: auditID, NetworkID: req.NetworkID, Revision: revNo, ActorType: actorType(p), ActorID: principalRef(p),
		TokenID: p.TokenID, RequestID: req.RequestID, IdempotencyKey: req.IdempotencyKey, Action: action,
		TargetRef: targetRef, OldValueJSON: string(oldJSON), NewValueJSON: string(newJSON),
		Reason: strings.TrimSpace(req.Reason), CreatedAt: now, ProposalHash: req.Digest(),
	}); err != nil {
		return err
	}
	res.AuditID = auditID
	if req.IdempotencyKey != "" {
		rb, _ := json.Marshal(res)
		if err := tx.PutIdempotency(ctx, store.IdempotencyRecord{
			Principal: principalRef(p), NetworkID: req.NetworkID, Operation: req.Operation, IdempotencyKey: req.IdempotencyKey,
			RequestDigest: req.Digest(), ResponseJSON: string(rb), CreatedAt: now,
		}); err != nil {
			return err
		}
	}
	return nil
}

func validateSuppressionMeta(req SuppressionRequest) error {
	if len(req.IdempotencyKey) > 200 {
		return invalidf("idempotency_key too long")
	}
	r := strings.TrimSpace(req.Reason)
	if len(r) > 1000 {
		return invalidf("reason too long")
	}
	return nil
}

// CreateSuppression validates, authorizes, confirms (protected scopes), and
// persists a signal suppression with an immutable audit entry, optionally
// dismissing the originating review in the same transaction. It never bumps
// state_version or publishes a policy revision.
func (s *Service) CreateSuppression(ctx context.Context, p *authz.Principal, req SuppressionRequest) (*SuppressionResult, error) {
	req.Operation = OpCreateSuppression
	req.SuppressionID = ""
	if p == nil || p.Revoked {
		return nil, authz.ErrUnauthenticated
	}
	if req.Suppression == nil {
		return nil, invalidf("suppression is required")
	}
	if err := validateSuppressionMeta(req); err != nil {
		return nil, err
	}
	sp := *req.Suppression
	if err := suppression.Normalize(&sp, req.NetworkID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// Authorize on the normalized shape before any store access.
	if err := authorizeSuppression(p, req.NetworkID, sp.ScopeType, sp.TargetType); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Reason) == "" {
		return nil, invalidf("reason is required")
	}
	req.Suppression = &sp
	req.DismissReviewID = strings.TrimSpace(req.DismissReviewID)

	var out *SuppressionResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		if cached, err := replayIdempotent(ctx, tx, p, req); err != nil || cached != nil {
			out = cached
			return err
		}

		var host *store.HostRecord
		if sp.ScopeType == suppression.ScopeHost {
			host, err = tx.GetHost(ctx, req.NetworkID, sp.ScopeID)
			if err != nil {
				return fmt.Errorf("%w: host %s", store.ErrNotFound, sp.ScopeID)
			}
		}
		var review *store.ReviewItemRecord
		if req.DismissReviewID != "" {
			review, err = tx.GetReview(ctx, req.NetworkID, req.DismissReviewID)
			if err != nil {
				return err
			}
			if !store.IsActiveReviewStatus(review.Status) {
				return store.ErrStaleReview
			}
			if !isPolicyAdmin(p) && review.HostID != sp.ScopeID {
				return fmt.Errorf("%w: triage may only dismiss a review on the suppressed host", authz.ErrForbidden)
			}
		}

		rec := store.SignalSuppressionRecord{
			ID: store.NewID(), NetworkID: req.NetworkID, Source: sp.Source, MatchKind: sp.MatchKind, MatchValue: sp.MatchValue,
			ScopeType: sp.ScopeType, ScopeID: sp.ScopeID, TargetType: sp.TargetType, TargetValue: sp.TargetValue,
			L4Proto: sp.L4Proto, DstPort: sp.DstPort, Reason: strings.TrimSpace(req.Reason), CreatedBy: principalRef(p), CreatedAt: now,
		}
		if sp.TTLSec > 0 {
			exp := now.Add(time.Duration(sp.TTLSec) * time.Second)
			rec.ExpiresAt = &exp
		}
		summary := "suppress " + suppressionSummary(rec)

		roleHosts, err := roleScopeHosts(ctx, tx, req.NetworkID, sp.ScopeType)
		if err != nil {
			return err
		}
		if prot, subject := suppression.ProtectedScope(sp.ScopeType, sp.ScopeID, host, roleHosts); prot {
			if err := s.confirmSuppression(ctx, tx, p, req, sv, subject, summary, now); err != nil {
				return err
			}
		}

		res := &SuppressionResult{NetworkID: req.NetworkID, Operation: req.Operation, CommittedAt: now, Note: SuppressionNote, Summary: summary}
		if err := tx.InsertSignalSuppression(ctx, rec); err != nil {
			return err
		}
		res.Suppression = &rec

		if review != nil {
			note := fmt.Sprintf("suppressed by signal suppression %s: %s", rec.ID, strings.TrimSpace(req.Reason))
			note = truncateUTF8(note, 1000)
			if err := tx.ResolveReview(ctx, req.NetworkID, review.ID, review.Version, review.EvidenceDigest,
				"suppressed", ResolveDismiss, note, principalRef(p), now); err != nil {
				return err
			}
			res.DismissedReviewID, res.ReviewStatus = review.ID, "suppressed"
		}

		newValue := map[string]any{"suppression": rec, "dismissed_review_id": res.DismissedReviewID}
		if err := s.finishSuppression(ctx, tx, p, req, res, OpCreateSuppression, "signal_suppression:"+rec.ID, nil, newValue, now); err != nil {
			return err
		}
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeSuppression revokes an active suppression (same RBAC and protected
// scope confirmation as creation) and appends an immutable audit entry.
func (s *Service) RevokeSuppression(ctx context.Context, p *authz.Principal, req SuppressionRequest) (*SuppressionResult, error) {
	req.Operation = OpRevokeSuppression
	req.Suppression = nil
	req.DismissReviewID = ""
	if p == nil || p.Revoked {
		return nil, authz.ErrUnauthenticated
	}
	if !p.CanAccessNetwork(req.NetworkID) {
		return nil, fmt.Errorf("%w: network %q outside token scope", authz.ErrForbidden, req.NetworkID)
	}
	if !p.HasCapability(authz.CapTriage) && !isPolicyAdmin(p) {
		return nil, fmt.Errorf("%w: signal suppressions require capability triage or policy_admin", authz.ErrForbidden)
	}
	req.SuppressionID = strings.TrimSpace(req.SuppressionID)
	if req.SuppressionID == "" {
		return nil, invalidf("suppression_id is required")
	}
	if err := validateSuppressionMeta(req); err != nil {
		return nil, err
	}

	var out *SuppressionResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		if cached, err := replayIdempotent(ctx, tx, p, req); err != nil || cached != nil {
			out = cached
			return err
		}
		old, err := tx.GetSignalSuppression(ctx, req.NetworkID, req.SuppressionID)
		if err != nil {
			return err
		}
		if err := authorizeSuppression(p, req.NetworkID, old.ScopeType, old.TargetType); err != nil {
			return err
		}
		if old.RevokedAt != nil {
			return fmt.Errorf("%w: suppression %s already revoked", store.ErrNotFound, old.ID)
		}
		var host *store.HostRecord
		if old.ScopeType == suppression.ScopeHost {
			if h, err := tx.GetHost(ctx, req.NetworkID, old.ScopeID); err == nil {
				host = h
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		summary := "revoke suppression " + suppressionSummary(*old)
		roleHosts, err := roleScopeHosts(ctx, tx, req.NetworkID, old.ScopeType)
		if err != nil {
			return err
		}
		if prot, subject := suppression.ProtectedScope(old.ScopeType, old.ScopeID, host, roleHosts); prot {
			if err := s.confirmSuppression(ctx, tx, p, req, sv, subject, summary, now); err != nil {
				return err
			}
		}
		if err := tx.RevokeSignalSuppression(ctx, req.NetworkID, old.ID, principalRef(p), now); err != nil {
			return err
		}
		next := *old
		next.RevokedAt, next.RevokedBy = &now, principalRef(p)
		res := &SuppressionResult{NetworkID: req.NetworkID, Operation: req.Operation, Suppression: &next, CommittedAt: now, Note: SuppressionNote, Summary: summary}
		if err := s.finishSuppression(ctx, tx, p, req, res, OpRevokeSuppression, "signal_suppression:"+old.ID, old,
			map[string]any{"revoked_at": now, "revoked_by": principalRef(p)}, now); err != nil {
			return err
		}
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReapExpiredSuppressions transitions elapsed suppressions to revoked
// ("expiry-reaper") and appends one immutable audit entry per network.
// It never publishes a policy revision.
func (s *Service) ReapExpiredSuppressions(ctx context.Context) (int, error) {
	now := s.now()
	n := 0
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		n = 0
		expired, err := tx.ExpireSignalSuppressions(ctx, now)
		if err != nil || len(expired) == 0 {
			return err
		}
		byNet := map[string][]store.SignalSuppressionRecord{}
		var order []string
		for _, r := range expired {
			if _, ok := byNet[r.NetworkID]; !ok {
				order = append(order, r.NetworkID)
			}
			byNet[r.NetworkID] = append(byNet[r.NetworkID], r)
		}
		for _, nid := range order {
			recs := byNet[nid]
			ids := make([]string, 0, len(recs))
			for _, r := range recs {
				ids = append(ids, r.ID)
			}
			var revNo int64
			if latest, err := tx.LatestRevision(ctx, nid); err == nil {
				revNo = latest.Revision
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			oldJSON, _ := json.Marshal(recs)
			newJSON, _ := json.Marshal(map[string]any{"expired_suppression_ids": ids})
			if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{
				NetworkID: nid, Revision: revNo, ActorType: "system", ActorID: "expiry-reaper", Action: "expire_signal_suppressions",
				TargetRef: "signal_suppressions:" + strings.Join(ids, ","), OldValueJSON: string(oldJSON), NewValueJSON: string(newJSON),
				Reason: "signal suppression TTL elapsed", CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		n = len(expired)
		return nil
	})
	return n, err
}
