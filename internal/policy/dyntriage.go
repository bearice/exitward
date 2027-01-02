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

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/dyntriage"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/suppression"
)

// Dynamic triage operations (migration 0007). Like signal suppressions these
// are control-plane triage state: they never touch policy_rules, network
// state_version, or signed policy revisions, and every mutation requires
// policy_admin on the target network.
const (
	OpCreateFlowExemption    = "create_flow_exemption"
	OpRevokeFlowExemption    = "revoke_flow_exemption"
	OpUpdateTriageSettings   = "update_triage_settings"
	OpCreateAgentAlertFilter = "create_agent_alert_filter"
	OpRevokeAgentAlertFilter = "revoke_agent_alert_filter"
)

// DynamicTriageNote labels every dynamic triage result.
const DynamicTriageNote = "Dynamic triage rules shape review/alert creation only; egress policy is unchanged (no state_version bump, no signed revision)"

// SetTriageDefaults records the static YAML triage block used as the
// fallback when rendering effective per-network settings.
func (s *Service) SetTriageDefaults(t config.TriageConfig) { s.triage = t }

// TriageRequest is one dynamic triage mutation. Fields tagged json:"-" are
// transport metadata excluded from the canonical request digest.
type TriageRequest struct {
	Operation     string                     `json:"operation"`
	NetworkID     string                     `json:"network_id"`
	Exemption     *dyntriage.ExemptionSpec   `json:"exemption,omitempty"`
	ExemptionID   string                     `json:"exemption_id,omitempty"`
	Settings      *dyntriage.Overrides       `json:"settings,omitempty"`
	AlertFilter   *dyntriage.AlertFilterSpec `json:"alert_filter,omitempty"`
	AlertFilterID string                     `json:"alert_filter_id,omitempty"`
	Reason        string                     `json:"reason,omitempty"`

	IdempotencyKey    string `json:"-"`
	RequestID         string `json:"-"`
	ConfirmationToken string `json:"-"`
}

// Digest is the canonical SHA-256 of the request (excluding transport metadata).
func (r TriageRequest) Digest() string {
	b, _ := json.Marshal(r)
	return store.SHA256Hex(b)
}

// TriageSettingsView is the resolved triage settings of one network.
type TriageSettingsView struct {
	NetworkID string               `json:"network_id"`
	Source    string               `json:"source"` // "db" (overrides stored) | "yaml" (no DB row)
	Overrides *dyntriage.Overrides `json:"overrides"`
	Effective dyntriage.Effective  `json:"effective"`
	Defaults  dyntriage.Effective  `json:"defaults"`
	UpdatedAt *time.Time           `json:"updated_at,omitempty"`
	UpdatedBy string               `json:"updated_by,omitempty"`
}

// BuildTriageSettingsView merges a stored row (nil = none) over the YAML defaults.
func BuildTriageSettingsView(networkID string, rec *store.NetworkTriageSettingsRecord, yaml config.TriageConfig) (*TriageSettingsView, error) {
	v := &TriageSettingsView{NetworkID: networkID, Source: "yaml", Overrides: &dyntriage.Overrides{}, Defaults: dyntriage.Defaults(yaml)}
	if rec != nil {
		ov, err := dyntriage.ParseOverrides(rec.SettingsJSON)
		if err != nil {
			return nil, err
		}
		at := rec.UpdatedAt
		v.Source, v.Overrides, v.UpdatedAt, v.UpdatedBy = "db", ov, &at, rec.UpdatedBy
	}
	v.Effective = dyntriage.Resolve(yaml, v.Overrides)
	return v, nil
}

// TriageResult is the committed outcome (cached for idempotent replay).
type TriageResult struct {
	NetworkID      string                        `json:"network_id"`
	Operation      string                        `json:"operation"`
	Replayed       bool                          `json:"replayed"`
	PolicyChanged  bool                          `json:"policy_changed"`
	FlowExemption  *store.FlowExemptionRecord    `json:"flow_exemption,omitempty"`
	TriageSettings *TriageSettingsView           `json:"triage_settings,omitempty"`
	AlertFilter    *store.AgentAlertFilterRecord `json:"alert_filter,omitempty"`
	AuditID        string                        `json:"audit_id"`
	Summary        string                        `json:"summary"`
	CommittedAt    time.Time                     `json:"committed_at"`
	Note           string                        `json:"note"`
}

// authorizeDynamic requires policy_admin scoped to networkID.
func authorizeDynamic(p *authz.Principal, networkID string) error {
	if p == nil || p.Revoked {
		return authz.ErrUnauthenticated
	}
	if strings.TrimSpace(networkID) == "" {
		return invalidf("network_id is required")
	}
	if !p.CanAccessNetwork(networkID) {
		return fmt.Errorf("%w: network %q outside token scope", authz.ErrForbidden, networkID)
	}
	if !isPolicyAdmin(p) {
		return fmt.Errorf("%w: dynamic triage rules require capability policy_admin", authz.ErrForbidden)
	}
	return nil
}

func validateTriageMeta(req TriageRequest, requireReason bool) error {
	if len(req.IdempotencyKey) > 200 {
		return invalidf("idempotency_key too long")
	}
	r := strings.TrimSpace(req.Reason)
	if len(r) > 1000 {
		return invalidf("reason too long")
	}
	if requireReason && r == "" {
		return invalidf("reason is required")
	}
	return nil
}

// confirmTriage enforces the Phase 2 HMAC two-step confirmation (one-time
// nonce, bound to principal, network, request digest and state_version).
func (s *Service) confirmTriage(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req TriageRequest, sv int64, subject, summary string, now time.Time) error {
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
			ConfirmationToken: tok, ConfirmationExpires: &exp, Summary: summary, Note: DynamicTriageNote,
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

func replayTriage(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req TriageRequest) (*TriageResult, error) {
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
	var cached TriageResult
	if err := json.Unmarshal([]byte(prev.ResponseJSON), &cached); err != nil {
		return nil, err
	}
	cached.Replayed = true
	return &cached, nil
}

func (s *Service) finishTriage(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req TriageRequest, res *TriageResult,
	targetRef string, oldValue, newValue any, now time.Time) error {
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
		TokenID: p.TokenID, RequestID: req.RequestID, IdempotencyKey: req.IdempotencyKey, Action: req.Operation,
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

// runTriageTx is the shared transactional skeleton: lock the network (for the
// state_version confirmation binding only; it is never bumped), replay an
// idempotent result, then run body.
func (s *Service) runTriageTx(ctx context.Context, p *authz.Principal, req TriageRequest,
	body func(tx store.PolicyTx, sv int64, now time.Time) (*TriageResult, error)) (*TriageResult, error) {
	var out *TriageResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		if cached, err := replayTriage(ctx, tx, p, req); err != nil || cached != nil {
			out = cached
			return err
		}
		res, err := body(tx, sv, now)
		if err != nil {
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

// ---------------------------------------------------------------- flow exemptions

func exemptionSummary(r store.FlowExemptionRecord) string {
	s := fmt.Sprintf("flow exemption scope=%s:%s proto=%s", r.ScopeType, r.ScopeID, r.Proto)
	if len(r.SrcPorts) > 0 || len(r.SrcPortRanges) > 0 {
		s += fmt.Sprintf(" src=%v%v", r.SrcPorts, r.SrcPortRanges)
	}
	if len(r.DstPorts) > 0 || len(r.DstPortRanges) > 0 {
		s += fmt.Sprintf(" dst=%v%v", r.DstPorts, r.DstPortRanges)
	}
	if len(r.DstCIDRs) > 0 {
		s += fmt.Sprintf(" dst_cidrs=%v", r.DstCIDRs)
	}
	if len(r.DstDomains) > 0 {
		s += fmt.Sprintf(" dst_domains=%v", r.DstDomains)
	}
	if r.SkipBaseline {
		s += " skip_baseline"
	}
	if r.ExpiresAt != nil {
		s += " until " + r.ExpiresAt.UTC().Format(time.RFC3339)
	} else {
		s += " (permanent)"
	}
	return s
}

func (s *Service) exemptionProtected(ctx context.Context, tx store.PolicyTx, networkID, scopeType, scopeID string, mustExist bool) (bool, string, error) {
	var host *store.HostRecord
	if scopeType == suppression.ScopeHost {
		h, err := tx.GetHost(ctx, networkID, scopeID)
		switch {
		case err == nil:
			host = h
		case errors.Is(err, store.ErrNotFound) && mustExist:
			return false, "", fmt.Errorf("%w: host %s", store.ErrNotFound, scopeID)
		case !errors.Is(err, store.ErrNotFound):
			return false, "", err
		}
	}
	roleHosts, err := roleScopeHosts(ctx, tx, networkID, scopeType)
	if err != nil {
		return false, "", err
	}
	prot, subject := suppression.ProtectedScope(scopeType, scopeID, host, roleHosts)
	return prot, subject, nil
}

// CreateFlowExemption validates and persists a DB flow exemption (policy_admin,
// protected-scope confirmation, audit, idempotency). Never bumps
// state_version or publishes a revision.
func (s *Service) CreateFlowExemption(ctx context.Context, p *authz.Principal, req TriageRequest) (*TriageResult, error) {
	req.Operation = OpCreateFlowExemption
	req.ExemptionID, req.Settings, req.AlertFilter, req.AlertFilterID = "", nil, nil, ""
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	if err := authorizeDynamic(p, req.NetworkID); err != nil {
		return nil, err
	}
	if req.Exemption == nil {
		return nil, invalidf("exemption is required")
	}
	if err := validateTriageMeta(req, true); err != nil {
		return nil, err
	}
	sp := *req.Exemption
	if err := dyntriage.NormalizeExemption(&sp, req.NetworkID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	skip := sp.ShouldSkipBaseline()
	sp.SkipBaseline = &skip
	req.Exemption = &sp
	return s.runTriageTx(ctx, p, req, func(tx store.PolicyTx, sv int64, now time.Time) (*TriageResult, error) {
		rec := store.FlowExemptionRecord{
			ID: store.NewID(), NetworkID: req.NetworkID, ScopeType: sp.ScopeType, ScopeID: sp.ScopeID, Proto: sp.Proto,
			SrcPorts: sp.SrcPorts, DstPorts: sp.DstPorts, SrcPortRanges: sp.SrcPortRanges, DstPortRanges: sp.DstPortRanges,
			DstCIDRs: sp.DstCIDRs, DstDomains: sp.DstDomains, SkipBaseline: skip, Reason: strings.TrimSpace(req.Reason), CreatedBy: principalRef(p), CreatedAt: now,
		}
		if sp.TTLSec > 0 {
			exp := now.Add(time.Duration(sp.TTLSec) * time.Second)
			rec.ExpiresAt = &exp
		}
		summary := "create " + exemptionSummary(rec)
		prot, subject, err := s.exemptionProtected(ctx, tx, req.NetworkID, sp.ScopeType, sp.ScopeID, true)
		if err != nil {
			return nil, err
		}
		if prot {
			if err := s.confirmTriage(ctx, tx, p, req, sv, subject, summary, now); err != nil {
				return nil, err
			}
		}
		if err := tx.InsertFlowExemption(ctx, rec); err != nil {
			return nil, err
		}
		res := &TriageResult{NetworkID: req.NetworkID, Operation: req.Operation, FlowExemption: &rec, Summary: summary, CommittedAt: now, Note: DynamicTriageNote}
		return res, s.finishTriage(ctx, tx, p, req, res, "flow_exemption:"+rec.ID, nil, rec, now)
	})
}

// RevokeFlowExemption revokes an active exemption (same RBAC and confirmation).
func (s *Service) RevokeFlowExemption(ctx context.Context, p *authz.Principal, req TriageRequest) (*TriageResult, error) {
	req.Operation = OpRevokeFlowExemption
	req.Exemption, req.Settings, req.AlertFilter, req.AlertFilterID = nil, nil, nil, ""
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	req.ExemptionID = strings.TrimSpace(req.ExemptionID)
	if err := authorizeDynamic(p, req.NetworkID); err != nil {
		return nil, err
	}
	if req.ExemptionID == "" {
		return nil, invalidf("exemption_id is required")
	}
	if err := validateTriageMeta(req, false); err != nil {
		return nil, err
	}
	return s.runTriageTx(ctx, p, req, func(tx store.PolicyTx, sv int64, now time.Time) (*TriageResult, error) {
		old, err := tx.GetFlowExemption(ctx, req.NetworkID, req.ExemptionID)
		if err != nil {
			return nil, err
		}
		if old.RevokedAt != nil {
			return nil, fmt.Errorf("%w: flow exemption %s already revoked", store.ErrNotFound, old.ID)
		}
		summary := "revoke " + exemptionSummary(*old)
		prot, subject, err := s.exemptionProtected(ctx, tx, req.NetworkID, old.ScopeType, old.ScopeID, false)
		if err != nil {
			return nil, err
		}
		if prot {
			if err := s.confirmTriage(ctx, tx, p, req, sv, subject, summary, now); err != nil {
				return nil, err
			}
		}
		if err := tx.RevokeFlowExemption(ctx, req.NetworkID, old.ID, principalRef(p), now); err != nil {
			return nil, err
		}
		next := *old
		next.RevokedAt, next.RevokedBy = &now, principalRef(p)
		res := &TriageResult{NetworkID: req.NetworkID, Operation: req.Operation, FlowExemption: &next, Summary: summary, CommittedAt: now, Note: DynamicTriageNote}
		return res, s.finishTriage(ctx, tx, p, req, res, "flow_exemption:"+old.ID, old,
			map[string]any{"revoked_at": now, "revoked_by": principalRef(p)}, now)
	})
}

// ReapExpiredFlowExemptions transitions elapsed exemptions to revoked
// ("expiry-reaper") with one audit entry per network. No-op when none elapsed;
// never publishes a policy revision.
func (s *Service) ReapExpiredFlowExemptions(ctx context.Context) (int, error) {
	now := s.now()
	n := 0
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		n = 0
		expired, err := tx.ExpireFlowExemptions(ctx, now)
		if err != nil || len(expired) == 0 {
			return err
		}
		byNet := map[string][]store.FlowExemptionRecord{}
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
			newJSON, _ := json.Marshal(map[string]any{"expired_flow_exemption_ids": ids})
			if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{
				NetworkID: nid, Revision: revNo, ActorType: "system", ActorID: "expiry-reaper", Action: "expire_flow_exemptions",
				TargetRef: "flow_exemptions:" + strings.Join(ids, ","), OldValueJSON: string(oldJSON), NewValueJSON: string(newJSON),
				Reason: "flow exemption TTL elapsed", CreatedAt: now,
			}); err != nil {
				return err
			}
		}
		n = len(expired)
		return nil
	})
	return n, err
}

// ---------------------------------------------------------------- triage settings

// UpdateTriageSettings replaces a network's DB triage overrides (an empty
// document reverts every field to the YAML default). policy_admin, audited,
// idempotent; never touches egress policy.
func (s *Service) UpdateTriageSettings(ctx context.Context, p *authz.Principal, req TriageRequest) (*TriageResult, error) {
	req.Operation = OpUpdateTriageSettings
	req.Exemption, req.ExemptionID, req.AlertFilter, req.AlertFilterID = nil, "", nil, ""
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	if err := authorizeDynamic(p, req.NetworkID); err != nil {
		return nil, err
	}
	if err := validateTriageMeta(req, true); err != nil {
		return nil, err
	}
	if req.Settings == nil {
		return nil, invalidf("settings is required")
	}
	ov := *req.Settings
	if err := dyntriage.NormalizeOverrides(&ov); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	req.Settings = &ov
	return s.runTriageTx(ctx, p, req, func(tx store.PolicyTx, _ int64, now time.Time) (*TriageResult, error) {
		var oldView any
		old, err := tx.GetNetworkTriageSettings(ctx, req.NetworkID)
		switch {
		case err == nil:
			if prev, perr := dyntriage.ParseOverrides(old.SettingsJSON); perr == nil {
				oldView = prev
			} else {
				oldView = map[string]any{"settings_json": old.SettingsJSON}
			}
		case errors.Is(err, store.ErrNotFound):
			old = nil
		default:
			return nil, err
		}
		b, _ := json.Marshal(ov)
		rec := store.NetworkTriageSettingsRecord{NetworkID: req.NetworkID, SettingsJSON: string(b), UpdatedAt: now, UpdatedBy: principalRef(p)}
		if err := tx.PutNetworkTriageSettings(ctx, rec); err != nil {
			return nil, err
		}
		view, err := BuildTriageSettingsView(req.NetworkID, &rec, s.triage)
		if err != nil {
			return nil, err
		}
		res := &TriageResult{NetworkID: req.NetworkID, Operation: req.Operation, TriageSettings: view,
			Summary: "update triage settings " + string(b), CommittedAt: now, Note: DynamicTriageNote}
		return res, s.finishTriage(ctx, tx, p, req, res, "network_triage_settings:"+req.NetworkID, oldView, ov, now)
	})
}

// ---------------------------------------------------------------- agent alert filters

func alertFilterSummary(r store.AgentAlertFilterRecord) string {
	var parts []string
	if r.SID > 0 {
		parts = append(parts, fmt.Sprintf("sid=%d", r.SID))
	}
	if r.SignatureExact != "" {
		parts = append(parts, "signature="+r.SignatureExact)
	}
	if r.DomainExact != "" {
		parts = append(parts, "domain="+r.DomainExact)
	}
	if r.DomainSuffix != "" {
		parts = append(parts, "domain_suffix="+r.DomainSuffix)
	}
	if len(r.SrcCIDRs) > 0 {
		parts = append(parts, "src="+strings.Join(r.SrcCIDRs, ","))
	} else {
		parts = append(parts, "src=any")
	}
	if len(r.DstPorts) > 0 {
		parts = append(parts, fmt.Sprintf("dst_ports=%v", r.DstPorts))
	}
	if r.L4Proto != "" {
		parts = append(parts, "proto="+r.L4Proto)
	}
	return fmt.Sprintf("agent alert filter %s %s", r.Action, strings.Join(parts, " "))
}

// CreateAgentAlertFilter persists a network-wide L2 alert filter pulled by the
// network's agents. Broad filters (no src_cidrs or wider than /24 v4, /64 v6)
// require two-step confirmation.
func (s *Service) CreateAgentAlertFilter(ctx context.Context, p *authz.Principal, req TriageRequest) (*TriageResult, error) {
	req.Operation = OpCreateAgentAlertFilter
	req.Exemption, req.ExemptionID, req.Settings, req.AlertFilterID = nil, "", nil, ""
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	if err := authorizeDynamic(p, req.NetworkID); err != nil {
		return nil, err
	}
	if req.AlertFilter == nil {
		return nil, invalidf("alert_filter is required")
	}
	if err := validateTriageMeta(req, true); err != nil {
		return nil, err
	}
	sp := *req.AlertFilter
	if err := dyntriage.NormalizeAlertFilter(&sp, strings.TrimSpace(req.Reason)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	req.AlertFilter = &sp
	return s.runTriageTx(ctx, p, req, func(tx store.PolicyTx, sv int64, now time.Time) (*TriageResult, error) {
		rec := store.AgentAlertFilterRecord{
			ID: store.NewID(), NetworkID: req.NetworkID, Name: sp.Name, Action: sp.Action, SID: sp.SID, SignatureExact: sp.SignatureExact,
			DomainExact: sp.DomainExact, DomainSuffix: sp.DomainSuffix, SrcCIDRs: nonNilStrings(sp.SrcCIDRs), DstPorts: nonNilInts(sp.DstPorts),
			L4Proto: sp.L4Proto, WindowSec: sp.WindowSec, Reason: strings.TrimSpace(req.Reason), CreatedBy: principalRef(p), CreatedAt: now,
		}
		summary := "create " + alertFilterSummary(rec)
		if dyntriage.IsBroadAlertFilter(rec.SrcCIDRs) {
			if err := s.confirmTriage(ctx, tx, p, req, sv, "network:"+req.NetworkID, summary, now); err != nil {
				return nil, err
			}
		}
		if err := tx.InsertAgentAlertFilter(ctx, rec); err != nil {
			return nil, err
		}
		res := &TriageResult{NetworkID: req.NetworkID, Operation: req.Operation, AlertFilter: &rec, Summary: summary, CommittedAt: now, Note: DynamicTriageNote}
		return res, s.finishTriage(ctx, tx, p, req, res, "agent_alert_filter:"+rec.ID, nil, rec, now)
	})
}

// RevokeAgentAlertFilter revokes an active filter (same RBAC and confirmation).
func (s *Service) RevokeAgentAlertFilter(ctx context.Context, p *authz.Principal, req TriageRequest) (*TriageResult, error) {
	req.Operation = OpRevokeAgentAlertFilter
	req.Exemption, req.ExemptionID, req.Settings, req.AlertFilter = nil, "", nil, nil
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	req.AlertFilterID = strings.TrimSpace(req.AlertFilterID)
	if err := authorizeDynamic(p, req.NetworkID); err != nil {
		return nil, err
	}
	if req.AlertFilterID == "" {
		return nil, invalidf("alert_filter_id is required")
	}
	if err := validateTriageMeta(req, false); err != nil {
		return nil, err
	}
	return s.runTriageTx(ctx, p, req, func(tx store.PolicyTx, sv int64, now time.Time) (*TriageResult, error) {
		old, err := tx.GetAgentAlertFilter(ctx, req.NetworkID, req.AlertFilterID)
		if err != nil {
			return nil, err
		}
		if old.RevokedAt != nil {
			return nil, fmt.Errorf("%w: agent alert filter %s already revoked", store.ErrNotFound, old.ID)
		}
		summary := "revoke " + alertFilterSummary(*old)
		if dyntriage.IsBroadAlertFilter(old.SrcCIDRs) {
			if err := s.confirmTriage(ctx, tx, p, req, sv, "network:"+req.NetworkID, summary, now); err != nil {
				return nil, err
			}
		}
		if err := tx.RevokeAgentAlertFilter(ctx, req.NetworkID, old.ID, principalRef(p), now); err != nil {
			return nil, err
		}
		next := *old
		next.RevokedAt, next.RevokedBy = &now, principalRef(p)
		res := &TriageResult{NetworkID: req.NetworkID, Operation: req.Operation, AlertFilter: &next, Summary: summary, CommittedAt: now, Note: DynamicTriageNote}
		return res, s.finishTriage(ctx, tx, p, req, res, "agent_alert_filter:"+old.ID, old,
			map[string]any{"revoked_at": now, "revoked_by": principalRef(p)}, now)
	})
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nonNilInts(v []int) []int {
	if v == nil {
		return []int{}
	}
	return v
}

// GetTriageSettings returns the network's resolved triage settings (read path).
func (s *Service) GetTriageSettings(ctx context.Context, networkID string) (*TriageSettingsView, error) {
	return LoadTriageSettingsView(ctx, s.store, networkID, s.triage)
}

// LoadTriageSettingsView reads the network's DB overrides (if any) and merges
// them over the YAML defaults.
func LoadTriageSettingsView(ctx context.Context, st store.Store, networkID string, yaml config.TriageConfig) (*TriageSettingsView, error) {
	rec, err := st.GetNetworkTriageSettings(ctx, networkID)
	if errors.Is(err, store.ErrNotFound) {
		rec, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	return BuildTriageSettingsView(networkID, rec, yaml)
}
