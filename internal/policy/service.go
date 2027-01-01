package policy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

// DesiredOnlyNote labels every Phase 2 policy result.
const DesiredOnlyNote = "Desired policy (enforcement activates in Phase 3)"

// Service executes audited, idempotent, CAS-guarded policy mutations.
type Service struct {
	store  store.Store
	signer *Signer
	cfg    config.PolicyConfig
	now    func() time.Time
	// triage holds the static YAML triage defaults used to render the
	// effective per-network triage settings (see SetTriageDefaults).
	triage config.TriageConfig
}

func NewService(st store.Store, signer *Signer, cfg config.PolicyConfig) *Service {
	return &Service{store: st, signer: signer, cfg: cfg.WithDefaults(), now: func() time.Time { return time.Now().UTC() }}
}

// SetClock overrides the service clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func (s *Service) Signer() *Signer { return s.signer }

// PreviewResult is the dry-run impact of a mutation.
type PreviewResult struct {
	NetworkID            string       `json:"network_id"`
	Operation            string       `json:"operation"`
	OperationDigest      string       `json:"operation_digest"`
	StateVersion         int64        `json:"state_version"`
	PolicyChanged        bool         `json:"policy_changed"`
	AffectedHosts        []HostImpact `json:"affected_hosts"`
	ProtectedHosts       []string     `json:"protected_hosts"`
	RequiresConfirmation bool         `json:"requires_confirmation"`
	ConfirmationToken    string       `json:"confirmation_token,omitempty"`
	ConfirmationExpires  *time.Time   `json:"confirmation_expires_at,omitempty"`
	Summary              string       `json:"summary"`
	Note                 string       `json:"note"`
	// MovedRules counts active host-scoped rules a merge_host re-scopes onto
	// the target host (disclosed before the operator confirms).
	MovedRules int `json:"moved_rules,omitempty"`
	// SelectionDigest is set for bulk dismiss confirmations: the canonical
	// digest of the exact selected review tuples, to echo back as
	// expected_selection_digest.
	SelectionDigest string `json:"selection_digest,omitempty"`
	// DeleteImpact is set for delete_host: the exact rows the deletion
	// removes (disclosed before the operator confirms).
	DeleteImpact *store.HostDeleteImpact `json:"delete_impact,omitempty"`
}

// Result is the committed outcome of a mutation (cached for idempotent replay).
type Result struct {
	NetworkID      string                 `json:"network_id"`
	Operation      string                 `json:"operation"`
	Replayed       bool                   `json:"replayed"`
	PolicyChanged  bool                   `json:"policy_changed"`
	StateVersion   int64                  `json:"state_version"`
	Revision       int64                  `json:"revision"`
	RevisionSHA256 string                 `json:"revision_sha256,omitempty"`
	RuleID         string                 `json:"rule_id,omitempty"`
	RevokedRuleIDs []string               `json:"revoked_rule_ids,omitempty"`
	ReviewID       string                 `json:"review_id,omitempty"`
	ReviewStatus   string                 `json:"review_status,omitempty"`
	HostID         string                 `json:"host_id,omitempty"`
	Merge          *store.MergeHostStats  `json:"merge,omitempty"`
	MovedRules     int                    `json:"moved_rules,omitempty"`
	Delete         *store.DeleteHostStats `json:"delete,omitempty"`
	AuditID        string                 `json:"audit_id"`
	Summary        string                 `json:"summary"`
	CommittedAt    time.Time              `json:"committed_at"`
	Note           string                 `json:"note"`
}

// RequiredCapabilities returns the capability alternatives (any-of) for req.
func RequiredCapabilities(req Request) [][]authz.Capability {
	switch req.Operation {
	case OpUpsertRule:
		if req.Rule != nil && strings.EqualFold(strings.TrimSpace(req.Rule.Action), "override_allow") {
			return [][]authz.Capability{{authz.CapPolicyAdmin, authz.CapOverrideDeny}}
		}
		return [][]authz.Capability{{authz.CapPolicyAdmin}}
	case OpGrantTemp:
		return [][]authz.Capability{{authz.CapGrantTemp}, {authz.CapPolicyAdmin}}
	case OpRevokeRule:
		return [][]authz.Capability{{authz.CapPolicyAdmin}}
	case OpSetHostMode, OpMergeHost, OpUpdateHost, OpCreateHost, OpSetHostBindings, OpDeleteHost:
		return [][]authz.Capability{{authz.CapModeAdmin}}
	case OpResolveReview:
		action := ""
		if req.Review != nil {
			action = req.Review.Action
		}
		switch action {
		case ResolveApprove, ResolveDeny:
			return [][]authz.Capability{{authz.CapPolicyAdmin}}
		default:
			return [][]authz.Capability{{authz.CapGrantTemp}, {authz.CapPolicyAdmin}}
		}
	}
	return [][]authz.Capability{{authz.CapPolicyAdmin}}
}

// Authorize checks network scope and the operation's capability requirement.
func Authorize(p *authz.Principal, req Request) error {
	if p == nil || p.Revoked {
		return authz.ErrUnauthenticated
	}
	if !p.CanAccessNetwork(req.NetworkID) {
		return fmt.Errorf("%w: network %q outside token scope", authz.ErrForbidden, req.NetworkID)
	}
	if hasAnyCaps(p, RequiredCapabilities(req)) {
		return nil
	}
	return fmt.Errorf("%w: operation %s requires capability %s", authz.ErrForbidden, req.Operation, describeCaps(RequiredCapabilities(req)))
}

// hasAnyCaps reports whether p holds every capability of at least one alternative.
func hasAnyCaps(p *authz.Principal, alts [][]authz.Capability) bool {
	for _, alt := range alts {
		ok := true
		for _, c := range alt {
			if !p.HasCapability(c) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func describeCaps(alts [][]authz.Capability) string {
	parts := make([]string, 0, len(alts))
	for _, alt := range alts {
		names := make([]string, 0, len(alt))
		for _, c := range alt {
			names = append(names, string(c))
		}
		parts = append(parts, strings.Join(names, "+"))
	}
	return strings.Join(parts, " or ")
}

// ---------------------------------------------------------------- planning

type plan struct {
	req        Request
	before     state
	after      state
	insert     []store.PolicyRuleRecord
	revoke     []string
	hostChange *store.HostRecord
	profile    *store.HostRecord
	create     *store.HostRecord
	bindings   *bindingPlan
	merge      *HostMergeSpec
	movedRules int
	// extraCaps lists additional capability requirements (each an any-of set)
	// derived from the locked state, e.g. the rules a merge re-scopes.
	extraCaps [][][]authz.Capability
	// forceProtected always requires two-step confirmation for these hosts
	// even when the policy diff leaves them unaffected.
	forceProtected []string
	// alwaysConfirm requires two-step confirmation regardless of the
	// protected-host impact (destructive operations such as delete_host).
	alwaysConfirm bool
	// expectStateVersion, when set, must equal the locked state_version.
	expectStateVersion *int64
	deleteHost         string
	deleteImpact       *store.HostDeleteImpact
	// nullNewValue records the audit new_value as JSON null (deletions).
	nullNewValue bool
	review       *store.ReviewItemRecord
	reviewTo     string
	resultRule   string
	probe        *probeTarget
	hostScoped   string
	auditAct     string
	targetRef    string
	oldValue     any
	newValue     any
	summary      string
}

func (s *Service) loadState(ctx context.Context, tx store.PolicyTx, networkID string, now time.Time) (state, error) {
	hosts, err := tx.ListHosts(ctx, networkID)
	if err != nil {
		return state{}, err
	}
	rules, err := tx.ListActiveRules(ctx, networkID, now)
	if err != nil {
		return state{}, err
	}
	return state{hosts: hosts, rules: rules}, nil
}

func (s *Service) newRuleRecord(req Request, rs RuleSpec, kind string, p *authz.Principal, now time.Time) store.PolicyRuleRecord {
	r := store.PolicyRuleRecord{
		ID: store.NewID(), NetworkID: req.NetworkID, ScopeType: rs.ScopeType, ScopeID: rs.ScopeID, Action: rs.Action,
		MatchType: rs.MatchType, Pattern: rs.Pattern, L4Proto: rs.L4Proto, DstPort: rs.DstPort,
		CreatedBy: principalRef(p), Reason: strings.TrimSpace(req.Reason), Enabled: true, CreatedAt: now, Kind: kind,
	}
	if rs.TTLSec > 0 {
		exp := now.Add(time.Duration(rs.TTLSec) * time.Second)
		r.ExpiresAt = &exp
	}
	return r
}

func principalRef(p *authz.Principal) string {
	if p == nil {
		return "system"
	}
	return p.TokenID + ":" + p.Name
}

func sameRuleShape(a store.PolicyRuleRecord, rs RuleSpec) bool {
	return a.ScopeType == rs.ScopeType && a.ScopeID == rs.ScopeID && a.Action == rs.Action && a.MatchType == rs.MatchType &&
		a.Pattern == rs.Pattern && a.L4Proto == rs.L4Proto && a.DstPort == rs.DstPort
}

// buildPlan validates req against the locked state and computes before/after.
func (s *Service) buildPlan(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req Request, now time.Time) (*plan, error) {
	before, err := s.loadState(ctx, tx, req.NetworkID, now)
	if err != nil {
		return nil, err
	}
	pl := &plan{req: req, before: before, after: before.clone()}

	switch req.Operation {
	case OpUpsertRule:
		if req.Rule == nil {
			return nil, invalidf("rule is required")
		}
		rs := *req.Rule
		if err := normalizeRuleSpec(&rs); err != nil {
			return nil, err
		}
		if rs.TTLSec > 365*24*3600 {
			return nil, invalidf("ttl_sec exceeds one year")
		}
		if rs.ScopeType == "host" {
			if _, ok := before.host(rs.ScopeID); !ok {
				return nil, fmt.Errorf("%w: host %s", store.ErrNotFound, rs.ScopeID)
			}
			pl.hostScoped = rs.ScopeID
		}
		if rs.ID != "" {
			old, err := tx.GetRule(ctx, req.NetworkID, rs.ID)
			if err != nil {
				return nil, err
			}
			if old.RevokedAt != nil {
				return nil, fmt.Errorf("%w: rule %s already revoked", store.ErrNotFound, rs.ID)
			}
			pl.revoke = append(pl.revoke, old.ID)
			pl.after = pl.after.withoutRule(old.ID)
			pl.oldValue = old
		} else if rs.TTLSec == 0 {
			for _, r := range before.rules {
				if r.Kind != "temp_grant" && r.ExpiresAt == nil && sameRuleShape(r, rs) {
					pl.resultRule = r.ID
					pl.auditAct, pl.targetRef = "upsert_rule:noop", "rule:"+r.ID
					pl.newValue = r
					pl.summary = "identical active rule already exists; no change"
					return pl, nil
				}
			}
		}
		rec := s.newRuleRecord(req, rs, "permanent", p, now)
		pl.insert = append(pl.insert, rec)
		pl.after.rules = append(pl.after.rules, rec)
		pl.resultRule = rec.ID
		pl.probe = probeForRule(rec)
		pl.auditAct, pl.targetRef, pl.newValue = OpUpsertRule, "rule:"+rec.ID, rec
		pl.summary = fmt.Sprintf("%s %s %s (%s/%d) scope=%s:%s", rec.Action, rec.MatchType, rec.Pattern, rec.L4Proto, rec.DstPort, rec.ScopeType, rec.ScopeID)

	case OpGrantTemp:
		if req.Rule == nil {
			return nil, invalidf("rule is required")
		}
		rec, revoke, err := s.planTempGrant(ctx, tx, p, req, *req.Rule, before, now)
		if err != nil {
			return nil, err
		}
		pl.insert = append(pl.insert, rec)
		for _, id := range revoke {
			pl.revoke = append(pl.revoke, id)
			pl.after = pl.after.withoutRule(id)
		}
		pl.after.rules = append(pl.after.rules, rec)
		pl.resultRule, pl.hostScoped, pl.probe = rec.ID, rec.ScopeID, probeForRule(rec)
		pl.auditAct, pl.targetRef, pl.newValue = OpGrantTemp, "rule:"+rec.ID, rec
		pl.summary = fmt.Sprintf("temporary allow %s %s/%d on host %s until %s", rec.Pattern, rec.L4Proto, rec.DstPort, rec.ScopeID, rec.ExpiresAt.Format(time.RFC3339))

	case OpRevokeRule:
		if strings.TrimSpace(req.RuleID) == "" {
			return nil, invalidf("rule_id is required")
		}
		old, err := tx.GetRule(ctx, req.NetworkID, req.RuleID)
		if err != nil {
			return nil, err
		}
		if old.RevokedAt != nil {
			return nil, fmt.Errorf("%w: rule %s already revoked", store.ErrNotFound, req.RuleID)
		}
		pl.revoke = append(pl.revoke, old.ID)
		pl.after = pl.after.withoutRule(old.ID)
		pl.probe = probeForRule(*old)
		if old.ScopeType == "host" {
			pl.hostScoped = old.ScopeID
		}
		pl.auditAct, pl.targetRef, pl.oldValue = OpRevokeRule, "rule:"+old.ID, old
		pl.summary = fmt.Sprintf("revoke %s %s %s", old.Action, old.MatchType, old.Pattern)

	case OpSetHostMode:
		hs := req.Host
		if hs == nil || strings.TrimSpace(hs.HostID) == "" {
			return nil, invalidf("host.host_id is required")
		}
		cur, ok := before.host(hs.HostID)
		if !ok {
			return nil, fmt.Errorf("%w: host %s", store.ErrNotFound, hs.HostID)
		}
		next := cur
		if hs.Mode != "" {
			if !validModes[hs.Mode] {
				return nil, invalidf("mode must be observe, warn, or enforce_whitelist")
			}
			next.Mode = hs.Mode
		}
		if hs.Protected != nil {
			next.Protected = *hs.Protected
		}
		if hs.AgentAutonomy != "" {
			if !validAutonomy[hs.AgentAutonomy] {
				return nil, invalidf("agent_autonomy must be none, suggest_only, or auto_low_risk")
			}
			next.AgentAutonomy = hs.AgentAutonomy
		}
		if hs.L7Inspect != nil {
			if !validL7Inspect[*hs.L7Inspect] {
				return nil, invalidf("l7_inspect must be empty (inherit gateway default), none, or tls_sni")
			}
			next.L7Inspect = *hs.L7Inspect
		}
		next.UpdatedAt = now
		pl.hostChange = &next
		pl.after = pl.after.withHost(next)
		pl.hostScoped = cur.ID
		pl.auditAct, pl.targetRef = OpSetHostMode, "host:"+cur.ID
		pl.oldValue = map[string]any{"mode": cur.Mode, "protected": cur.Protected, "agent_autonomy": cur.AgentAutonomy, "l7_inspect": cur.L7Inspect}
		pl.newValue = map[string]any{"mode": next.Mode, "protected": next.Protected, "agent_autonomy": next.AgentAutonomy, "l7_inspect": next.L7Inspect}
		pl.summary = fmt.Sprintf("host %s mode %s->%s protected %t->%t", cur.ID, cur.Mode, next.Mode, cur.Protected, next.Protected)
		if cur.L7Inspect != next.L7Inspect {
			pl.summary += fmt.Sprintf(" l7_inspect %q->%q", cur.L7Inspect, next.L7Inspect)
		}

	case OpResolveReview:
		if err := s.planReview(ctx, tx, p, req, pl, now); err != nil {
			return nil, err
		}

	case OpMergeHost:
		if err := s.planMergeHost(ctx, tx, req, pl, now); err != nil {
			return nil, err
		}

	case OpUpdateHost:
		if err := planUpdateHost(req, pl, now); err != nil {
			return nil, err
		}

	case OpCreateHost:
		if err := planCreateHost(ctx, tx, req, pl, now); err != nil {
			return nil, err
		}

	case OpSetHostBindings:
		if err := planSetHostBindings(ctx, tx, req, pl); err != nil {
			return nil, err
		}

	case OpDeleteHost:
		if err := planDeleteHost(ctx, tx, req, pl, now); err != nil {
			return nil, err
		}

	default:
		return nil, invalidf("unknown operation %q", req.Operation)
	}
	return pl, nil
}

func (s *Service) planTempGrant(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req Request, rs RuleSpec, before state, now time.Time) (store.PolicyRuleRecord, []string, error) {
	rs.ScopeType = "host"
	rs.Action = "allow"
	rs.MatchType = "exact_domain"
	if rs.ID != "" {
		return store.PolicyRuleRecord{}, nil, invalidf("grant_temp cannot replace an existing rule id")
	}
	if p := config.NormalizeL4Proto(rs.L4Proto); p != "tcp" && p != "udp" {
		return store.PolicyRuleRecord{}, nil, invalidf("grant_temp requires explicit l4_proto tcp or udp")
	}
	if rs.DstPort < 1 || rs.DstPort > 65535 {
		return store.PolicyRuleRecord{}, nil, invalidf("grant_temp requires an explicit dst_port")
	}
	if strings.HasPrefix(strings.TrimSpace(rs.Pattern), "*") || strings.HasPrefix(strings.TrimSpace(rs.Pattern), ".") {
		return store.PolicyRuleRecord{}, nil, invalidf("grant_temp only accepts exact domains")
	}
	if err := normalizeRuleSpec(&rs); err != nil {
		return store.PolicyRuleRecord{}, nil, err
	}
	if rs.TTLSec <= 0 {
		return store.PolicyRuleRecord{}, nil, invalidf("grant_temp requires ttl_sec > 0")
	}
	if rs.TTLSec > s.cfg.MaxTempTTLSec {
		return store.PolicyRuleRecord{}, nil, invalidf("ttl_sec %d exceeds max_temp_ttl_sec %d", rs.TTLSec, s.cfg.MaxTempTTLSec)
	}
	host, ok := before.host(rs.ScopeID)
	if !ok {
		return store.PolicyRuleRecord{}, nil, fmt.Errorf("%w: host %s", store.ErrNotFound, rs.ScopeID)
	}
	if host.Protected {
		return store.PolicyRuleRecord{}, nil, ErrProtectedHost
	}
	// Mandatory denies (host / role / global) always outrank discretionary
	// allows; a temp grant that would overlap one is rejected outright.
	q := eval.Query{Host: HostContext(host), TargetType: "domain", Target: rs.Pattern, L4Proto: rs.L4Proto, DstPort: rs.DstPort, Now: now}
	if denies := eval.MatchingRules(q, ToEvalRules(before.rules), "deny"); len(denies) > 0 {
		return store.PolicyRuleRecord{}, nil, fmt.Errorf("%w (rule %s, scope %s)", ErrDenyShadow, denies[0].ID, denies[0].ScopeType)
	}
	window := time.Duration(s.cfg.MaxRenewalWindowSec) * time.Second
	prior, err := tx.ListTempGrantsForKey(ctx, req.NetworkID, host.ID, rs.Pattern, rs.L4Proto, rs.DstPort, now.Add(-window))
	if err != nil {
		return store.PolicyRuleRecord{}, nil, err
	}
	chainStart := now
	var supersede []string
	for _, r := range prior {
		if r.CreatedAt.Before(chainStart) {
			chainStart = r.CreatedAt
		}
		if r.IsActiveAt(now) {
			supersede = append(supersede, r.ID)
		}
	}
	expires := now.Add(time.Duration(rs.TTLSec) * time.Second)
	if expires.Sub(chainStart) > window {
		return store.PolicyRuleRecord{}, nil, fmt.Errorf("%w: chain started %s, cap %s", ErrRenewalCap, chainStart.Format(time.RFC3339), window)
	}
	rec := s.newRuleRecord(req, rs, "temp_grant", p, now)
	return rec, supersede, nil
}

func (s *Service) planReview(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req Request, pl *plan, now time.Time) error {
	rv := req.Review
	if rv == nil || strings.TrimSpace(rv.ReviewID) == "" {
		return invalidf("review.review_id is required")
	}
	if rv.ExpectedEvidenceDigest == "" && rv.ExpectedVersion <= 0 {
		return invalidf("review resolution requires expected_evidence_digest and/or expected_version")
	}
	item, err := tx.GetReview(ctx, req.NetworkID, rv.ReviewID)
	if err != nil {
		return err
	}
	if !store.IsActiveReviewStatus(item.Status) ||
		(rv.ExpectedEvidenceDigest != "" && rv.ExpectedEvidenceDigest != item.EvidenceDigest) ||
		(rv.ExpectedVersion > 0 && rv.ExpectedVersion != item.Version) {
		return store.ErrStaleReview
	}
	pl.review = item
	pl.hostScoped = item.HostID
	pl.targetRef = "review:" + item.ID
	pl.oldValue = map[string]any{"status": item.Status, "version": item.Version, "evidence_digest": item.EvidenceDigest}
	if item.Target == overflowTarget && rv.Action != ResolveDismiss {
		return invalidf("cardinality overflow items can only be dismissed")
	}
	spec := RuleSpec{ScopeType: "host", ScopeID: item.HostID, Pattern: item.Target, L4Proto: item.L4Proto, DstPort: item.DstPort}
	if item.TargetType == "domain" {
		spec.MatchType = "exact_domain"
	} else {
		spec.MatchType = "ip_cidr"
	}
	switch rv.Action {
	case ResolveApprove, ResolveDeny:
		spec.Action = "allow"
		pl.reviewTo = "approved"
		if rv.Action == ResolveDeny {
			spec.Action = "deny"
			pl.reviewTo = "denied"
		}
		if err := normalizeRuleSpec(&spec); err != nil {
			return err
		}
		reused := false
		for _, r := range pl.before.rules {
			if r.Kind != "temp_grant" && r.ExpiresAt == nil && sameRuleShape(r, spec) {
				pl.resultRule, reused = r.ID, true
				break
			}
		}
		if !reused {
			rec := s.newRuleRecord(req, spec, "permanent", p, now)
			rec.ReviewItemID = item.ID
			pl.insert = append(pl.insert, rec)
			pl.after.rules = append(pl.after.rules, rec)
			pl.resultRule = rec.ID
			pl.probe = probeForRule(rec)
		}
	case ResolveApproveTemp:
		if item.TargetType != "domain" {
			return invalidf("temporary grants only apply to exact domains (raw-IP targets require policy_admin approve)")
		}
		spec.TTLSec = rv.TTLSec
		rec, revoke, err := s.planTempGrant(ctx, tx, p, req, spec, pl.before, now)
		if err != nil {
			return err
		}
		rec.ReviewItemID = item.ID
		for _, id := range revoke {
			pl.revoke = append(pl.revoke, id)
			pl.after = pl.after.withoutRule(id)
		}
		pl.insert = append(pl.insert, rec)
		pl.after.rules = append(pl.after.rules, rec)
		pl.resultRule = rec.ID
		pl.probe = probeForRule(rec)
		pl.reviewTo = "approved"
	case ResolveDismiss:
		pl.reviewTo = "suppressed"
	default:
		return invalidf("review action must be approve, approve_temp, deny, or dismiss")
	}
	pl.auditAct = OpResolveReview + ":" + rv.Action
	pl.newValue = map[string]any{"status": pl.reviewTo, "action": rv.Action, "rule_id": pl.resultRule, "note": rv.Note}
	pl.summary = fmt.Sprintf("%s review %s (%s %s/%d on %s)", rv.Action, item.ID, item.Target, item.L4Proto, item.DstPort, item.HostID)
	return nil
}

// ---------------------------------------------------------------- preview / confirmation tokens

type confirmClaims struct {
	V             int      `json:"v"`
	Nonce         string   `json:"nonce"`
	Principal     string   `json:"principal"`
	NetworkID     string   `json:"network_id"`
	OpDigest      string   `json:"op_digest"`
	AffectedHosts []string `json:"affected_hosts"`
	StateVersion  int64    `json:"state_version"`
	ExpiresAt     int64    `json:"exp"`
	// SelectionDigest binds bulk confirmations to the exact selected rows.
	SelectionDigest string `json:"selection_digest,omitempty"`
}

func (s *Service) issueToken(c confirmClaims) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(s.signer.mac(b))
}

func (s *Service) parseToken(tok string) (*confirmClaims, error) {
	body, macPart, ok := strings.Cut(strings.TrimSpace(tok), ".")
	if !ok {
		return nil, ErrConfirmationInvalid
	}
	b, err1 := base64.RawURLEncoding.DecodeString(body)
	m, err2 := base64.RawURLEncoding.DecodeString(macPart)
	if err1 != nil || err2 != nil || !hmac.Equal(m, s.signer.mac(b)) {
		return nil, ErrConfirmationInvalid
	}
	var c confirmClaims
	if err := json.Unmarshal(b, &c); err != nil || c.V != 1 {
		return nil, ErrConfirmationInvalid
	}
	return &c, nil
}

func (s *Service) previewFromPlan(p *authz.Principal, req Request, pl *plan, sv int64, now time.Time) (*PreviewResult, error) {
	if pl.expectStateVersion != nil && *pl.expectStateVersion != sv {
		return nil, fmt.Errorf("%w: expected state_version %d, current %d", store.ErrStateConflict, *pl.expectStateVersion, sv)
	}
	bd, err := buildContent(pl.before.hosts, pl.before.rules, now).ContentDigest()
	if err != nil {
		return nil, err
	}
	ad, err := buildContent(pl.after.hosts, pl.after.rules, now).ContentDigest()
	if err != nil {
		return nil, err
	}
	imp := computeImpact(pl.before, pl.after, pl.probe, pl.hostScoped, now)
	for _, id := range pl.forceProtected {
		if !slices.Contains(imp.protectedHosts, id) {
			imp.protectedHosts = append(imp.protectedHosts, id)
		}
	}
	sort.Strings(imp.protectedHosts)
	pr := &PreviewResult{
		NetworkID:       req.NetworkID,
		Operation:       req.Operation,
		OperationDigest: req.Digest(),
		StateVersion:    sv,
		PolicyChanged:   bd != ad,
		AffectedHosts:   imp.affected,
		ProtectedHosts:  imp.protectedHosts,
		Summary:         pl.summary,
		Note:            DesiredOnlyNote,
		MovedRules:      pl.movedRules,
		DeleteImpact:    pl.deleteImpact,
	}
	if pr.AffectedHosts == nil {
		pr.AffectedHosts = []HostImpact{}
	}
	if pr.ProtectedHosts == nil {
		pr.ProtectedHosts = []string{}
	}
	if len(imp.protectedHosts) > 0 || pl.alwaysConfirm {
		pr.RequiresConfirmation = true
		nb := make([]byte, 16)
		_, _ = rand.Read(nb)
		exp := now.Add(time.Duration(s.cfg.ConfirmationTTLSec) * time.Second)
		pr.ConfirmationToken = s.issueToken(confirmClaims{
			V: 1, Nonce: hex.EncodeToString(nb), Principal: principalRef(p), NetworkID: req.NetworkID,
			OpDigest: pr.OperationDigest, AffectedHosts: imp.protectedHosts, StateVersion: sv, ExpiresAt: exp.Unix(),
		})
		pr.ConfirmationExpires = &exp
	}
	return pr, nil
}

// Preview computes the dry-run diff and, when protected hosts are affected,
// issues a short-lived single-use confirmation token. Requires `read`.
func (s *Service) Preview(ctx context.Context, p *authz.Principal, req Request) (*PreviewResult, error) {
	if err := authz.RequireNetwork(p, authz.CapRead, req.NetworkID); err != nil {
		return nil, err
	}
	now := s.now()
	var out *PreviewResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		pl, err := s.buildPlan(ctx, tx, p, req, now)
		if err != nil {
			return err
		}
		out, err = s.previewFromPlan(p, req, pl, sv, now)
		return err
	})
	return out, err
}

// ---------------------------------------------------------------- apply

// Apply executes req in one transaction: idempotency claim -> authorize ->
// before/after impact -> protected-host confirmation -> CAS state_version ->
// review CAS -> rule/host writes -> signed revision + outbox -> immutable audit.
func (s *Service) Apply(ctx context.Context, p *authz.Principal, req Request) (*Result, error) {
	if err := Authorize(p, req); err != nil {
		return nil, err
	}
	if len(req.IdempotencyKey) > 200 || len(req.Reason) > 1000 {
		return nil, invalidf("idempotency_key or reason too long")
	}
	digest := req.Digest()
	var out *Result
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		if req.IdempotencyKey != "" {
			prev, err := tx.GetIdempotency(ctx, principalRef(p), req.NetworkID, req.Operation, req.IdempotencyKey)
			if err == nil {
				if prev.RequestDigest != digest {
					return store.ErrIdempotencyConflict
				}
				var cached Result
				if err := json.Unmarshal([]byte(prev.ResponseJSON), &cached); err != nil {
					return err
				}
				cached.Replayed = true
				out = &cached
				return nil
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}

		pl, err := s.buildPlan(ctx, tx, p, req, now)
		if err != nil {
			return err
		}
		for _, alts := range pl.extraCaps {
			if !hasAnyCaps(p, alts) {
				return fmt.Errorf("%w: operation %s requires capability %s", authz.ErrForbidden, req.Operation, describeCaps(alts))
			}
		}
		pv, err := s.previewFromPlan(p, req, pl, sv, now)
		if err != nil {
			return err
		}
		if pv.RequiresConfirmation {
			if strings.TrimSpace(req.ConfirmationToken) == "" {
				return &ConfirmationRequiredError{Preview: pv}
			}
			c, err := s.parseToken(req.ConfirmationToken)
			if err != nil {
				return err
			}
			if c.Principal != principalRef(p) || c.NetworkID != req.NetworkID || c.OpDigest != digest ||
				c.StateVersion != sv || now.Unix() >= c.ExpiresAt || !sameStrings(c.AffectedHosts, pv.ProtectedHosts) {
				return ErrConfirmationInvalid
			}
			if err := tx.ConsumeNonce(ctx, c.Nonce, principalRef(p), req.NetworkID, time.Unix(c.ExpiresAt, 0).UTC(), now); err != nil {
				return err
			}
		}

		res := &Result{NetworkID: req.NetworkID, Operation: req.Operation, StateVersion: sv, RuleID: pl.resultRule, Summary: pl.summary, CommittedAt: now, Note: DesiredOnlyNote, MovedRules: pl.movedRules}

		if pl.review != nil {
			rv := req.Review
			if err := tx.ResolveReview(ctx, req.NetworkID, pl.review.ID, rv.ExpectedVersion, rv.ExpectedEvidenceDigest,
				pl.reviewTo, rv.Action, strings.TrimSpace(rv.Note), principalRef(p), now); err != nil {
				return err
			}
			res.ReviewID, res.ReviewStatus = pl.review.ID, pl.reviewTo
		}
		for _, id := range pl.revoke {
			if err := tx.RevokeRule(ctx, req.NetworkID, id, now); err != nil {
				return err
			}
		}
		res.RevokedRuleIDs = pl.revoke
		for _, r := range pl.insert {
			if err := tx.InsertRule(ctx, r); err != nil {
				return err
			}
		}
		if h := pl.hostChange; h != nil {
			if err := tx.SetHostPosture(ctx, req.NetworkID, h.ID, h.Mode, h.Protected, h.AgentAutonomy, h.L7Inspect, now); err != nil {
				return err
			}
		}
		if h := pl.profile; h != nil {
			if err := tx.SetHostProfile(ctx, req.NetworkID, h.ID, h.DisplayName, h.Role, h.Notes, h.Protected, principalRef(p), now); err != nil {
				return err
			}
			res.HostID = h.ID
		}
		if h := pl.create; h != nil {
			if err := tx.CreateHost(ctx, *h, principalRef(p)); err != nil {
				return err
			}
			res.HostID = h.ID
		}
		if b := pl.bindings; b != nil {
			if err := applyBindings(ctx, tx, req.NetworkID, b, principalRef(p), now); err != nil {
				return err
			}
			res.HostID = b.hostID
		}
		if m := pl.merge; m != nil {
			stats, err := tx.MergeHost(ctx, req.NetworkID, m.SourceHostID, m.TargetHostID, now)
			if err != nil {
				return err
			}
			res.HostID, res.Merge = m.TargetHostID, &stats
			pl.newValue = map[string]any{"target_host_id": m.TargetHostID, "source_host_id": m.SourceHostID, "stats": stats}
		}
		if id := pl.deleteHost; id != "" {
			stats, err := tx.DeleteHost(ctx, req.NetworkID, id)
			if err != nil {
				return err
			}
			res.HostID, res.Delete = id, &stats
			if old, ok := pl.oldValue.(map[string]any); ok {
				old["deleted"] = stats
			}
		}

		rev, err := s.publishIfChanged(ctx, tx, req.NetworkID, sv, pv.PolicyChanged, pl.after, now)
		if err != nil {
			return err
		}
		res.PolicyChanged = pv.PolicyChanged
		if rev != nil {
			res.Revision, res.RevisionSHA256, res.StateVersion = rev.Revision, rev.SHA256, rev.StateVersion
		} else if latest, err := tx.LatestRevision(ctx, req.NetworkID); err == nil {
			res.Revision = latest.Revision
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}

		auditID := store.NewID()
		oldJSON, _ := json.Marshal(nz(pl.oldValue))
		newJSON, _ := json.Marshal(nz(pl.newValue))
		if pl.nullNewValue {
			newJSON = []byte("null")
		}
		if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{
			ID: auditID, NetworkID: req.NetworkID, Revision: res.Revision, ActorType: actorType(p), ActorID: principalRef(p),
			TokenID: p.TokenID, RequestID: req.RequestID, IdempotencyKey: req.IdempotencyKey, Action: pl.auditAct,
			TargetRef: pl.targetRef, OldValueJSON: string(oldJSON), NewValueJSON: string(newJSON),
			Reason: strings.TrimSpace(req.Reason), CreatedAt: now, AssessmentID: req.AssessmentID, ProposalHash: digest,
		}); err != nil {
			return err
		}
		res.AuditID = auditID

		if req.IdempotencyKey != "" {
			rb, _ := json.Marshal(res)
			if err := tx.PutIdempotency(ctx, store.IdempotencyRecord{
				Principal: principalRef(p), NetworkID: req.NetworkID, Operation: req.Operation, IdempotencyKey: req.IdempotencyKey,
				RequestDigest: digest, ResponseJSON: string(rb), CreatedAt: now,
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

func nz(v any) any {
	if v == nil {
		return map[string]any{}
	}
	return v
}

func actorType(p *authz.Principal) string {
	if p == nil {
		return "system"
	}
	return "api_token"
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// publishIfChanged bumps state_version (CAS) and writes a signed revision +
// outbox row atomically, but only when effective policy actually changed.
func (s *Service) publishIfChanged(ctx context.Context, tx store.PolicyTx, networkID string, sv int64, changed bool, after state, now time.Time) (*store.PolicyRevisionRecord, error) {
	if !changed {
		return nil, nil
	}
	newSV, err := tx.BumpStateVersion(ctx, networkID, sv)
	if err != nil {
		return nil, err
	}
	var next int64 = 1
	latest, err := tx.LatestRevision(ctx, networkID)
	if err == nil {
		next = latest.Revision + 1
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	content := buildContent(after.hosts, after.rules, now)
	cd, err := content.ContentDigest()
	if err != nil {
		return nil, err
	}
	snap := protocol.PolicySnapshot{
		SchemaVersion: protocol.PolicySchemaV1,
		NetworkID:     networkID,
		Revision:      next,
		StateVersion:  newSV,
		IssuedAt:      now.UTC().Format(time.RFC3339Nano),
		ValidUntil:    now.Add(time.Duration(s.cfg.RevisionValiditySec) * time.Second).UTC().Format(time.RFC3339Nano),
		KeyID:         s.signer.KeyID(),
		Enforcement:   protocol.EnforcementDesiredOnly,
		ContentSHA256: cd,
		Content:       content,
	}
	payload, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	ds, err := s.signer.SignDual(payload, protocol.MLDSA65ContextPolicyRevision)
	if err != nil {
		return nil, err
	}
	sum := ds.SHA256
	rev := store.PolicyRevisionRecord{
		NetworkID: networkID, Revision: next, StateVersion: newSV, ContentSHA256: cd, SHA256: sum,
		SignatureEd25519: ds.SignatureEd25519, KeyID: s.signer.KeyID(), PayloadJSON: string(payload),
		SignatureMLDSA65: ds.SignatureMLDSA65, MLDSA65KeyID: ds.MLDSA65KeyID,
		IssuedAt: now, ValidUntil: now.Add(time.Duration(s.cfg.RevisionValiditySec) * time.Second),
	}
	if err := tx.InsertRevision(ctx, rev); err != nil {
		return nil, err
	}
	if err := tx.InsertOutbox(ctx, store.PolicyOutboxRecord{NetworkID: networkID, Revision: next, SHA256: sum, Status: "pending", CreatedAt: now}); err != nil {
		return nil, err
	}
	return &rev, nil
}

// ---------------------------------------------------------------- reaper

// ReapExpired transitions elapsed temporary rules to expired and publishes a
// new signed revision only for networks where at least one active rule
// actually expired and effective policy differs from the latest revision.
func (s *Service) ReapExpired(ctx context.Context) (int, error) {
	now := s.now()
	nets, err := s.store.ListNetworksWithElapsedRules(ctx, now)
	if err != nil {
		return 0, err
	}
	published := 0
	for _, nid := range nets {
		err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
			sv, err := tx.LockNetwork(ctx, nid)
			if err != nil {
				return err
			}
			expired, err := tx.MarkExpiredRules(ctx, nid, now)
			if err != nil || len(expired) == 0 {
				return err
			}
			after, err := s.loadState(ctx, tx, nid, now)
			if err != nil {
				return err
			}
			cd, err := buildContent(after.hosts, after.rules, now).ContentDigest()
			if err != nil {
				return err
			}
			changed := true
			var revNo int64
			if latest, err := tx.LatestRevision(ctx, nid); err == nil {
				changed = latest.ContentSHA256 != cd
				revNo = latest.Revision
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			rev, err := s.publishIfChanged(ctx, tx, nid, sv, changed, after, now)
			if err != nil {
				return err
			}
			if rev != nil {
				revNo = rev.Revision
				published++
			}
			ids := make([]string, 0, len(expired))
			for _, r := range expired {
				ids = append(ids, r.ID)
			}
			oldJSON, _ := json.Marshal(expired)
			newJSON, _ := json.Marshal(map[string]any{"expired_rule_ids": ids, "revision_published": rev != nil})
			return tx.InsertAudit(ctx, store.PolicyAuditRecord{
				NetworkID: nid, Revision: revNo, ActorType: "system", ActorID: "expiry-reaper", Action: "expire_rules",
				TargetRef: "rules:" + strings.Join(ids, ","), OldValueJSON: string(oldJSON), NewValueJSON: string(newJSON),
				Reason: "temporary rule TTL elapsed", CreatedAt: now,
			})
		})
		if err != nil {
			return published, fmt.Errorf("reap network %s: %w", nid, err)
		}
	}
	return published, nil
}

// LatestRevision returns the latest signed revision for networkID.
func (s *Service) LatestRevision(ctx context.Context, networkID string) (*store.PolicyRevisionRecord, error) {
	return s.store.GetLatestRevision(ctx, networkID)
}

// RelayOutbox verifies each pending outbox entry reproduces its committed
// signed digest, then marks it published. Returns entries relayed.
func (s *Service) RelayOutbox(ctx context.Context) (int, error) {
	items, err := s.store.ListPendingPolicyOutbox(ctx, 100)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, o := range items {
		rev, err := s.store.GetRevision(ctx, o.NetworkID, o.Revision)
		if err != nil {
			return n, err
		}
		if rev.SHA256 != o.SHA256 {
			return n, fmt.Errorf("outbox %s digest %s does not match revision %d digest %s", o.ID, o.SHA256, o.Revision, rev.SHA256)
		}
		if rev.KeyID == s.signer.KeyID() {
			// Revisions written by this key are re-verified. Both signatures
			// are required when the revision carries the current ML-DSA-65
			// key id; revisions written before the upgrade (no ML-DSA-65
			// signature) or under a rotated ML-DSA-65 key need Ed25519 only.
			trust := s.signer.Trust()
			if rev.SignatureMLDSA65 == "" || rev.MLDSA65KeyID != s.signer.MLDSA65KeyID() {
				trust = trust.FloorOnly()
			}
			if _, err := trust.VerifyPolicySnapshot([]byte(rev.PayloadJSON), rev.SHA256, rev.SignatureEd25519, rev.MLDSA65KeyID, rev.SignatureMLDSA65); err != nil {
				return n, fmt.Errorf("outbox %s revision %d failed verification: %w", o.ID, o.Revision, err)
			}
		} else if store.SHA256Hex([]byte(rev.PayloadJSON)) != rev.SHA256 {
			return n, fmt.Errorf("outbox %s revision %d payload digest mismatch", o.ID, o.Revision)
		}
		if err := s.store.MarkPolicyOutboxPublished(ctx, o.ID, s.now()); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
