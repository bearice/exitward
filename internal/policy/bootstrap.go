package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/store"
)

const OpBootstrapAllowlist = "bootstrap_allowlist"

var ErrCandidateDrift = errors.New("bootstrap candidates changed since preview")

type HostBootstrapSpec struct {
	HostID                   string   `json:"host_id"`
	MinObservations          int      `json:"min_observations,omitempty"`
	MinAgeSec                int      `json:"min_age_sec,omitempty"`
	IncludeRawIP             bool     `json:"include_raw_ip,omitempty"`
	ExcludeUnresolvedReviews *bool    `json:"exclude_unresolved_reviews,omitempty"`
	ExcludeDNSOnly           *bool    `json:"exclude_dns_only,omitempty"`
	MaxRules                 int      `json:"max_rules,omitempty"`
	OnlyKeys                 []string `json:"only_keys"`
	ExpectedStateVersion     *int64   `json:"expected_state_version,omitempty"`
	ExpectedCandidateDigest  string   `json:"expected_candidate_digest,omitempty"`
}
type BootstrapRequest struct {
	NetworkID string `json:"network_id"`
	HostBootstrapSpec
	Reason            string `json:"reason,omitempty"`
	DryRun            bool   `json:"-"`
	IdempotencyKey    string `json:"-"`
	RequestID         string `json:"-"`
	ConfirmationToken string `json:"-"`
}
type BootstrapCandidate struct {
	Key  string   `json:"key"`
	Rule RuleSpec `json:"rule"`
}
type BootstrapSkippedCounts struct {
	Overflow            int `json:"overflow"`
	ExemptOnly          int `json:"exempt_only"`
	BelowThreshold      int `json:"below_threshold"`
	DNSOnly             int `json:"dns_only"`
	RawIP               int `json:"raw_ip"`
	UnsupportedType     int `json:"unsupported_type"`
	InvalidRule         int `json:"invalid_rule"`
	OpenReview          int `json:"open_review"`
	Denied              int `json:"denied"`
	AlreadyAllowed      int `json:"already_allowed"`
	ExcludedByFilter    int `json:"excluded_by_filter"`
	TruncatedByMaxRules int `json:"truncated_by_max_rules"`
}
type BootstrapResult struct {
	NetworkID             string                 `json:"network_id"`
	HostID                string                 `json:"host_id"`
	DryRun                bool                   `json:"dry_run"`
	Replayed              bool                   `json:"replayed"`
	Candidates            []BootstrapCandidate   `json:"candidates"`
	Skipped               BootstrapSkippedCounts `json:"skipped"`
	CandidateDigest       string                 `json:"candidate_digest"`
	StateVersion          int64                  `json:"state_version"`
	RequiresConfirmation  bool                   `json:"requires_confirmation"`
	ConfirmationToken     string                 `json:"confirmation_token,omitempty"`
	ConfirmationExpiresAt *time.Time             `json:"confirmation_expires_at,omitempty"`
	OperationDigest       string                 `json:"operation_digest"`
	CreatedRuleIDs        []string               `json:"created_rule_ids,omitempty"`
	Revision              int64                  `json:"revision"`
	RevisionSHA256        string                 `json:"revision_sha256,omitempty"`
	AuditID               string                 `json:"audit_id,omitempty"`
	Summary               string                 `json:"summary"`
	Note                  string                 `json:"note"`
}
type BootstrapConfirmationRequiredError struct{ Result *BootstrapResult }

func (e *BootstrapConfirmationRequiredError) Error() string {
	return "bootstrap allowlist requires two-step confirmation"
}
func normalizeBootstrap(r *BootstrapRequest) error {
	r.NetworkID = strings.TrimSpace(r.NetworkID)
	r.HostID = strings.TrimSpace(r.HostID)
	r.Reason = strings.TrimSpace(r.Reason)
	if r.NetworkID == "" || r.HostID == "" {
		return invalidf("network_id and host_id are required")
	}
	if r.MinObservations == 0 {
		r.MinObservations = 2
	}
	if r.MinObservations < 1 {
		return invalidf("min_observations must be >= 1")
	}
	if r.MinAgeSec < 0 {
		return invalidf("min_age_sec must be >= 0")
	}
	if r.MaxRules == 0 {
		r.MaxRules = 100
	}
	if r.MaxRules < 1 || r.MaxRules > 250 {
		return invalidf("max_rules must be between 1 and 250")
	}
	if r.ExcludeUnresolvedReviews == nil {
		v := true
		r.ExcludeUnresolvedReviews = &v
	}
	if r.ExcludeDNSOnly == nil {
		v := true
		r.ExcludeDNSOnly = &v
	}
	if len(r.IdempotencyKey) > 200 || len(r.Reason) > 1000 {
		return invalidf("idempotency_key or reason too long")
	}
	if r.OnlyKeys != nil && len(r.OnlyKeys) == 0 {
		return invalidf("only_keys must contain at least one key when specified")
	}
	sort.Strings(r.OnlyKeys)
	r.OnlyKeys = uniqueBootstrapKeys(r.OnlyKeys)
	return nil
}
func uniqueBootstrapKeys(keys []string) []string {
	out := keys[:0]
	for _, k := range keys {
		if len(out) == 0 || out[len(out)-1] != k {
			out = append(out, k)
		}
	}
	return out
}
func (r BootstrapRequest) digest() string {
	spec := r.HostBootstrapSpec
	spec.ExpectedStateVersion = nil
	spec.ExpectedCandidateDigest = ""
	b, _ := json.Marshal(struct {
		NetworkID         string            `json:"network_id"`
		HostBootstrapSpec HostBootstrapSpec `json:"spec"`
		Reason            string            `json:"reason"`
	}{r.NetworkID, spec, r.Reason})
	return store.SHA256Hex(b)
}
func bootstrapKey(b store.BaselineRecord) string {
	return fmt.Sprintf("%s|%s|%s|%d", b.TargetType, b.Target, b.L4Proto, b.DstPort)
}
func candidateDigest(c []BootstrapCandidate) string {
	rules := make([]RuleSpec, 0, len(c))
	for _, v := range c {
		rules = append(rules, v.Rule)
	}
	b, _ := json.Marshal(rules)
	return store.SHA256Hex(b)
}
func (s *Service) BootstrapAllowlist(ctx context.Context, p *authz.Principal, req BootstrapRequest, dryRun bool) (*BootstrapResult, error) {
	req.DryRun = dryRun
	if err := normalizeBootstrap(&req); err != nil {
		return nil, err
	}
	if err := authz.RequireNetwork(p, authz.CapPolicyAdmin, req.NetworkID); err != nil {
		return nil, err
	}
	digest := req.digest()
	var out *BootstrapResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		if !dryRun && req.IdempotencyKey != "" {
			prev, e := tx.GetIdempotency(ctx, principalRef(p), req.NetworkID, OpBootstrapAllowlist, req.IdempotencyKey)
			if e == nil {
				if prev.RequestDigest != digest {
					return store.ErrIdempotencyConflict
				}
				var cached BootstrapResult
				if e = json.Unmarshal([]byte(prev.ResponseJSON), &cached); e != nil {
					return e
				}
				cached.Replayed = true
				out = &cached
				return nil
			}
			if !errors.Is(e, store.ErrNotFound) {
				return e
			}
		}
		host, err := tx.GetHost(ctx, req.NetworkID, req.HostID)
		if err != nil {
			return err
		}
		if req.ExpectedStateVersion != nil && *req.ExpectedStateVersion != sv {
			return store.ErrStateConflict
		}
		baselines, err := tx.ListHostBaselines(ctx, req.NetworkID, req.HostID)
		if err != nil {
			return err
		}
		reviews, err := tx.ListHostActiveReviews(ctx, req.NetworkID, req.HostID)
		if err != nil {
			return err
		}
		rules, err := tx.ListActiveRules(ctx, req.NetworkID, now)
		if err != nil {
			return err
		}
		reviewKeys := map[string]bool{}
		for _, v := range reviews {
			reviewKeys[fmt.Sprintf("%s|%s|%s|%d", v.TargetType, v.Target, v.L4Proto, v.DstPort)] = true
		}
		known := map[string]bool{}
		for _, b := range baselines {
			known[bootstrapKey(b)] = true
		}
		for _, k := range req.OnlyKeys {
			if !known[k] {
				return invalidf("unknown only_keys entry %q", k)
			}
		}
		selected := map[string]bool{}
		for _, k := range req.OnlyKeys {
			selected[k] = true
		}
		evRules := ToEvalRules(rules)
		skipped := BootstrapSkippedCounts{}
		candidates := make([]BootstrapCandidate, 0)
		for _, b := range baselines {
			key := bootstrapKey(b)
			if b.Target == overflowTarget {
				skipped.Overflow++
				continue
			}
			if b.ExemptOnly {
				skipped.ExemptOnly++
				continue
			}
			if b.HitCount < int64(req.MinObservations) || now.Sub(b.FirstSeen) < time.Duration(req.MinAgeSec)*time.Second {
				skipped.BelowThreshold++
				continue
			}
			if *req.ExcludeDNSOnly && b.L4Proto == "udp" && b.DstPort == 53 && b.SignalSources == "dns" {
				skipped.DNSOnly++
				continue
			}
			if b.TargetType == "raw_ip" {
				ip, e := netip.ParseAddr(b.Target)
				if !req.IncludeRawIP || e != nil || !domain.IsPublicIP(ip) {
					skipped.RawIP++
					continue
				}
			} else if b.TargetType != "domain" {
				skipped.UnsupportedType++
				continue
			}
			if *req.ExcludeUnresolvedReviews && reviewKeys[key] {
				skipped.OpenReview++
				continue
			}
			q := eval.Query{Host: HostContext(*host), TargetType: b.TargetType, Target: b.Target, L4Proto: b.L4Proto, DstPort: b.DstPort, Now: now}
			if len(eval.MatchingRules(q, evRules, "deny")) > 0 {
				skipped.Denied++
				continue
			}
			q.Host.Mode = "enforce_whitelist"
			if eval.Evaluate(q, evRules).Verdict == "allow" {
				skipped.AlreadyAllowed++
				continue
			}
			if len(selected) > 0 && !selected[key] {
				skipped.ExcludedByFilter++
				continue
			}
			rs := RuleSpec{ScopeType: "host", ScopeID: host.ID, Action: "allow", L4Proto: b.L4Proto, DstPort: b.DstPort}
			if b.TargetType == "domain" {
				rs.MatchType = "exact_domain"
				rs.Pattern = b.Target
			} else {
				ip, _ := netip.ParseAddr(b.Target)
				ip = ip.Unmap()
				rs.MatchType = "ip_cidr"
				bits := 128
				if ip.Is4() {
					bits = 32
				}
				rs.Pattern = netip.PrefixFrom(ip, bits).String()
			}
			if err := normalizeRuleSpec(&rs); err != nil {
				skipped.InvalidRule++
				continue
			}
			candidates = append(candidates, BootstrapCandidate{Key: key, Rule: rs})
		}
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].Key < candidates[j].Key })
		if len(candidates) > req.MaxRules {
			skipped.TruncatedByMaxRules = len(candidates) - req.MaxRules
			candidates = candidates[:req.MaxRules]
		}
		cd := candidateDigest(candidates)
		if req.ExpectedCandidateDigest != "" && req.ExpectedCandidateDigest != cd {
			return ErrCandidateDrift
		}
		res := &BootstrapResult{NetworkID: req.NetworkID, HostID: host.ID, DryRun: dryRun, Candidates: candidates, Skipped: skipped, CandidateDigest: cd, StateVersion: sv, RequiresConfirmation: len(candidates) > 0 && (host.Protected || req.IncludeRawIP), OperationDigest: digest, Summary: fmt.Sprintf("%d candidate allow rules for host %s", len(candidates), host.ID), Note: DesiredOnlyNote}
		if res.RequiresConfirmation {
			if req.ConfirmationToken == "" {
				exp := now.Add(time.Duration(s.cfg.ConfirmationTTLSec) * time.Second)
				res.ConfirmationExpiresAt = &exp
				res.ConfirmationToken = s.issueToken(confirmClaims{V: 1, Nonce: store.NewID(), Principal: principalRef(p), NetworkID: req.NetworkID, OpDigest: digest, AffectedHosts: []string{host.ID}, StateVersion: sv, ExpiresAt: exp.Unix(), SelectionDigest: cd})
				if !dryRun {
					return &BootstrapConfirmationRequiredError{Result: res}
				}
			} else {
				claims, e := s.parseToken(req.ConfirmationToken)
				if e != nil {
					return e
				}
				if claims.Principal != principalRef(p) || claims.NetworkID != req.NetworkID || claims.OpDigest != digest || claims.StateVersion != sv || claims.SelectionDigest != cd || now.Unix() >= claims.ExpiresAt || !sameStrings(claims.AffectedHosts, []string{host.ID}) {
					return ErrConfirmationInvalid
				}
				if !dryRun {
					if e = tx.ConsumeNonce(ctx, claims.Nonce, principalRef(p), req.NetworkID, time.Unix(claims.ExpiresAt, 0).UTC(), now); e != nil {
						return e
					}
				}
			}
		}
		if dryRun {
			out = res
			return nil
		}
		res.DryRun = false
		res.CreatedRuleIDs = make([]string, 0, len(candidates))
		for _, c := range candidates {
			rec := s.newRuleRecord(Request{NetworkID: req.NetworkID, Reason: req.Reason}, c.Rule, "permanent", p, now)
			if e := tx.InsertRule(ctx, rec); e != nil {
				return e
			}
			res.CreatedRuleIDs = append(res.CreatedRuleIDs, rec.ID)
		}
		after, err := s.loadState(ctx, tx, req.NetworkID, now)
		if err != nil {
			return err
		}
		rev, err := s.publishIfChanged(ctx, tx, req.NetworkID, sv, len(candidates) > 0, after, now)
		if err != nil {
			return err
		}
		if rev != nil {
			res.Revision = rev.Revision
			res.RevisionSHA256 = rev.SHA256
			res.StateVersion = rev.StateVersion
		} else if latest, e := tx.LatestRevision(ctx, req.NetworkID); e == nil {
			res.Revision = latest.Revision
		} else if !errors.Is(e, store.ErrNotFound) {
			return e
		}
		res.AuditID = store.NewID()
		oldJSON := `{}`
		newJSON, _ := json.Marshal(map[string]any{"candidate_digest": cd, "created_rule_ids": res.CreatedRuleIDs})
		if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{ID: res.AuditID, NetworkID: req.NetworkID, Revision: res.Revision, ActorType: actorType(p), ActorID: principalRef(p), TokenID: p.TokenID, RequestID: req.RequestID, IdempotencyKey: req.IdempotencyKey, Action: OpBootstrapAllowlist, TargetRef: host.ID, OldValueJSON: oldJSON, NewValueJSON: string(newJSON), Reason: req.Reason, CreatedAt: now, ProposalHash: digest}); err != nil {
			return err
		}
		if req.IdempotencyKey != "" {
			blob, _ := json.Marshal(res)
			if err := tx.PutIdempotency(ctx, store.IdempotencyRecord{Principal: principalRef(p), NetworkID: req.NetworkID, Operation: OpBootstrapAllowlist, IdempotencyKey: req.IdempotencyKey, RequestDigest: digest, ResponseJSON: string(blob), CreatedAt: now}); err != nil {
				return err
			}
		}
		out = res
		return nil
	})
	return out, err
}
