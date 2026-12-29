package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/store"
)

// OpBulkDismissReviews dismisses (suppresses) many active review items in one
// network atomically. It is deliberately the ONLY bulk review action: it never
// creates allow/deny/temp-grant rules, never touches policy_rules or
// policy_revisions, and never bumps the network state_version.
const OpBulkDismissReviews = "bulk_dismiss_reviews"

// Bulk dismiss bounds.
const (
	BulkDismissMaxIDs       = 200
	BulkDismissMaxLimit     = 500
	BulkDismissDefaultLimit = 200
	BulkDismissSampleSize   = 20
	BulkDismissMaxOlderThan = 366 * 24 * 3600
	bulkDismissNoteMaxBytes = 1000
)

// BulkDismissNote labels every bulk dismiss result.
const BulkDismissNote = "Bulk dismiss only closes review items as suppressed/dismissed; egress policy, rules, and signed revisions are unchanged"

// BulkDismissFilter is the safe filter-mode selection. All fields are
// optional, but at least one must be set unless ConfirmAllInNetwork is true.
type BulkDismissFilter struct {
	HostID string `json:"host_id,omitempty"`
	// Status restricts the selection to a single active status (new,
	// enriching, agent_triaged, needs_human). Empty means every active status.
	Status        string `json:"status,omitempty"`
	TriggerReason string `json:"trigger_reason,omitempty"`
	TargetType    string `json:"target_type,omitempty"`
	MaxRisk       *int   `json:"max_risk,omitempty"`
	OlderThanSec  int    `json:"older_than_sec,omitempty"`
}

func (f BulkDismissFilter) narrowing() bool {
	return f.HostID != "" || f.Status != "" || f.TriggerReason != "" || f.TargetType != "" || f.MaxRisk != nil || f.OlderThanSec > 0
}

// BulkDismissRequest selects active reviews either by explicit ReviewIDs or by
// Filter (mutually exclusive). Fields tagged json:"-" are transport metadata
// excluded from the canonical digest (so a dry run and its execution share
// one digest and confirmation token).
type BulkDismissRequest struct {
	Operation           string             `json:"operation"`
	NetworkID           string             `json:"network_id"`
	ReviewIDs           []string           `json:"review_ids,omitempty"`
	Filter              *BulkDismissFilter `json:"filter,omitempty"`
	ConfirmAllInNetwork bool               `json:"confirm_all_in_network,omitempty"`
	Limit               int                `json:"limit,omitempty"`
	ExpectedCount       int                `json:"expected_count,omitempty"`
	Reason              string             `json:"reason"`

	DryRun            bool   `json:"-"`
	IdempotencyKey    string `json:"-"`
	RequestID         string `json:"-"`
	ConfirmationToken string `json:"-"`
	// ExpectedSelectionDigest is the selection_digest returned by a dry run
	// (or 428). When set, execution fails with ErrSelectionChanged unless the
	// exact (id, host_id, version, evidence_digest) tuples selected under the
	// write transaction still hash to it.
	ExpectedSelectionDigest string `json:"-"`
}

// ErrSelectionChanged reports that the rows a bulk dismiss would resolve
// differ from the previewed/confirmed selection; the caller must re-preview.
var ErrSelectionChanged = errors.New("bulk dismiss selection changed since preview; run a new dry run")

// SelectionStateDigest is the canonical SHA-256 over the exact selected
// review tuples (id, host_id, version, evidence_digest), sorted by id. It binds
// previews and confirmation tokens to the concrete rows, not just the query.
func SelectionStateDigest(items []store.ReviewItemRecord) string {
	type tuple struct {
		ID             string `json:"id"`
		HostID         string `json:"host_id"`
		Version        int64  `json:"version"`
		EvidenceDigest string `json:"evidence_digest"`
	}
	ts := make([]tuple, 0, len(items))
	for _, it := range items {
		ts = append(ts, tuple{it.ID, it.HostID, it.Version, it.EvidenceDigest})
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].ID < ts[j].ID })
	b, _ := json.Marshal(ts)
	return store.SHA256Hex(append([]byte("bulk-selection-v1\n"), b...))
}

// Digest is the canonical SHA-256 of the request (excluding transport metadata).
func (r BulkDismissRequest) Digest() string {
	b, _ := json.Marshal(r)
	return store.SHA256Hex(b)
}

// SelectionDigest binds a confirmation token to the selection only (not the
// reason or expected_count), so a dry-run token can confirm the execution.
func (r BulkDismissRequest) SelectionDigest() string {
	b, _ := json.Marshal(struct {
		Operation           string             `json:"operation"`
		NetworkID           string             `json:"network_id"`
		ReviewIDs           []string           `json:"review_ids,omitempty"`
		Filter              *BulkDismissFilter `json:"filter,omitempty"`
		ConfirmAllInNetwork bool               `json:"confirm_all_in_network,omitempty"`
		Limit               int                `json:"limit,omitempty"`
	}{r.Operation, r.NetworkID, r.ReviewIDs, r.Filter, r.ConfirmAllInNetwork, r.Limit})
	return store.SHA256Hex(b)
}

// BulkDismissResult is the dry-run preview or committed outcome (cached for
// idempotent replay).
type BulkDismissResult struct {
	NetworkID            string     `json:"network_id"`
	Operation            string     `json:"operation"`
	DryRun               bool       `json:"dry_run"`
	Replayed             bool       `json:"replayed"`
	PolicyChanged        bool       `json:"policy_changed"`
	Mode                 string     `json:"mode"`
	MatchedCount         int        `json:"matched_count"`
	SelectedCount        int        `json:"selected_count"`
	DismissedCount       int        `json:"dismissed_count"`
	HasMore              bool       `json:"has_more"`
	SampleIDs            []string   `json:"sample_ids"`
	DismissedIDs         []string   `json:"dismissed_ids,omitempty"`
	SkippedIDs           []string   `json:"skipped_ids,omitempty"`
	ProtectedHosts       []string   `json:"protected_hosts"`
	SelectionDigest      string     `json:"selection_digest"`
	RequiresConfirmation bool       `json:"requires_confirmation"`
	ConfirmationToken    string     `json:"confirmation_token,omitempty"`
	ConfirmationExpires  *time.Time `json:"confirmation_expires_at,omitempty"`
	OperationDigest      string     `json:"operation_digest"`
	AuditID              string     `json:"audit_id,omitempty"`
	Summary              string     `json:"summary"`
	CommittedAt          *time.Time `json:"committed_at,omitempty"`
	Note                 string     `json:"note"`
}

var validTargetTypes = map[string]bool{"domain": true, "raw_ip": true}

// validActiveStatuses are the single statuses a bulk filter may select.
var validActiveStatuses = map[string]bool{"new": true, "enriching": true, "agent_triaged": true, "needs_human": true}

// normalizeBulkDismiss validates and canonicalizes req in place.
func normalizeBulkDismiss(req *BulkDismissRequest) error {
	req.Operation = OpBulkDismissReviews
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.NetworkID == "" {
		return invalidf("network_id is required")
	}
	if len(req.IdempotencyKey) > 200 {
		return invalidf("idempotency_key too long")
	}
	if req.Reason == "" && !req.DryRun {
		return invalidf("reason is required")
	}
	if len(req.Reason) > 1000 {
		return invalidf("reason too long")
	}
	if req.ExpectedCount < 0 {
		return invalidf("expected_count must be >= 0")
	}
	if req.Filter != nil {
		// Copy before canonicalizing: callers may share one filter pointer
		// across concurrent requests.
		fc := *req.Filter
		if fc.MaxRisk != nil {
			mr := *fc.MaxRisk
			fc.MaxRisk = &mr
		}
		req.Filter = &fc
		f := req.Filter
		f.HostID = strings.TrimSpace(f.HostID)
		f.Status = strings.TrimSpace(f.Status)
		if f.Status == "open" {
			f.Status = "" // "open" is every active status
		}
		if f.Status != "" && !validActiveStatuses[f.Status] {
			return invalidf("filter.status must be one active status: new, enriching, agent_triaged, needs_human")
		}
		f.TriggerReason = strings.TrimSpace(f.TriggerReason)
		f.TargetType = strings.TrimSpace(f.TargetType)
		if f.TargetType != "" && !validTargetTypes[f.TargetType] {
			return invalidf("filter.target_type must be domain or raw_ip")
		}
		if f.MaxRisk != nil && (*f.MaxRisk < 0 || *f.MaxRisk > 100) {
			return invalidf("filter.max_risk must be between 0 and 100")
		}
		if f.OlderThanSec < 0 || f.OlderThanSec > BulkDismissMaxOlderThan {
			return invalidf("filter.older_than_sec must be between 0 and %d", BulkDismissMaxOlderThan)
		}
		if len(f.HostID) > 256 || len(f.TriggerReason) > 256 {
			return invalidf("filter value too long")
		}
		if !f.narrowing() {
			req.Filter = nil
		}
	}

	if len(req.ExpectedSelectionDigest) > 128 {
		return invalidf("expected_selection_digest too long")
	}
	if len(req.ReviewIDs) > 0 {
		if req.Filter != nil || req.ConfirmAllInNetwork {
			return invalidf("review_ids and filter/confirm_all_in_network are mutually exclusive")
		}
		if req.Limit != 0 {
			return invalidf("limit applies to filter mode only")
		}
		seen := make(map[string]bool, len(req.ReviewIDs))
		ids := make([]string, 0, len(req.ReviewIDs))
		for _, id := range req.ReviewIDs {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			if len(id) > 128 {
				return invalidf("review id too long")
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return invalidf("review_ids contains no ids")
		}
		if len(ids) > BulkDismissMaxIDs {
			return invalidf("at most %d review_ids per request", BulkDismissMaxIDs)
		}
		sort.Strings(ids)
		req.ReviewIDs = ids
		return nil
	}
	req.ReviewIDs = nil
	if req.Filter == nil && !req.ConfirmAllInNetwork {
		return invalidf("filter mode requires at least one narrowing filter (host_id, status, trigger_reason, target_type, max_risk, older_than_sec) or confirm_all_in_network: true")
	}
	if req.Limit < 0 {
		return invalidf("limit must be >= 0")
	}
	if req.Limit == 0 {
		req.Limit = BulkDismissDefaultLimit
	}
	if req.Limit > BulkDismissMaxLimit {
		return invalidf("limit exceeds %d", BulkDismissMaxLimit)
	}
	return nil
}

func authorizeBulkDismiss(p *authz.Principal, networkID string) error {
	if p == nil || p.Revoked {
		return authz.ErrUnauthenticated
	}
	capability := authz.CapTriage
	if !p.HasCapability(authz.CapTriage) {
		if !p.HasCapability(authz.CapPolicyAdmin) {
			return fmt.Errorf("%w: bulk review dismiss requires capability triage or policy_admin", authz.ErrForbidden)
		}
		capability = authz.CapPolicyAdmin
	}
	return authz.RequireNetwork(p, capability, networkID)
}

func (r BulkDismissRequest) mode() string {
	if len(r.ReviewIDs) > 0 {
		return "ids"
	}
	return "filter"
}

func (r BulkDismissRequest) selection(now time.Time) store.ActiveReviewFilter {
	f := store.ActiveReviewFilter{NetworkID: r.NetworkID}
	if len(r.ReviewIDs) > 0 {
		f.IDs = r.ReviewIDs
		f.Limit = len(r.ReviewIDs)
		return f
	}
	f.Limit = r.Limit
	if r.Filter != nil {
		f.HostID, f.TriggerReason, f.TargetType, f.MaxRisk = r.Filter.HostID, r.Filter.TriggerReason, r.Filter.TargetType, r.Filter.MaxRisk
		f.Status = r.Filter.Status
		if r.Filter.OlderThanSec > 0 {
			t := now.Add(-time.Duration(r.Filter.OlderThanSec) * time.Second)
			f.UpdatedBefore = &t
		}
	}
	return f
}

func (r BulkDismissRequest) selectionJSON() map[string]any {
	if len(r.ReviewIDs) > 0 {
		return map[string]any{"mode": "ids", "review_ids": r.ReviewIDs}
	}
	return map[string]any{"mode": "filter", "filter": r.Filter, "confirm_all_in_network": r.ConfirmAllInNetwork, "limit": r.Limit}
}

// protectedHostsFor returns the sorted protected host ids owning any item.
func protectedHostsFor(ctx context.Context, tx store.PolicyTx, networkID string, items []store.ReviewItemRecord) ([]string, error) {
	if len(items) == 0 {
		return []string{}, nil
	}
	hosts, err := tx.ListHosts(ctx, networkID)
	if err != nil {
		return nil, err
	}
	prot := map[string]bool{}
	for _, h := range hosts {
		if h.Protected {
			prot[h.ID] = true
		}
	}
	out := []string{}
	for _, it := range items {
		if prot[it.HostID] && !slices.Contains(out, it.HostID) {
			out = append(out, it.HostID)
		}
	}
	sort.Strings(out)
	return out, nil
}

// BulkDismissReviews previews (DryRun) or atomically commits a bounded,
// network-scoped bulk dismiss. Reviews owned by protected hosts require the
// Phase 2 two-step confirmation token (bound to principal, digest, state
// version, and the exact protected host set). A single immutable audit entry
// records the selection, dismissed ids, and reason.
func (s *Service) BulkDismissReviews(ctx context.Context, p *authz.Principal, req BulkDismissRequest) (*BulkDismissResult, error) {
	if p == nil || p.Revoked {
		return nil, authz.ErrUnauthenticated
	}
	// Authorize on network + capability before validating the body so
	// read-only and cross-network callers always see 403.
	if err := authorizeBulkDismiss(p, strings.TrimSpace(req.NetworkID)); err != nil {
		return nil, err
	}
	if err := normalizeBulkDismiss(&req); err != nil {
		return nil, err
	}
	if req.DryRun {
		return s.bulkDismissPreview(ctx, p, req)
	}

	var out *BulkDismissResult
	err := s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		out = nil
		now := s.now()
		sv, err := tx.LockNetwork(ctx, req.NetworkID)
		if err != nil {
			return err
		}
		if req.IdempotencyKey != "" {
			prev, err := tx.GetIdempotency(ctx, principalRef(p), req.NetworkID, req.Operation, req.IdempotencyKey)
			switch {
			case err == nil:
				if prev.RequestDigest != req.Digest() {
					return store.ErrIdempotencyConflict
				}
				var cached BulkDismissResult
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

		items, total, err := tx.SelectActiveReviews(ctx, req.selection(now))
		if err != nil {
			return err
		}
		if req.ExpectedCount > 0 && req.ExpectedCount != len(items) {
			return fmt.Errorf("%w: expected %d matching reviews, found %d", store.ErrStaleReview, req.ExpectedCount, len(items))
		}
		selDigest := SelectionStateDigest(items)
		if req.ExpectedSelectionDigest != "" && req.ExpectedSelectionDigest != selDigest {
			return ErrSelectionChanged
		}
		if len(items) == 0 {
			// A presented token whose selection vanished is drift, not "nothing to do".
			if strings.TrimSpace(req.ConfirmationToken) != "" {
				return ErrSelectionChanged
			}
			return fmt.Errorf("%w: no active reviews match the selection", store.ErrNotFound)
		}
		res := s.bulkResultBase(req, items, total)
		prot, err := protectedHostsFor(ctx, tx, req.NetworkID, items)
		if err != nil {
			return err
		}
		res.ProtectedHosts = prot
		// A presented token is always verified (even if the protected set is
		// now empty) so a confirmation can never apply to different rows.
		if len(prot) > 0 || strings.TrimSpace(req.ConfirmationToken) != "" {
			if err := s.confirmBulk(ctx, tx, p, req, sv, prot, selDigest, res.Summary, now); err != nil {
				return err
			}
		}

		note := truncateUTF8("bulk dismiss: "+req.Reason, bulkDismissNoteMaxBytes)
		old := make([]map[string]any, 0, len(items))
		res.DismissedIDs = make([]string, 0, len(items))
		for _, it := range items {
			if err := tx.ResolveReview(ctx, req.NetworkID, it.ID, it.Version, it.EvidenceDigest,
				"suppressed", ResolveDismiss, note, principalRef(p), now); err != nil {
				return err
			}
			res.DismissedIDs = append(res.DismissedIDs, it.ID)
			old = append(old, map[string]any{"id": it.ID, "host_id": it.HostID, "status": it.Status, "version": it.Version})
		}
		sort.Strings(res.DismissedIDs)
		res.DismissedCount = len(res.DismissedIDs)
		if len(req.ReviewIDs) > 0 {
			for _, id := range req.ReviewIDs {
				if !slices.Contains(res.DismissedIDs, id) {
					res.SkippedIDs = append(res.SkippedIDs, id)
				}
			}
		}
		res.CommittedAt = &now

		var revNo int64
		if latest, err := tx.LatestRevision(ctx, req.NetworkID); err == nil {
			revNo = latest.Revision
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		auditID := store.NewID()
		oldJSON, _ := json.Marshal(map[string]any{"reviews": old})
		newJSON, _ := json.Marshal(map[string]any{
			"selection": req.selectionJSON(), "dismissed_count": res.DismissedCount, "matched_count": total,
			"dismissed_ids": res.DismissedIDs, "skipped_ids": res.SkippedIDs, "protected_hosts": prot,
			"status": "suppressed", "resolution": ResolveDismiss,
		})
		if err := tx.InsertAudit(ctx, store.PolicyAuditRecord{
			ID: auditID, NetworkID: req.NetworkID, Revision: revNo, ActorType: actorType(p), ActorID: principalRef(p),
			TokenID: p.TokenID, RequestID: req.RequestID, IdempotencyKey: req.IdempotencyKey, Action: OpBulkDismissReviews,
			TargetRef: fmt.Sprintf("reviews:bulk:%d", res.DismissedCount), OldValueJSON: string(oldJSON), NewValueJSON: string(newJSON),
			Reason: req.Reason, CreatedAt: now, ProposalHash: req.Digest(),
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
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) bulkResultBase(req BulkDismissRequest, items []store.ReviewItemRecord, total int) *BulkDismissResult {
	res := &BulkDismissResult{
		NetworkID: req.NetworkID, Operation: req.Operation, Mode: req.mode(), MatchedCount: total, SelectedCount: len(items),
		HasMore: total > len(items), SampleIDs: make([]string, 0, min(len(items), BulkDismissSampleSize)),
		ProtectedHosts: []string{}, OperationDigest: req.SelectionDigest(), SelectionDigest: SelectionStateDigest(items),
		Note: BulkDismissNote,
	}
	for i := 0; i < len(items) && i < BulkDismissSampleSize; i++ {
		res.SampleIDs = append(res.SampleIDs, items[i].ID)
	}
	res.Summary = fmt.Sprintf("dismiss %d active review(s) in %s (%s mode, %d matching)", len(items), req.NetworkID, res.Mode, total)
	return res
}

// bulkDismissPreview runs the selection read-only (no LockNetwork, no ledger,
// no audit) and, when protected hosts are involved, issues a confirmation token.
func (s *Service) bulkDismissPreview(ctx context.Context, p *authz.Principal, req BulkDismissRequest) (*BulkDismissResult, error) {
	sv, err := s.store.GetNetworkStateVersion(ctx, req.NetworkID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	var out *BulkDismissResult
	err = s.store.WithPolicyTx(ctx, func(tx store.PolicyTx) error {
		now := s.now()
		items, total, err := tx.SelectActiveReviews(ctx, req.selection(now))
		if err != nil {
			return err
		}
		res := s.bulkResultBase(req, items, total)
		res.DryRun = true
		if len(req.ReviewIDs) > 0 {
			got := make(map[string]bool, len(items))
			for _, it := range items {
				got[it.ID] = true
			}
			for _, id := range req.ReviewIDs {
				if !got[id] {
					res.SkippedIDs = append(res.SkippedIDs, id)
				}
			}
		}
		prot, err := protectedHostsFor(ctx, tx, req.NetworkID, items)
		if err != nil {
			return err
		}
		res.ProtectedHosts = prot
		if len(prot) > 0 {
			exp := now.Add(time.Duration(s.cfg.ConfirmationTTLSec) * time.Second)
			res.RequiresConfirmation = true
			res.ConfirmationToken = s.newBulkToken(p, req, sv, prot, res.SelectionDigest, exp)
			res.ConfirmationExpires = &exp
		}
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) newBulkToken(p *authz.Principal, req BulkDismissRequest, sv int64, prot []string, selDigest string, exp time.Time) string {
	nb := make([]byte, 16)
	_, _ = rand.Read(nb)
	return s.issueToken(confirmClaims{
		V: 1, Nonce: hex.EncodeToString(nb), Principal: principalRef(p), NetworkID: req.NetworkID,
		OpDigest: req.SelectionDigest(), AffectedHosts: prot, StateVersion: sv, ExpiresAt: exp.Unix(),
		SelectionDigest: selDigest,
	})
}

// confirmBulk enforces two-step confirmation when protected hosts own any
// selected review; without a token it returns ConfirmationRequiredError.
func (s *Service) confirmBulk(ctx context.Context, tx store.PolicyTx, p *authz.Principal, req BulkDismissRequest, sv int64, prot []string, selDigest, summary string, now time.Time) error {
	digest := req.SelectionDigest()
	if strings.TrimSpace(req.ConfirmationToken) == "" {
		exp := now.Add(time.Duration(s.cfg.ConfirmationTTLSec) * time.Second)
		return &ConfirmationRequiredError{Preview: &PreviewResult{
			NetworkID: req.NetworkID, Operation: req.Operation, OperationDigest: digest, StateVersion: sv,
			PolicyChanged: false, AffectedHosts: []HostImpact{}, ProtectedHosts: prot, RequiresConfirmation: true,
			ConfirmationToken: s.newBulkToken(p, req, sv, prot, selDigest, exp), ConfirmationExpires: &exp, Summary: summary, Note: BulkDismissNote,
			SelectionDigest: selDigest,
		}}
	}
	c, err := s.parseToken(req.ConfirmationToken)
	if err != nil {
		return err
	}
	if c.Principal != principalRef(p) || c.NetworkID != req.NetworkID || c.OpDigest != digest || now.Unix() >= c.ExpiresAt {
		return ErrConfirmationInvalid
	}
	// Exact-row binding is checked before the nonce is consumed so a drifted
	// selection leaves the token unused and forces a fresh preview.
	if c.SelectionDigest == "" || c.SelectionDigest != selDigest || !sameStrings(c.AffectedHosts, prot) {
		return ErrSelectionChanged
	}
	if c.StateVersion != sv {
		return ErrConfirmationInvalid
	}
	return tx.ConsumeNonce(ctx, c.Nonce, principalRef(p), req.NetworkID, time.Unix(c.ExpiresAt, 0).UTC(), now)
}
