package policy

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/eval"
	"github.com/bearice/exitward/internal/store"
)

const (
	maxDisplayNameLen = 128
	maxNotesLen       = 2000
)

// planMergeHost validates a merge of an observed source host into a target.
// Active host-scoped rules on the source follow it to the target, so the
// caller must hold the capability each moved rule kind would need to be
// created on the target directly, and moved temporary grants are re-checked
// against the target's mandatory denies and renewal cap. A protected target
// always requires two-step confirmation.
func (s *Service) planMergeHost(ctx context.Context, tx store.PolicyTx, req Request, pl *plan, now time.Time) error {
	if req.Merge == nil {
		return invalidf("merge is required")
	}
	// Work on a copy: req feeds the canonical request digest.
	m := HostMergeSpec{SourceHostID: strings.TrimSpace(req.Merge.SourceHostID), TargetHostID: strings.TrimSpace(req.Merge.TargetHostID)}
	if m.SourceHostID == "" || m.TargetHostID == "" {
		return invalidf("merge.source_host_id and merge.target_host_id are required")
	}
	if m.SourceHostID == m.TargetHostID {
		return invalidf("cannot merge a host into itself")
	}
	src, ok := pl.before.host(m.SourceHostID)
	if !ok {
		return fmt.Errorf("%w: host %s", store.ErrNotFound, m.SourceHostID)
	}
	tgt, ok := pl.before.host(m.TargetHostID)
	if !ok {
		return fmt.Errorf("%w: host %s", store.ErrNotFound, m.TargetHostID)
	}
	if !store.IsObservedHostID(src.ID) {
		return invalidf("only auto-created unknown-* or mac-* hosts can be merged (got %q)", src.ID)
	}
	if src.Protected {
		return ErrProtectedMerge
	}
	after := state{rules: make([]store.PolicyRuleRecord, 0, len(pl.after.rules))}
	var moved []store.PolicyRuleRecord
	needPermanent, needOverride, needTemp := false, false, false
	for _, r := range pl.after.rules {
		if r.ScopeType == "host" && r.ScopeID == src.ID {
			switch {
			case r.Kind == "temp_grant":
				if tgt.Protected {
					return fmt.Errorf("%w (rule %s would move onto protected host %s)", ErrProtectedHost, r.ID, tgt.ID)
				}
				needTemp = true
			case r.Action == "override_allow":
				needOverride = true
			default:
				needPermanent = true
			}
			r.ScopeID = tgt.ID
			moved = append(moved, r)
		}
		after.rules = append(after.rules, r)
	}
	for _, h := range pl.after.hosts {
		if h.ID != src.ID {
			after.hosts = append(after.hosts, h)
		}
	}
	// Moved temp grants must be grantable on the target as if issued now.
	window := time.Duration(s.cfg.MaxRenewalWindowSec) * time.Second
	for _, r := range moved {
		if r.Kind != "temp_grant" {
			continue
		}
		q := eval.Query{Host: HostContext(tgt), TargetType: "domain", Target: r.Pattern, L4Proto: r.L4Proto, DstPort: r.DstPort, Now: now}
		if denies := eval.MatchingRules(q, ToEvalRules(after.rules), "deny"); len(denies) > 0 {
			return fmt.Errorf("%w (moved rule %s vs rule %s, scope %s)", ErrDenyShadow, r.ID, denies[0].ID, denies[0].ScopeType)
		}
		prior, err := tx.ListTempGrantsForKey(ctx, req.NetworkID, tgt.ID, r.Pattern, r.L4Proto, r.DstPort, now.Add(-window))
		if err != nil {
			return err
		}
		chainStart := r.CreatedAt
		for _, x := range prior {
			if x.CreatedAt.Before(chainStart) {
				chainStart = x.CreatedAt
			}
		}
		if r.ExpiresAt != nil && r.ExpiresAt.Sub(chainStart) > window {
			return fmt.Errorf("%w: moved rule %s chain started %s, cap %s", ErrRenewalCap, r.ID, chainStart.Format(time.RFC3339), window)
		}
	}
	if needPermanent {
		pl.extraCaps = append(pl.extraCaps, [][]authz.Capability{{authz.CapPolicyAdmin}})
	}
	if needOverride {
		pl.extraCaps = append(pl.extraCaps, [][]authz.Capability{{authz.CapPolicyAdmin, authz.CapOverrideDeny}})
	}
	if needTemp {
		pl.extraCaps = append(pl.extraCaps, [][]authz.Capability{{authz.CapGrantTemp}, {authz.CapPolicyAdmin}})
	}
	if tgt.Protected {
		pl.forceProtected = append(pl.forceProtected, tgt.ID)
	}
	pl.after = after
	pl.merge = &HostMergeSpec{SourceHostID: src.ID, TargetHostID: tgt.ID}
	pl.movedRules = len(moved)
	pl.hostScoped = tgt.ID
	pl.auditAct, pl.targetRef = OpMergeHost, "host:"+tgt.ID
	pl.oldValue = map[string]any{"source": src, "target": tgt}
	pl.newValue = map[string]any{"source_host_id": src.ID, "target_host_id": tgt.ID, "moved_rules": len(moved)}
	pl.summary = fmt.Sprintf("merge host %s into %s (moves %d host-scoped rule(s))", src.ID, tgt.ID, len(moved))
	return nil
}

// planUpdateHost validates an operator rename / role / notes change (claim)
// of an observed host. Static hosts stay owned by the server config.
func planUpdateHost(req Request, pl *plan, now time.Time) error {
	ps := req.Profile
	if ps == nil || strings.TrimSpace(ps.HostID) == "" {
		return invalidf("profile.host_id is required")
	}
	cur, ok := pl.before.host(strings.TrimSpace(ps.HostID))
	if !ok {
		return fmt.Errorf("%w: host %s", store.ErrNotFound, ps.HostID)
	}
	if !store.IsObservedHostID(cur.ID) {
		return invalidf("host %q is defined in static_hosts; edit the server config instead", cur.ID)
	}
	// Optimistic precondition: refuse edits based on a stale host snapshot.
	if ps.ExpectedUpdatedAt != nil && !ps.ExpectedUpdatedAt.Equal(cur.UpdatedAt) {
		return fmt.Errorf("%w: host %s was updated at %s", ErrHostChanged, cur.ID, cur.UpdatedAt.UTC().Format(time.RFC3339Nano))
	}
	next := cur
	if ps.DisplayName != nil {
		name := strings.TrimSpace(*ps.DisplayName)
		if name == "" || len(name) > maxDisplayNameLen || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return invalidf("display_name must be 1-%d printable characters", maxDisplayNameLen)
		}
		next.DisplayName = name
	}
	if ps.Role != "" {
		if !validRoles[ps.Role] {
			return invalidf("unknown role %q", ps.Role)
		}
		next.Role = ps.Role
	}
	if ps.Notes != nil {
		notes := strings.TrimSpace(*ps.Notes)
		if len(notes) > maxNotesLen {
			return invalidf("notes exceed %d bytes", maxNotesLen)
		}
		next.Notes = notes
	}
	next.UpdatedAt = now
	pl.profile = &next
	pl.after = pl.after.withHost(next)
	pl.hostScoped = cur.ID
	pl.auditAct, pl.targetRef = OpUpdateHost, "host:"+cur.ID
	pl.oldValue = map[string]any{"display_name": cur.DisplayName, "role": cur.Role, "notes": cur.Notes}
	pl.newValue = map[string]any{"display_name": next.DisplayName, "role": next.Role, "notes": next.Notes}
	pl.summary = fmt.Sprintf("update host %s (%q, role %s)", cur.ID, next.DisplayName, next.Role)
	return nil
}
