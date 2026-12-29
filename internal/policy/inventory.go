package policy

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/bearice/exitward/internal/store"
)

const (
	maxDisplayNameLen = 128
	maxNotesLen       = 2000
)

// planMergeHost validates a merge of an observed source host into a target.
// Host-scoped rules on the source follow it to the target; temporary grants
// may never land on a protected target.
func planMergeHost(req Request, pl *plan) error {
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
	for _, r := range pl.after.rules {
		if r.ScopeType == "host" && r.ScopeID == src.ID {
			if tgt.Protected && r.Kind == "temp_grant" {
				return fmt.Errorf("%w (rule %s would move onto protected host %s)", ErrProtectedHost, r.ID, tgt.ID)
			}
			r.ScopeID = tgt.ID
		}
		after.rules = append(after.rules, r)
	}
	for _, h := range pl.after.hosts {
		if h.ID != src.ID {
			after.hosts = append(after.hosts, h)
		}
	}
	pl.after = after
	pl.merge = &HostMergeSpec{SourceHostID: src.ID, TargetHostID: tgt.ID}
	pl.hostScoped = tgt.ID
	pl.auditAct, pl.targetRef = OpMergeHost, "host:"+tgt.ID
	pl.oldValue = map[string]any{"source": src, "target": tgt}
	pl.newValue = map[string]any{"source_host_id": src.ID, "target_host_id": tgt.ID}
	pl.summary = fmt.Sprintf("merge host %s into %s", src.ID, tgt.ID)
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
