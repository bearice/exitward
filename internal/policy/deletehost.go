package policy

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// planDeleteHost validates a permanent host deletion (Issue #15).
//
// Deleting a host is destructive and irreversible: the plan always requires
// two-step confirmation (even for unprotected hosts) and is refused with
// ErrHostInUse while active host-scoped policy rules, signal suppressions or
// flow exemptions still reference the host. The host disappears from the
// effective policy content, so — like create_host / set_host_mode — the
// deletion bumps state_version and publishes a signed revision.
func planDeleteHost(ctx context.Context, tx store.PolicyTx, req Request, pl *plan, now time.Time) error {
	ds := req.Delete
	if ds == nil || strings.TrimSpace(ds.HostID) == "" {
		return invalidf("delete.host_id is required")
	}
	cur, ok := pl.before.host(strings.TrimSpace(ds.HostID))
	if !ok {
		return fmt.Errorf("%w: host %s", store.ErrNotFound, ds.HostID)
	}
	if ds.ExpectedUpdatedAt != nil && !ds.ExpectedUpdatedAt.Equal(cur.UpdatedAt) {
		return fmt.Errorf("%w: host %s was updated at %s", ErrHostChanged, cur.ID, cur.UpdatedAt.UTC().Format(time.RFC3339Nano))
	}
	impact, err := tx.InspectHostDelete(ctx, req.NetworkID, cur.ID, now)
	if err != nil {
		return err
	}
	if impact.ActiveReferences() > 0 {
		return fmt.Errorf("%w: host %s has %d active policy rule(s), %d active signal suppression(s) and %d active flow exemption(s) scoped to it; revoke them first",
			ErrHostInUse, cur.ID, impact.ActivePolicyRules, impact.ActiveSignalSuppressions, impact.ActiveFlowExemptions)
	}
	after := state{rules: pl.after.rules, hosts: make([]store.HostRecord, 0, len(pl.after.hosts))}
	for _, h := range pl.after.hosts {
		if h.ID != cur.ID {
			after.hosts = append(after.hosts, h)
		}
	}
	pl.after = after
	pl.deleteHost = cur.ID
	pl.deleteImpact = &impact
	pl.alwaysConfirm = true
	pl.expectStateVersion = ds.ExpectedStateVersion
	pl.hostScoped = cur.ID
	pl.auditAct, pl.targetRef = OpDeleteHost, "host:"+cur.ID
	pl.oldValue = map[string]any{"host": cur, "impact": impact}
	pl.nullNewValue = true
	pl.summary = fmt.Sprintf("delete host %s (%q, role %s, protected %t): %d binding(s) (%d open), %d mac alias(es), %d cidr binding(s), %d baseline(s), %d review(s) (%d open), %d flow(s), %d dns observation(s), %d external signal(s), %d merge tombstone(s)",
		cur.ID, cur.DisplayName, cur.Role, cur.Protected, impact.TotalBindings, impact.OpenBindings, impact.MACAliases, impact.CIDRBindings,
		impact.Baselines, impact.TotalReviews, impact.OpenReviews, impact.Flows, impact.DNSObservations, impact.ExternalSignals, impact.MergeTombstones)
	return nil
}
