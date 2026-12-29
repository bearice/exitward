package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/store"
)

// activeReviewStatuses mirrors store.IsActiveReviewStatus.
const activeReviewStatuses = `('new', 'enriching', 'agent_triaged', 'needs_human')`

// lockHostForDelete row-locks the host FOR UPDATE: it waits for evidence
// writers holding FOR KEY SHARE (lockWriteHost) to commit, and blocks new
// ones until the deletion commits.
func (p *policyTx) lockHostForDelete(ctx context.Context, networkID, hostID string) error {
	var one int
	err := p.tx.QueryRow(ctx, `SELECT 1 FROM hosts WHERE network_id = $1 AND id = $2 FOR UPDATE`, networkID, hostID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// InspectHostDelete implements store.PolicyTx.
func (p *policyTx) InspectHostDelete(ctx context.Context, networkID, hostID string, now time.Time) (store.HostDeleteImpact, error) {
	var im store.HostDeleteImpact
	if err := p.lockHostForDelete(ctx, networkID, hostID); err != nil {
		return im, err
	}
	err := p.tx.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM host_address_bindings WHERE network_id = $1 AND host_id = $2 AND valid_to IS NULL),
			(SELECT COUNT(*) FROM host_address_bindings WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM host_mac_aliases WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM host_cidr_bindings WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM egress_baselines WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM review_items WHERE network_id = $1 AND host_id = $2 AND status IN `+activeReviewStatuses+`),
			(SELECT COUNT(*) FROM review_items WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM flow_summaries WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM dns_observations WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM external_signals WHERE network_id = $1 AND host_id = $2),
			(SELECT COUNT(*) FROM host_merges WHERE network_id = $1 AND (source_host_id = $2 OR target_host_id = $2)),
			(SELECT COUNT(*) FROM policy_rules WHERE network_id = $1 AND scope_type = 'host' AND scope_id = $2
				AND enabled = TRUE AND revoked_at IS NULL AND expired_at IS NULL AND (expires_at IS NULL OR expires_at > $3)),
			(SELECT COUNT(*) FROM signal_suppressions WHERE network_id = $1 AND scope_type = 'host' AND scope_id = $2
				AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $3)),
			(SELECT COUNT(*) FROM flow_exemptions WHERE network_id = $1 AND scope_type = 'host' AND scope_id = $2
				AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $3))`,
		networkID, hostID, now.UTC()).Scan(
		&im.OpenBindings, &im.TotalBindings, &im.MACAliases, &im.CIDRBindings, &im.Baselines,
		&im.OpenReviews, &im.TotalReviews, &im.Flows, &im.DNSObservations, &im.ExternalSignals, &im.MergeTombstones,
		&im.ActivePolicyRules, &im.ActiveSignalSuppressions, &im.ActiveFlowExemptions)
	return im, err
}

// DeleteHost implements store.PolicyTx.
func (p *policyTx) DeleteHost(ctx context.Context, networkID, hostID string) (store.DeleteHostStats, error) {
	var st store.DeleteHostStats
	if err := p.lockHostForDelete(ctx, networkID, hostID); err != nil {
		return st, err
	}
	exec := func(dst *int64, q string, args ...any) error {
		tag, err := p.tx.Exec(ctx, q, args...)
		if err != nil {
			return err
		}
		if dst != nil {
			*dst += tag.RowsAffected()
		}
		return nil
	}
	// agent_assessments cascade from review_items (ON DELETE CASCADE).
	steps := []struct {
		dst *int64
		q   string
	}{
		{&st.Reviews, `DELETE FROM review_items WHERE network_id = $1 AND host_id = $2`},
		{&st.Baselines, `DELETE FROM egress_baselines WHERE network_id = $1 AND host_id = $2`},
		{&st.Flows, `DELETE FROM flow_summaries WHERE network_id = $1 AND host_id = $2`},
		{&st.DNSObservations, `DELETE FROM dns_observations WHERE network_id = $1 AND host_id = $2`},
		{&st.ExternalSignals, `DELETE FROM external_signals WHERE network_id = $1 AND host_id = $2`},
		{&st.Bindings, `DELETE FROM host_address_bindings WHERE network_id = $1 AND host_id = $2`},
		{&st.MACAliases, `DELETE FROM host_mac_aliases WHERE network_id = $1 AND host_id = $2`},
		{&st.CIDRBindings, `DELETE FROM host_cidr_bindings WHERE network_id = $1 AND host_id = $2`},
		{&st.MergeTombstones, `DELETE FROM host_merges WHERE network_id = $1 AND (source_host_id = $2 OR target_host_id = $2)`},
	}
	for _, s := range steps {
		if err := exec(s.dst, s.q, networkID, hostID); err != nil {
			return st, err
		}
	}
	var hosts int64
	if err := exec(&hosts, `DELETE FROM hosts WHERE network_id = $1 AND id = $2`, networkID, hostID); err != nil {
		return st, err
	}
	if hosts != 1 {
		return st, store.ErrNotFound
	}
	st.HostDeleted = true
	return st, nil
}
