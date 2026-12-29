package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// activeReviewStatuses mirrors store.IsActiveReviewStatus.
const activeReviewStatuses = `('new', 'enriching', 'agent_triaged', 'needs_human')`

func (p *policyTx) hostExists(ctx context.Context, networkID, hostID string) error {
	var one int
	err := p.tx.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE network_id = ? AND id = ?`, networkID, hostID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// InspectHostDelete implements store.PolicyTx.
func (p *policyTx) InspectHostDelete(ctx context.Context, networkID, hostID string, now time.Time) (store.HostDeleteImpact, error) {
	var im store.HostDeleteImpact
	if err := p.hostExists(ctx, networkID, hostID); err != nil {
		return im, err
	}
	nowS := store.FormatTime(now)
	counts := []struct {
		dst  *int64
		q    string
		args []any
	}{
		{&im.OpenBindings, `SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND host_id = ? AND valid_to IS NULL`, nil},
		{&im.TotalBindings, `SELECT COUNT(*) FROM host_address_bindings WHERE network_id = ? AND host_id = ?`, nil},
		{&im.MACAliases, `SELECT COUNT(*) FROM host_mac_aliases WHERE network_id = ? AND host_id = ?`, nil},
		{&im.CIDRBindings, `SELECT COUNT(*) FROM host_cidr_bindings WHERE network_id = ? AND host_id = ?`, nil},
		{&im.Baselines, `SELECT COUNT(*) FROM egress_baselines WHERE network_id = ? AND host_id = ?`, nil},
		{&im.OpenReviews, `SELECT COUNT(*) FROM review_items WHERE network_id = ? AND host_id = ? AND status IN ` + activeReviewStatuses, nil},
		{&im.TotalReviews, `SELECT COUNT(*) FROM review_items WHERE network_id = ? AND host_id = ?`, nil},
		{&im.Flows, `SELECT COUNT(*) FROM flow_summaries WHERE network_id = ? AND host_id = ?`, nil},
		{&im.DNSObservations, `SELECT COUNT(*) FROM dns_observations WHERE network_id = ? AND host_id = ?`, nil},
		{&im.ExternalSignals, `SELECT COUNT(*) FROM external_signals WHERE network_id = ? AND host_id = ?`, nil},
		{&im.ActivePolicyRules, `SELECT COUNT(*) FROM policy_rules WHERE network_id = ? AND scope_type = 'host' AND scope_id = ?
			AND enabled = 1 AND revoked_at IS NULL AND expired_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, []any{nowS}},
		{&im.ActiveSignalSuppressions, `SELECT COUNT(*) FROM signal_suppressions WHERE network_id = ? AND scope_type = 'host' AND scope_id = ?
			AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, []any{nowS}},
		{&im.ActiveFlowExemptions, `SELECT COUNT(*) FROM flow_exemptions WHERE network_id = ? AND scope_type = 'host' AND scope_id = ?
			AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, []any{nowS}},
	}
	for _, c := range counts {
		args := append([]any{networkID, hostID}, c.args...)
		if err := p.tx.QueryRowContext(ctx, c.q, args...).Scan(c.dst); err != nil {
			return im, err
		}
	}
	err := p.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_merges WHERE network_id = ? AND (source_host_id = ? OR target_host_id = ?)`,
		networkID, hostID, hostID).Scan(&im.MergeTombstones)
	return im, err
}

// DeleteHost implements store.PolicyTx.
func (p *policyTx) DeleteHost(ctx context.Context, networkID, hostID string) (store.DeleteHostStats, error) {
	var st store.DeleteHostStats
	if err := p.hostExists(ctx, networkID, hostID); err != nil {
		return st, err
	}
	exec := func(dst *int64, q string, args ...any) error {
		res, err := p.tx.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		if dst != nil {
			n, _ := res.RowsAffected()
			*dst += n
		}
		return nil
	}
	// Assessments cascade from review_items (FK ON DELETE CASCADE); delete
	// them explicitly too so the result never depends on PRAGMA foreign_keys.
	if err := exec(nil, `DELETE FROM agent_assessments WHERE review_item_id IN (SELECT id FROM review_items WHERE network_id = ? AND host_id = ?)`, networkID, hostID); err != nil {
		return st, err
	}
	steps := []struct {
		dst *int64
		q   string
	}{
		{&st.Reviews, `DELETE FROM review_items WHERE network_id = ? AND host_id = ?`},
		{&st.Baselines, `DELETE FROM egress_baselines WHERE network_id = ? AND host_id = ?`},
		{&st.Flows, `DELETE FROM flow_summaries WHERE network_id = ? AND host_id = ?`},
		{&st.DNSObservations, `DELETE FROM dns_observations WHERE network_id = ? AND host_id = ?`},
		{&st.ExternalSignals, `DELETE FROM external_signals WHERE network_id = ? AND host_id = ?`},
		{&st.Bindings, `DELETE FROM host_address_bindings WHERE network_id = ? AND host_id = ?`},
		{&st.MACAliases, `DELETE FROM host_mac_aliases WHERE network_id = ? AND host_id = ?`},
		{&st.CIDRBindings, `DELETE FROM host_cidr_bindings WHERE network_id = ? AND host_id = ?`},
	}
	for _, s := range steps {
		if err := exec(s.dst, s.q, networkID, hostID); err != nil {
			return st, err
		}
	}
	if err := exec(&st.MergeTombstones, `DELETE FROM host_merges WHERE network_id = ? AND (source_host_id = ? OR target_host_id = ?)`, networkID, hostID, hostID); err != nil {
		return st, err
	}
	var hosts int64
	if err := exec(&hosts, `DELETE FROM hosts WHERE network_id = ? AND id = ?`, networkID, hostID); err != nil {
		return st, err
	}
	if hosts != 1 {
		return st, store.ErrNotFound
	}
	st.HostDeleted = true
	return st, nil
}
