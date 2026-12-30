package sqlite

import (
	"context"
	"database/sql"
	"github.com/bearice/exitward/internal/store"
)

func listActiveAddresses(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, networkID string) ([]store.AddressBinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, network_id, ip, host_id, COALESCE(mac,''), source, valid_from FROM host_address_bindings WHERE network_id = ? AND valid_to IS NULL ORDER BY host_id, ip, valid_from`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AddressBinding, 0)
	for rows.Next() {
		var b store.AddressBinding
		var from string
		if err := rows.Scan(&b.ID, &b.NetworkID, &b.IP, &b.HostID, &b.MAC, &b.Source, &from); err != nil {
			return nil, err
		}
		b.ValidFrom = store.ParseTime(from)
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s *Store) ListActiveAddressBindings(ctx context.Context, networkID string) ([]store.AddressBinding, error) {
	return listActiveAddresses(ctx, s.readExec(ctx), networkID)
}
func (p *policyTx) ListActiveAddressBindings(ctx context.Context, networkID string) ([]store.AddressBinding, error) {
	return listActiveAddresses(ctx, p.tx, networkID)
}

func (p *policyTx) ListHostBaselines(ctx context.Context, networkID, hostID string) ([]store.BaselineRecord, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT id, network_id, host_id, target_type, target, etld_plus_one, l4_proto, dst_port, signal_sources, first_seen, last_seen, hit_count, bytes_out_total, bytes_in_total, max_flow_duration_sec, beacon_score, exempt_only FROM egress_baselines WHERE network_id = ? AND host_id = ? ORDER BY target_type,target,l4_proto,dst_port`, networkID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.BaselineRecord, 0)
	for rows.Next() {
		var b store.BaselineRecord
		var first, last string
		if err := rows.Scan(&b.ID, &b.NetworkID, &b.HostID, &b.TargetType, &b.Target, &b.ETLDPlusOne, &b.L4Proto, &b.DstPort, &b.SignalSources, &first, &last, &b.HitCount, &b.BytesOutTotal, &b.BytesInTotal, &b.MaxFlowDurationSec, &b.BeaconScore, &b.ExemptOnly); err != nil {
			return nil, err
		}
		b.FirstSeen = store.ParseTime(first)
		b.LastSeen = store.ParseTime(last)
		out = append(out, b)
	}
	return out, rows.Err()
}
func (p *policyTx) ListHostActiveReviews(ctx context.Context, networkID, hostID string) ([]store.ReviewItemRecord, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT id,target_type,target,l4_proto,dst_port FROM review_items WHERE network_id = ? AND host_id = ? AND status IN ('new','enriching','agent_triaged','needs_human') ORDER BY id`, networkID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ReviewItemRecord, 0)
	for rows.Next() {
		var r store.ReviewItemRecord
		if err := rows.Scan(&r.ID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) WithPolicyReadSnapshot(ctx context.Context, fn func(store.PolicyTx) error) error {
	tx, err := s.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(&policyTx{tx: tx}); err != nil {
		return err
	}
	return tx.Commit()
}
func (p *policyTx) ReadStateVersion(ctx context.Context, networkID string) (int64, error) {
	var v int64
	err := p.tx.QueryRowContext(ctx, `SELECT state_version FROM network_state WHERE network_id = ?`, networkID).Scan(&v)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return v, err
}
func (p *policyTx) ListHostsSnapshot(ctx context.Context, networkID string) ([]store.HostRecord, error) {
	return p.ListHosts(ctx, networkID)
}
