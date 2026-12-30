package postgres

import (
	"context"
	"github.com/bearice/exitward/internal/store"
	"github.com/jackc/pgx/v5"
)

func listActiveAddresses(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, networkID string) ([]store.AddressBinding, error) {
	rows, err := q.Query(ctx, `SELECT id, network_id, ip, host_id, COALESCE(mac,''), source, valid_from FROM host_address_bindings WHERE network_id = $1 AND valid_to IS NULL ORDER BY host_id, ip, valid_from`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AddressBinding, 0)
	for rows.Next() {
		var b store.AddressBinding
		if err := rows.Scan(&b.ID, &b.NetworkID, &b.IP, &b.HostID, &b.MAC, &b.Source, &b.ValidFrom); err != nil {
			return nil, err
		}
		b.ValidFrom = b.ValidFrom.UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s *Store) ListActiveAddressBindings(ctx context.Context, networkID string) ([]store.AddressBinding, error) {
	return listActiveAddresses(ctx, s.db(ctx), networkID)
}
func (p *policyTx) ListActiveAddressBindings(ctx context.Context, networkID string) ([]store.AddressBinding, error) {
	return listActiveAddresses(ctx, p.tx, networkID)
}

func (p *policyTx) ListHostBaselines(ctx context.Context, networkID, hostID string) ([]store.BaselineRecord, error) {
	rows, err := p.tx.Query(ctx, `SELECT id, network_id, host_id, target_type, target, etld_plus_one, l4_proto, dst_port, signal_sources, first_seen, last_seen, hit_count, bytes_out_total, bytes_in_total, max_flow_duration_sec, beacon_score, exempt_only FROM egress_baselines WHERE network_id = $1 AND host_id = $2 ORDER BY target_type,target,l4_proto,dst_port`, networkID, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.BaselineRecord, 0)
	for rows.Next() {
		var b store.BaselineRecord
		if err := rows.Scan(&b.ID, &b.NetworkID, &b.HostID, &b.TargetType, &b.Target, &b.ETLDPlusOne, &b.L4Proto, &b.DstPort, &b.SignalSources, &b.FirstSeen, &b.LastSeen, &b.HitCount, &b.BytesOutTotal, &b.BytesInTotal, &b.MaxFlowDurationSec, &b.BeaconScore, &b.ExemptOnly); err != nil {
			return nil, err
		}
		b.FirstSeen = b.FirstSeen.UTC()
		b.LastSeen = b.LastSeen.UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}
func (p *policyTx) ListHostActiveReviews(ctx context.Context, networkID, hostID string) ([]store.ReviewItemRecord, error) {
	rows, err := p.tx.Query(ctx, `SELECT id,target_type,target,l4_proto,dst_port FROM review_items WHERE network_id = $1 AND host_id = $2 AND status IN ('new','enriching','agent_triaged','needs_human') ORDER BY id`, networkID, hostID)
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
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := fn(&policyTx{tx: tx}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (p *policyTx) ReadStateVersion(ctx context.Context, networkID string) (int64, error) {
	var v int64
	err := p.tx.QueryRow(ctx, `SELECT state_version FROM network_state WHERE network_id = $1`, networkID).Scan(&v)
	if err == pgx.ErrNoRows {
		return 0, nil
	}
	return v, err
}
func (p *policyTx) ListHostsSnapshot(ctx context.Context, networkID string) ([]store.HostRecord, error) {
	rows, err := p.tx.Query(ctx, `SELECT `+pgHostCols+` FROM hosts WHERE network_id = $1 ORDER BY id ASC`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.HostRecord, 0)
	for rows.Next() {
		h, err := scanPGHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *h)
	}
	return out, rows.Err()
}
