package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/store"
)

// Dynamic host inventory (migration 0010): CIDR-mapped hosts, durable MAC
// ownership and operator-managed static bindings.

func pgStrings(ctx context.Context, q pgRunner, query string, args ...any) ([]string, error) {
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

const pgCIDRBindingCols = `network_id, cidr, host_id, source, created_at, created_by`

func scanPGCIDRBindings(rows pgx.Rows) ([]store.HostCIDRBinding, error) {
	defer rows.Close()
	out := make([]store.HostCIDRBinding, 0)
	for rows.Next() {
		var b store.HostCIDRBinding
		if err := rows.Scan(&b.NetworkID, &b.CIDR, &b.HostID, &b.Source, &b.CreatedAt, &b.CreatedBy); err != nil {
			return nil, err
		}
		b.CreatedAt = b.CreatedAt.UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) ListHostCIDRBindings(ctx context.Context, networkID string) ([]store.HostCIDRBinding, error) {
	rows, err := s.db(ctx).Query(ctx, `SELECT `+pgCIDRBindingCols+` FROM host_cidr_bindings WHERE network_id = $1 ORDER BY cidr`, networkID)
	if err != nil {
		return nil, err
	}
	return scanPGCIDRBindings(rows)
}

func (s *Store) SeedHostCIDRBinding(ctx context.Context, b store.HostCIDRBinding) error {
	_, err := s.db(ctx).Exec(ctx, `
		INSERT INTO host_cidr_bindings (network_id, cidr, host_id, source, created_at, created_by)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (network_id, cidr) DO NOTHING`,
		b.NetworkID, b.CIDR, b.HostID, b.Source, b.CreatedAt.UTC(), b.CreatedBy)
	return err
}

func (s *Store) SeedHostMACAlias(ctx context.Context, a store.HostMACAlias, at time.Time) error {
	_, err := s.db(ctx).Exec(ctx, `
		INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (network_id, mac) DO NOTHING`,
		a.NetworkID, a.MAC, a.HostID, at.UTC(), a.Source)
	return err
}

func (p *policyTx) CreateHost(ctx context.Context, h store.HostRecord, by string) error {
	ctxJSON := store.HostContextText(h.Context)
	var ver int64
	var updAt *time.Time
	updBy := ""
	if ctxJSON != "{}" || h.Notes != "" {
		t := h.UpdatedAt.UTC()
		ver, updAt, updBy = 1, &t, by
	}
	tag, err := p.tx.Exec(ctx, `
		INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at,
			context_json, context_version, context_updated_at, context_updated_by, l7_inspect)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'operator', $9, $10, $11, $12, $13, $14, $15)
		ON CONFLICT (network_id, id) DO NOTHING`,
		h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, h.Protected, h.AgentAutonomy, h.Notes,
		h.CreatedAt.UTC(), h.UpdatedAt.UTC(), ctxJSON, ver, updAt, updBy, h.L7Inspect)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrHostExists
	}
	return nil
}

func (p *policyTx) TouchHost(ctx context.Context, networkID, hostID string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `UPDATE hosts SET updated_at = $1 WHERE network_id = $2 AND id = $3`, at.UTC(), networkID, hostID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) ListCIDRBindings(ctx context.Context, networkID string) ([]store.HostCIDRBinding, error) {
	rows, err := p.tx.Query(ctx, `SELECT `+pgCIDRBindingCols+` FROM host_cidr_bindings WHERE network_id = $1 ORDER BY cidr`, networkID)
	if err != nil {
		return nil, err
	}
	return scanPGCIDRBindings(rows)
}

func (p *policyTx) ListMACAliases(ctx context.Context, networkID string) ([]store.HostMACAlias, error) {
	rows, err := p.tx.Query(ctx, `SELECT network_id, mac, host_id, source FROM host_mac_aliases WHERE network_id = $1 ORDER BY mac`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.HostMACAlias, 0)
	for rows.Next() {
		var a store.HostMACAlias
		if err := rows.Scan(&a.NetworkID, &a.MAC, &a.HostID, &a.Source); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *policyTx) ListOpenBindings(ctx context.Context, networkID string, ips, macs []string) ([]store.AddressBinding, error) {
	if len(ips) == 0 && len(macs) == 0 {
		return nil, nil
	}
	if ips == nil {
		ips = []string{}
	}
	if macs == nil {
		macs = []string{}
	}
	rows, err := p.tx.Query(ctx, `
		SELECT id, network_id, ip, host_id, mac, source, valid_from FROM host_address_bindings
		WHERE network_id = $1 AND valid_to IS NULL AND (ip = ANY($2) OR (mac <> '' AND mac = ANY($3))) ORDER BY ip, host_id`,
		networkID, ips, macs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AddressBinding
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

func (p *policyTx) ListHostStaticIPs(ctx context.Context, networkID, hostID string) ([]string, error) {
	return pgStrings(ctx, p.tx, `SELECT ip FROM host_address_bindings WHERE network_id = $1 AND host_id = $2 AND valid_to IS NULL AND source = 'static_inventory' ORDER BY ip`, networkID, hostID)
}

func (p *policyTx) ReplaceHostStaticIPs(ctx context.Context, networkID, hostID string, ips []string, at time.Time) error {
	at = at.UTC()
	cur, err := p.ListHostStaticIPs(ctx, networkID, hostID)
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		want[ip] = true
	}
	have := make(map[string]bool, len(cur))
	lock := func(ip string) error {
		// Same per-address lock as BindHostAddress: serializes with ingest.
		_, err := p.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, networkID, ip)
		return err
	}
	for _, ip := range cur {
		have[ip] = true
		if want[ip] {
			continue
		}
		if err := lock(ip); err != nil {
			return err
		}
		if _, err := p.tx.Exec(ctx, `DELETE FROM host_address_bindings WHERE network_id = $1 AND ip = $2 AND host_id = $3 AND valid_to IS NULL AND source = 'static_inventory' AND valid_from >= $4`,
			networkID, ip, hostID, at); err != nil {
			return err
		}
		if _, err := p.tx.Exec(ctx, `UPDATE host_address_bindings SET valid_to = $4 WHERE network_id = $1 AND ip = $2 AND host_id = $3 AND valid_to IS NULL AND source = 'static_inventory'`,
			networkID, ip, hostID, at); err != nil {
			return err
		}
	}
	for _, ip := range ips {
		if have[ip] {
			continue
		}
		if err := lock(ip); err != nil {
			return err
		}
		tag, err := p.tx.Exec(ctx, `UPDATE host_address_bindings SET source = 'static_inventory' WHERE network_id = $1 AND ip = $2 AND host_id = $3 AND valid_to IS NULL`,
			networkID, ip, hostID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			continue
		}
		if _, err := p.tx.Exec(ctx, `DELETE FROM host_address_bindings WHERE network_id = $1 AND ip = $2 AND host_id <> $3 AND valid_to IS NULL AND valid_from >= $4`,
			networkID, ip, hostID, at); err != nil {
			return err
		}
		if _, err := p.tx.Exec(ctx, `UPDATE host_address_bindings SET valid_to = $3 WHERE network_id = $1 AND ip = $2 AND valid_to IS NULL`,
			networkID, ip, at); err != nil {
			return err
		}
		if _, err := p.tx.Exec(ctx, `
			INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to)
			VALUES ($1, $2, $3, $4, '', 'static_inventory', $5, NULL)`, store.NewID(), networkID, ip, hostID, at); err != nil {
			return err
		}
	}
	return nil
}

func (p *policyTx) ReplaceHostMACs(ctx context.Context, networkID, hostID string, macs []string, at time.Time) error {
	if macs == nil {
		macs = []string{}
	}
	if _, err := p.tx.Exec(ctx, `DELETE FROM host_mac_aliases WHERE network_id = $1 AND host_id = $2 AND source IN ('static_inventory', 'operator') AND NOT (mac = ANY($3))`,
		networkID, hostID, macs); err != nil {
		return err
	}
	for _, m := range macs {
		if _, err := p.tx.Exec(ctx, `
			INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source) VALUES ($1, $2, $3, $4, 'operator')
			ON CONFLICT (network_id, mac) DO UPDATE SET
				source = CASE WHEN host_mac_aliases.host_id = EXCLUDED.host_id AND host_mac_aliases.source <> 'merge' THEN host_mac_aliases.source ELSE 'operator' END,
				host_id = EXCLUDED.host_id`, networkID, m, hostID, at.UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (p *policyTx) ReplaceHostCIDRs(ctx context.Context, networkID, hostID string, cidrs []string, by string, at time.Time) error {
	if cidrs == nil {
		cidrs = []string{}
	}
	if _, err := p.tx.Exec(ctx, `DELETE FROM host_cidr_bindings WHERE network_id = $1 AND host_id = $2 AND NOT (cidr = ANY($3))`,
		networkID, hostID, cidrs); err != nil {
		return err
	}
	for _, c := range cidrs {
		var owner string
		err := p.tx.QueryRow(ctx, `
			INSERT INTO host_cidr_bindings (network_id, cidr, host_id, source, created_at, created_by) VALUES ($1, $2, $3, 'operator', $4, $5)
			ON CONFLICT (network_id, cidr) DO UPDATE SET host_id = host_cidr_bindings.host_id
			RETURNING host_id`, networkID, c, hostID, at.UTC(), by).Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != hostID) {
			return store.ErrBindingConflict
		}
		if err != nil {
			return err
		}
	}
	return nil
}
