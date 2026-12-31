package sqlite

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// Dynamic host inventory (migration 0010): CIDR-mapped hosts, durable MAC
// ownership and operator-managed static bindings.

func sqliteStrings(ctx context.Context, q queryRower, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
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

func placeholders(n int) string {
	if n == 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func scanCIDRBindings(rows *sql.Rows) ([]store.HostCIDRBinding, error) {
	defer rows.Close()
	out := make([]store.HostCIDRBinding, 0)
	for rows.Next() {
		var b store.HostCIDRBinding
		var at string
		if err := rows.Scan(&b.NetworkID, &b.CIDR, &b.HostID, &b.Source, &at, &b.CreatedBy); err != nil {
			return nil, err
		}
		b.CreatedAt = store.ParseTime(at)
		out = append(out, b)
	}
	return out, rows.Err()
}

const cidrBindingCols = `network_id, cidr, host_id, source, created_at, created_by`

func (s *Store) ListHostCIDRBindings(ctx context.Context, networkID string) ([]store.HostCIDRBinding, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `SELECT `+cidrBindingCols+` FROM host_cidr_bindings WHERE network_id = ? ORDER BY cidr`, networkID)
	if err != nil {
		return nil, err
	}
	return scanCIDRBindings(rows)
}

func (s *Store) SeedHostCIDRBinding(ctx context.Context, b store.HostCIDRBinding) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO host_cidr_bindings (network_id, cidr, host_id, source, created_at, created_by)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (network_id, cidr) DO NOTHING`,
			b.NetworkID, b.CIDR, b.HostID, b.Source, store.FormatTime(b.CreatedAt), b.CreatedBy)
		return err
	})
}

func (s *Store) SeedHostMACAlias(ctx context.Context, a store.HostMACAlias, at time.Time) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (network_id, mac) DO NOTHING`,
			a.NetworkID, a.MAC, a.HostID, store.FormatTime(at), a.Source)
		return err
	})
}

func (p *policyTx) CreateHost(ctx context.Context, h store.HostRecord, by string) error {
	prot := 0
	if h.Protected {
		prot = 1
	}
	ctxJSON := store.HostContextText(h.Context)
	var ver int64
	var updAt any
	updBy := ""
	if ctxJSON != "{}" || h.Notes != "" {
		ver, updAt, updBy = 1, store.FormatTime(h.UpdatedAt), by
	}
	res, err := p.tx.ExecContext(ctx, `
		INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, name_source, created_at, updated_at,
			context_json, context_version, context_updated_at, context_updated_by, l7_inspect)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'operator', ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (network_id, id) DO NOTHING`,
		h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, prot, h.AgentAutonomy, h.Notes,
		store.FormatTime(h.CreatedAt), store.FormatTime(h.UpdatedAt), ctxJSON, ver, updAt, updBy, h.L7Inspect)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrHostExists
	}
	return nil
}

func (p *policyTx) TouchHost(ctx context.Context, networkID, hostID string, at time.Time) error {
	res, err := p.tx.ExecContext(ctx, `UPDATE hosts SET updated_at = ? WHERE network_id = ? AND id = ?`, store.FormatTime(at), networkID, hostID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) ListCIDRBindings(ctx context.Context, networkID string) ([]store.HostCIDRBinding, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT `+cidrBindingCols+` FROM host_cidr_bindings WHERE network_id = ? ORDER BY cidr`, networkID)
	if err != nil {
		return nil, err
	}
	return scanCIDRBindings(rows)
}

func (p *policyTx) ListMACAliases(ctx context.Context, networkID string) ([]store.HostMACAlias, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT network_id, mac, host_id, source FROM host_mac_aliases WHERE network_id = ? ORDER BY mac`, networkID)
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
	var conds []string
	args := []any{networkID}
	if len(ips) > 0 {
		conds = append(conds, `ip IN (`+placeholders(len(ips))+`)`)
		for _, v := range ips {
			args = append(args, v)
		}
	}
	if len(macs) > 0 {
		conds = append(conds, `mac IN (`+placeholders(len(macs))+`)`)
		for _, v := range macs {
			args = append(args, v)
		}
	}
	rows, err := p.tx.QueryContext(ctx, `
		SELECT id, network_id, ip, host_id, mac, source, valid_from FROM host_address_bindings
		WHERE network_id = ? AND valid_to IS NULL AND (`+strings.Join(conds, " OR ")+`) ORDER BY ip, host_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AddressBinding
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

func (p *policyTx) ListHostStaticIPs(ctx context.Context, networkID, hostID string) ([]string, error) {
	return sqliteStrings(ctx, p.tx, `SELECT ip FROM host_address_bindings WHERE network_id = ? AND host_id = ? AND valid_to IS NULL AND source = 'static_inventory' ORDER BY ip`, networkID, hostID)
}

func (p *policyTx) ReplaceHostStaticIPs(ctx context.Context, networkID, hostID string, ips []string, at time.Time) error {
	atS := store.FormatTime(at)
	cur, err := p.ListHostStaticIPs(ctx, networkID, hostID)
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		want[ip] = true
	}
	have := make(map[string]bool, len(cur))
	for _, ip := range cur {
		have[ip] = true
		if want[ip] {
			continue
		}
		// Released: close the interval (or drop one that never had any extent).
		if _, err := p.tx.ExecContext(ctx, `DELETE FROM host_address_bindings WHERE network_id = ? AND ip = ? AND host_id = ? AND valid_to IS NULL AND source = 'static_inventory' AND valid_from >= ?`,
			networkID, ip, hostID, atS); err != nil {
			return err
		}
		if _, err := p.tx.ExecContext(ctx, `UPDATE host_address_bindings SET valid_to = ? WHERE network_id = ? AND ip = ? AND host_id = ? AND valid_to IS NULL AND source = 'static_inventory'`,
			atS, networkID, ip, hostID); err != nil {
			return err
		}
	}
	for _, ip := range ips {
		if have[ip] {
			continue
		}
		// Already observed on this host: promote the open binding in place.
		res, err := p.tx.ExecContext(ctx, `UPDATE host_address_bindings SET source = 'static_inventory' WHERE network_id = ? AND ip = ? AND host_id = ? AND valid_to IS NULL`,
			networkID, ip, hostID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			continue
		}
		// Take over provisional / released holders (callers reject other owners).
		if _, err := p.tx.ExecContext(ctx, `DELETE FROM host_address_bindings WHERE network_id = ? AND ip = ? AND host_id <> ? AND valid_to IS NULL AND valid_from >= ?`,
			networkID, ip, hostID, atS); err != nil {
			return err
		}
		if _, err := p.tx.ExecContext(ctx, `UPDATE host_address_bindings SET valid_to = ? WHERE network_id = ? AND ip = ? AND valid_to IS NULL`,
			atS, networkID, ip); err != nil {
			return err
		}
		if _, err := p.tx.ExecContext(ctx, `
			INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to)
			VALUES (?, ?, ?, ?, '', 'static_inventory', ?, NULL)`, store.NewID(), networkID, ip, hostID, atS); err != nil {
			return err
		}
	}
	return nil
}

func (p *policyTx) ReplaceHostMACs(ctx context.Context, networkID, hostID string, macs []string, at time.Time) error {
	q := `DELETE FROM host_mac_aliases WHERE network_id = ? AND host_id = ? AND source IN ('static_inventory', 'operator')`
	args := []any{networkID, hostID}
	if len(macs) > 0 {
		q += ` AND mac NOT IN (` + placeholders(len(macs)) + `)`
		for _, m := range macs {
			args = append(args, m)
		}
	}
	if _, err := p.tx.ExecContext(ctx, q, args...); err != nil {
		return err
	}
	for _, m := range macs {
		if _, err := p.tx.ExecContext(ctx, `
			INSERT INTO host_mac_aliases (network_id, mac, host_id, created_at, source) VALUES (?, ?, ?, ?, 'operator')
			ON CONFLICT (network_id, mac) DO UPDATE SET
				source = CASE WHEN host_mac_aliases.host_id = excluded.host_id AND host_mac_aliases.source <> 'merge' THEN host_mac_aliases.source ELSE 'operator' END,
				host_id = excluded.host_id`, networkID, m, hostID, store.FormatTime(at)); err != nil {
			return err
		}
	}
	return nil
}

func (p *policyTx) ReplaceHostCIDRs(ctx context.Context, networkID, hostID string, cidrs []string, by string, at time.Time) error {
	q := `DELETE FROM host_cidr_bindings WHERE network_id = ? AND host_id = ?`
	args := []any{networkID, hostID}
	if len(cidrs) > 0 {
		q += ` AND cidr NOT IN (` + placeholders(len(cidrs)) + `)`
		for _, c := range cidrs {
			args = append(args, c)
		}
	}
	if _, err := p.tx.ExecContext(ctx, q, args...); err != nil {
		return err
	}
	for _, c := range cidrs {
		res, err := p.tx.ExecContext(ctx, `
			INSERT INTO host_cidr_bindings (network_id, cidr, host_id, source, created_at, created_by) VALUES (?, ?, ?, 'operator', ?, ?)
			ON CONFLICT (network_id, cidr) DO UPDATE SET host_id = host_cidr_bindings.host_id WHERE host_cidr_bindings.host_id = excluded.host_id`,
			networkID, c, hostID, store.FormatTime(at), by)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.ErrBindingConflict
		}
	}
	return nil
}
