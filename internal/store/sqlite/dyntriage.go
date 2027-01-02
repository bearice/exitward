package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- flow exemptions

const sqliteExemptionCols = "id, network_id, scope_type, scope_id, proto, src_ports_json, dst_ports_json, src_port_ranges_json, dst_port_ranges_json, skip_baseline, reason, created_by, created_at, expires_at, revoked_at, revoked_by, dst_cidrs_json, dst_domains_json"

func scanSQLiteExemption(sc interface{ Scan(...any) error }) (*store.FlowExemptionRecord, error) {
	var r store.FlowExemptionRecord
	var sp, dp, spr, dpr, cAt, dc, dd string
	var skip int
	var expAt, revAt sql.NullString
	if err := sc.Scan(&r.ID, &r.NetworkID, &r.ScopeType, &r.ScopeID, &r.Proto, &sp, &dp, &spr, &dpr, &skip,
		&r.Reason, &r.CreatedBy, &cAt, &expAt, &revAt, &r.RevokedBy, &dc, &dd); err != nil {
		return nil, err
	}
	r.SrcPorts, r.DstPorts = store.UnmarshalIntSlice(sp), store.UnmarshalIntSlice(dp)
	r.SrcPortRanges, r.DstPortRanges = store.UnmarshalStringList(spr), store.UnmarshalStringList(dpr)
	if cidrs := store.UnmarshalStringList(dc); len(cidrs) > 0 {
		r.DstCIDRs = cidrs
	}
	if names := store.UnmarshalStringList(dd); len(names) > 0 {
		r.DstDomains = names
	}
	r.SkipBaseline = skip != 0
	r.CreatedAt = store.ParseTime(cAt)
	r.ExpiresAt = parseNullTime(expAt)
	r.RevokedAt = parseNullTime(revAt)
	return &r, nil
}

func scanSQLiteExemptions(rows *sql.Rows) ([]store.FlowExemptionRecord, error) {
	defer rows.Close()
	out := make([]store.FlowExemptionRecord, 0)
	for rows.Next() {
		r, err := scanSQLiteExemption(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func getExemption(ctx context.Context, db queryRower, networkID, id string) (*store.FlowExemptionRecord, error) {
	r, err := scanSQLiteExemption(db.QueryRowContext(ctx,
		`SELECT `+sqliteExemptionCols+` FROM flow_exemptions WHERE network_id = ? AND id = ?`, networkID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func (s *Store) GetFlowExemption(ctx context.Context, networkID, id string) (*store.FlowExemptionRecord, error) {
	return getExemption(ctx, s.readExec(ctx), networkID, id)
}

func (s *Store) ListFlowExemptions(ctx context.Context, q store.FlowExemptionQuery) ([]store.FlowExemptionRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.FlowExemptionRecord{}, nil
	}
	ph, args := inClause(q.NetworkIDs)
	where := []string{"network_id IN (" + ph + ")"}
	if q.HostID != "" {
		where = append(where, "scope_type = 'host' AND scope_id = ?")
		args = append(args, q.HostID)
	}
	if !q.IncludeInactive {
		now := q.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		where = append(where, "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)")
		args = append(args, store.FormatTime(now))
	}
	args = append(args, store.NormalizeLimit(q.Limit, 200, 500))
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteExemptionCols+` FROM flow_exemptions
		WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	return scanSQLiteExemptions(rows)
}

func (s *Store) ListActiveFlowExemptions(ctx context.Context, networkID string, now time.Time) ([]store.FlowExemptionRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteExemptionCols+` FROM flow_exemptions
		WHERE network_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
		ORDER BY created_at ASC, id ASC`, networkID, store.FormatTime(now))
	if err != nil {
		return nil, err
	}
	return scanSQLiteExemptions(rows)
}

func (p *policyTx) InsertFlowExemption(ctx context.Context, r store.FlowExemptionRecord) error {
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	skip := 0
	if r.SkipBaseline {
		skip = 1
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO flow_exemptions (`+sqliteExemptionCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?)`,
		r.ID, r.NetworkID, r.ScopeType, r.ScopeID, r.Proto, store.MarshalIntSlice(r.SrcPorts), store.MarshalIntSlice(r.DstPorts),
		store.MarshalStringList(r.SrcPortRanges), store.MarshalStringList(r.DstPortRanges), skip, r.Reason, r.CreatedBy,
		store.FormatTime(r.CreatedAt), nullTime(r.ExpiresAt), store.MarshalStringList(r.DstCIDRs), store.MarshalStringList(r.DstDomains))
	return err
}

func (p *policyTx) GetFlowExemption(ctx context.Context, networkID, id string) (*store.FlowExemptionRecord, error) {
	return getExemption(ctx, p.tx, networkID, id)
}

func (p *policyTx) RevokeFlowExemption(ctx context.Context, networkID, id, by string, at time.Time) error {
	res, err := p.tx.ExecContext(ctx, `
		UPDATE flow_exemptions SET revoked_at = ?, revoked_by = ?
		WHERE network_id = ? AND id = ? AND revoked_at IS NULL`, store.FormatTime(at), by, networkID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) ExpireFlowExemptions(ctx context.Context, now time.Time) ([]store.FlowExemptionRecord, error) {
	nowS := store.FormatTime(now)
	rows, err := p.tx.QueryContext(ctx, `
		SELECT `+sqliteExemptionCols+` FROM flow_exemptions
		WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?
		ORDER BY network_id ASC, id ASC`, nowS)
	if err != nil {
		return nil, err
	}
	expired, err := scanSQLiteExemptions(rows)
	if err != nil {
		return nil, err
	}
	for i := range expired {
		if _, err := p.tx.ExecContext(ctx, `UPDATE flow_exemptions SET revoked_at = ?, revoked_by = 'expiry-reaper' WHERE id = ? AND revoked_at IS NULL`,
			nowS, expired[i].ID); err != nil {
			return nil, err
		}
		t := now
		expired[i].RevokedAt, expired[i].RevokedBy = &t, "expiry-reaper"
	}
	return expired, nil
}

// ---------------------------------------------------------------- network triage settings

func getTriageSettings(ctx context.Context, db queryRower, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	var r store.NetworkTriageSettingsRecord
	var at string
	err := db.QueryRowContext(ctx, `SELECT network_id, settings_json, updated_at, updated_by FROM network_triage_settings WHERE network_id = ?`, networkID).
		Scan(&r.NetworkID, &r.SettingsJSON, &at, &r.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.UpdatedAt = store.ParseTime(at)
	return &r, nil
}

func (s *Store) GetNetworkTriageSettings(ctx context.Context, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	return getTriageSettings(ctx, s.readExec(ctx), networkID)
}

func (p *policyTx) GetNetworkTriageSettings(ctx context.Context, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	return getTriageSettings(ctx, p.tx, networkID)
}

func (p *policyTx) PutNetworkTriageSettings(ctx context.Context, r store.NetworkTriageSettingsRecord) error {
	if r.SettingsJSON == "" {
		r.SettingsJSON = "{}"
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO network_triage_settings (network_id, settings_json, updated_at, updated_by) VALUES (?, ?, ?, ?)
		ON CONFLICT(network_id) DO UPDATE SET settings_json = excluded.settings_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		r.NetworkID, r.SettingsJSON, store.FormatTime(r.UpdatedAt), r.UpdatedBy)
	return err
}

// ---------------------------------------------------------------- agent alert filters

const sqliteAlertFilterCols = "id, network_id, name, action, sid, signature_exact, domain_exact, domain_suffix, src_cidrs_json, dst_ports_json, l4_proto, window_sec, reason, created_by, created_at, revoked_at, revoked_by"

func scanSQLiteAlertFilter(sc interface{ Scan(...any) error }) (*store.AgentAlertFilterRecord, error) {
	var r store.AgentAlertFilterRecord
	var cidrs, ports, cAt string
	var revAt sql.NullString
	if err := sc.Scan(&r.ID, &r.NetworkID, &r.Name, &r.Action, &r.SID, &r.SignatureExact, &r.DomainExact, &r.DomainSuffix,
		&cidrs, &ports, &r.L4Proto, &r.WindowSec, &r.Reason, &r.CreatedBy, &cAt, &revAt, &r.RevokedBy); err != nil {
		return nil, err
	}
	r.SrcCIDRs, r.DstPorts = store.UnmarshalStringList(cidrs), store.UnmarshalIntSlice(ports)
	r.CreatedAt = store.ParseTime(cAt)
	r.RevokedAt = parseNullTime(revAt)
	return &r, nil
}

func scanSQLiteAlertFilters(rows *sql.Rows) ([]store.AgentAlertFilterRecord, error) {
	defer rows.Close()
	out := make([]store.AgentAlertFilterRecord, 0)
	for rows.Next() {
		r, err := scanSQLiteAlertFilter(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func getAlertFilter(ctx context.Context, db queryRower, networkID, id string) (*store.AgentAlertFilterRecord, error) {
	r, err := scanSQLiteAlertFilter(db.QueryRowContext(ctx,
		`SELECT `+sqliteAlertFilterCols+` FROM agent_alert_filters WHERE network_id = ? AND id = ?`, networkID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func (s *Store) GetAgentAlertFilter(ctx context.Context, networkID, id string) (*store.AgentAlertFilterRecord, error) {
	return getAlertFilter(ctx, s.readExec(ctx), networkID, id)
}

func (s *Store) ListAgentAlertFilters(ctx context.Context, q store.AgentAlertFilterQuery) ([]store.AgentAlertFilterRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.AgentAlertFilterRecord{}, nil
	}
	ph, args := inClause(q.NetworkIDs)
	where := "network_id IN (" + ph + ")"
	if !q.IncludeInactive {
		where += " AND revoked_at IS NULL"
	}
	args = append(args, store.NormalizeLimit(q.Limit, 200, 500))
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteAlertFilterCols+` FROM agent_alert_filters WHERE `+where+` ORDER BY created_at DESC, id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	return scanSQLiteAlertFilters(rows)
}

func (s *Store) ListActiveAgentAlertFilters(ctx context.Context, networkID string) ([]store.AgentAlertFilterRecord, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteAlertFilterCols+` FROM agent_alert_filters
		WHERE network_id = ? AND revoked_at IS NULL ORDER BY created_at ASC, id ASC`, networkID)
	if err != nil {
		return nil, err
	}
	return scanSQLiteAlertFilters(rows)
}

func (p *policyTx) InsertAgentAlertFilter(ctx context.Context, r store.AgentAlertFilterRecord) error {
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	_, err := p.tx.ExecContext(ctx, `
		INSERT INTO agent_alert_filters (`+sqliteAlertFilterCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '')`,
		r.ID, r.NetworkID, r.Name, r.Action, r.SID, r.SignatureExact, r.DomainExact, r.DomainSuffix,
		store.MarshalStringList(r.SrcCIDRs), store.MarshalIntSlice(r.DstPorts), r.L4Proto, r.WindowSec, r.Reason, r.CreatedBy,
		store.FormatTime(r.CreatedAt))
	return err
}

func (p *policyTx) GetAgentAlertFilter(ctx context.Context, networkID, id string) (*store.AgentAlertFilterRecord, error) {
	return getAlertFilter(ctx, p.tx, networkID, id)
}

func (p *policyTx) RevokeAgentAlertFilter(ctx context.Context, networkID, id, by string, at time.Time) error {
	res, err := p.tx.ExecContext(ctx, `
		UPDATE agent_alert_filters SET revoked_at = ?, revoked_by = ?
		WHERE network_id = ? AND id = ? AND revoked_at IS NULL`, store.FormatTime(at), by, networkID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}
