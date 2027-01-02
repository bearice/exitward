package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bearice/exitward/internal/store"
)

// ---------------------------------------------------------------- flow exemptions

const pgExemptionCols = "id, network_id, scope_type, scope_id, proto, src_ports_json, dst_ports_json, src_port_ranges_json, dst_port_ranges_json, skip_baseline, reason, created_by, created_at, expires_at, revoked_at, revoked_by, dst_cidrs_json, dst_domains_json"

func scanPGExemption(sc interface{ Scan(...any) error }) (*store.FlowExemptionRecord, error) {
	var r store.FlowExemptionRecord
	var sp, dp, spr, dpr, dc, dd string
	if err := sc.Scan(&r.ID, &r.NetworkID, &r.ScopeType, &r.ScopeID, &r.Proto, &sp, &dp, &spr, &dpr, &r.SkipBaseline,
		&r.Reason, &r.CreatedBy, &r.CreatedAt, &r.ExpiresAt, &r.RevokedAt, &r.RevokedBy, &dc, &dd); err != nil {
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
	r.CreatedAt = r.CreatedAt.UTC()
	r.ExpiresAt, r.RevokedAt = utcPtr(r.ExpiresAt), utcPtr(r.RevokedAt)
	return &r, nil
}

func scanPGExemptions(rows pgx.Rows) ([]store.FlowExemptionRecord, error) {
	defer rows.Close()
	out := make([]store.FlowExemptionRecord, 0)
	for rows.Next() {
		r, err := scanPGExemption(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func pgGetExemption(ctx context.Context, db pgRunner, networkID, id string) (*store.FlowExemptionRecord, error) {
	r, err := scanPGExemption(db.QueryRow(ctx,
		`SELECT `+pgExemptionCols+` FROM flow_exemptions WHERE network_id = $1 AND id = $2`, networkID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func (s *Store) GetFlowExemption(ctx context.Context, networkID, id string) (*store.FlowExemptionRecord, error) {
	return pgGetExemption(ctx, s.db(ctx), networkID, id)
}

func (s *Store) ListFlowExemptions(ctx context.Context, q store.FlowExemptionQuery) ([]store.FlowExemptionRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.FlowExemptionRecord{}, nil
	}
	args := []any{q.NetworkIDs}
	where := []string{"network_id = ANY($1)"}
	if q.HostID != "" {
		args = append(args, q.HostID)
		where = append(where, "scope_type = 'host' AND scope_id = $"+strconv.Itoa(len(args)))
	}
	if !q.IncludeInactive {
		now := q.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		args = append(args, now.UTC())
		where = append(where, "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $"+strconv.Itoa(len(args))+")")
	}
	args = append(args, store.NormalizeLimit(q.Limit, 200, 500))
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgExemptionCols+` FROM flow_exemptions
		WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC, id DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	return scanPGExemptions(rows)
}

func (s *Store) ListActiveFlowExemptions(ctx context.Context, networkID string, now time.Time) ([]store.FlowExemptionRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgExemptionCols+` FROM flow_exemptions
		WHERE network_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)
		ORDER BY created_at ASC, id ASC`, networkID, now.UTC())
	if err != nil {
		return nil, err
	}
	return scanPGExemptions(rows)
}

func (p *policyTx) InsertFlowExemption(ctx context.Context, r store.FlowExemptionRecord) error {
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	_, err := p.tx.Exec(ctx, `
		INSERT INTO flow_exemptions (`+pgExemptionCols+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NULL, '', $15, $16)`,
		r.ID, r.NetworkID, r.ScopeType, r.ScopeID, r.Proto, store.MarshalIntSlice(r.SrcPorts), store.MarshalIntSlice(r.DstPorts),
		store.MarshalStringList(r.SrcPortRanges), store.MarshalStringList(r.DstPortRanges), r.SkipBaseline, r.Reason, r.CreatedBy,
		r.CreatedAt.UTC(), utcPtr(r.ExpiresAt), store.MarshalStringList(r.DstCIDRs), store.MarshalStringList(r.DstDomains))
	return err
}

func (p *policyTx) GetFlowExemption(ctx context.Context, networkID, id string) (*store.FlowExemptionRecord, error) {
	return pgGetExemption(ctx, p.tx, networkID, id)
}

func (p *policyTx) RevokeFlowExemption(ctx context.Context, networkID, id, by string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `
		UPDATE flow_exemptions SET revoked_at = $1, revoked_by = $2
		WHERE network_id = $3 AND id = $4 AND revoked_at IS NULL`, at.UTC(), by, networkID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}

func (p *policyTx) ExpireFlowExemptions(ctx context.Context, now time.Time) ([]store.FlowExemptionRecord, error) {
	rows, err := p.tx.Query(ctx, `
		UPDATE flow_exemptions SET revoked_at = $1, revoked_by = 'expiry-reaper'
		WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= $1
		RETURNING `+pgExemptionCols, now.UTC())
	if err != nil {
		return nil, err
	}
	out, err := scanPGExemptions(rows)
	if err != nil {
		return nil, err
	}
	// RETURNING order is unspecified; keep the deterministic (network, id) order.
	sortExemptions(out)
	return out, nil
}

func sortExemptions(rs []store.FlowExemptionRecord) {
	for i := 1; i < len(rs); i++ {
		for j := i; j > 0 && (rs[j].NetworkID < rs[j-1].NetworkID || (rs[j].NetworkID == rs[j-1].NetworkID && rs[j].ID < rs[j-1].ID)); j-- {
			rs[j], rs[j-1] = rs[j-1], rs[j]
		}
	}
}

// ---------------------------------------------------------------- network triage settings

func pgGetTriageSettings(ctx context.Context, db pgRunner, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	var r store.NetworkTriageSettingsRecord
	err := db.QueryRow(ctx, `SELECT network_id, settings_json, updated_at, updated_by FROM network_triage_settings WHERE network_id = $1`, networkID).
		Scan(&r.NetworkID, &r.SettingsJSON, &r.UpdatedAt, &r.UpdatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.UpdatedAt = r.UpdatedAt.UTC()
	return &r, nil
}

func (s *Store) GetNetworkTriageSettings(ctx context.Context, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	return pgGetTriageSettings(ctx, s.db(ctx), networkID)
}

func (p *policyTx) GetNetworkTriageSettings(ctx context.Context, networkID string) (*store.NetworkTriageSettingsRecord, error) {
	return pgGetTriageSettings(ctx, p.tx, networkID)
}

func (p *policyTx) PutNetworkTriageSettings(ctx context.Context, r store.NetworkTriageSettingsRecord) error {
	if r.SettingsJSON == "" {
		r.SettingsJSON = "{}"
	}
	_, err := p.tx.Exec(ctx, `
		INSERT INTO network_triage_settings (network_id, settings_json, updated_at, updated_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (network_id) DO UPDATE SET settings_json = EXCLUDED.settings_json, updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by`,
		r.NetworkID, r.SettingsJSON, r.UpdatedAt.UTC(), r.UpdatedBy)
	return err
}

// ---------------------------------------------------------------- agent alert filters

const pgAlertFilterCols = "id, network_id, name, action, sid, signature_exact, domain_exact, domain_suffix, src_cidrs_json, dst_ports_json, l4_proto, window_sec, reason, created_by, created_at, revoked_at, revoked_by"

func scanPGAlertFilter(sc interface{ Scan(...any) error }) (*store.AgentAlertFilterRecord, error) {
	var r store.AgentAlertFilterRecord
	var cidrs, ports string
	if err := sc.Scan(&r.ID, &r.NetworkID, &r.Name, &r.Action, &r.SID, &r.SignatureExact, &r.DomainExact, &r.DomainSuffix,
		&cidrs, &ports, &r.L4Proto, &r.WindowSec, &r.Reason, &r.CreatedBy, &r.CreatedAt, &r.RevokedAt, &r.RevokedBy); err != nil {
		return nil, err
	}
	r.SrcCIDRs, r.DstPorts = store.UnmarshalStringList(cidrs), store.UnmarshalIntSlice(ports)
	r.CreatedAt = r.CreatedAt.UTC()
	r.RevokedAt = utcPtr(r.RevokedAt)
	return &r, nil
}

func scanPGAlertFilters(rows pgx.Rows) ([]store.AgentAlertFilterRecord, error) {
	defer rows.Close()
	out := make([]store.AgentAlertFilterRecord, 0)
	for rows.Next() {
		r, err := scanPGAlertFilter(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func pgGetAlertFilter(ctx context.Context, db pgRunner, networkID, id string) (*store.AgentAlertFilterRecord, error) {
	r, err := scanPGAlertFilter(db.QueryRow(ctx,
		`SELECT `+pgAlertFilterCols+` FROM agent_alert_filters WHERE network_id = $1 AND id = $2`, networkID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return r, err
}

func (s *Store) GetAgentAlertFilter(ctx context.Context, networkID, id string) (*store.AgentAlertFilterRecord, error) {
	return pgGetAlertFilter(ctx, s.db(ctx), networkID, id)
}

func (s *Store) ListAgentAlertFilters(ctx context.Context, q store.AgentAlertFilterQuery) ([]store.AgentAlertFilterRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.AgentAlertFilterRecord{}, nil
	}
	where := "network_id = ANY($1)"
	if !q.IncludeInactive {
		where += " AND revoked_at IS NULL"
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgAlertFilterCols+` FROM agent_alert_filters WHERE `+where+` ORDER BY created_at DESC, id DESC LIMIT $2`,
		q.NetworkIDs, store.NormalizeLimit(q.Limit, 200, 500))
	if err != nil {
		return nil, err
	}
	return scanPGAlertFilters(rows)
}

func (s *Store) ListActiveAgentAlertFilters(ctx context.Context, networkID string) ([]store.AgentAlertFilterRecord, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgAlertFilterCols+` FROM agent_alert_filters
		WHERE network_id = $1 AND revoked_at IS NULL ORDER BY created_at ASC, id ASC`, networkID)
	if err != nil {
		return nil, err
	}
	return scanPGAlertFilters(rows)
}

func (p *policyTx) InsertAgentAlertFilter(ctx context.Context, r store.AgentAlertFilterRecord) error {
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	_, err := p.tx.Exec(ctx, `
		INSERT INTO agent_alert_filters (`+pgAlertFilterCols+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NULL, '')`,
		r.ID, r.NetworkID, r.Name, r.Action, r.SID, r.SignatureExact, r.DomainExact, r.DomainSuffix,
		store.MarshalStringList(r.SrcCIDRs), store.MarshalIntSlice(r.DstPorts), r.L4Proto, r.WindowSec, r.Reason, r.CreatedBy,
		r.CreatedAt.UTC())
	return err
}

func (p *policyTx) GetAgentAlertFilter(ctx context.Context, networkID, id string) (*store.AgentAlertFilterRecord, error) {
	return pgGetAlertFilter(ctx, p.tx, networkID, id)
}

func (p *policyTx) RevokeAgentAlertFilter(ctx context.Context, networkID, id, by string, at time.Time) error {
	tag, err := p.tx.Exec(ctx, `
		UPDATE agent_alert_filters SET revoked_at = $1, revoked_by = $2
		WHERE network_id = $3 AND id = $4 AND revoked_at IS NULL`, at.UTC(), by, networkID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return store.ErrNotFound
	}
	return nil
}
