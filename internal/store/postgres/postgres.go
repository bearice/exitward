package postgres

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

const migrationLockID int64 = 7351904412398

type Store struct {
	pool *pgxpool.Pool
	gc   store.GCCursor
}

func Open(ctx context.Context, cfg config.DatabaseConfig) (*Store, error) {
	pcfg, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	if cfg.MaxOpenConns > 0 {
		pcfg.MaxConns = int32(cfg.MaxOpenConns)
	}
	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Driver() string { return "postgres" }

// batchTxKey carries the shared ingest-batch transaction in a context.
type batchTxKey struct{}

// pgDB is the subset of pgxpool.Pool / pgx.Tx every store method uses.
// Begin on a pgx.Tx opens a SAVEPOINT, so methods that run their own
// transaction nest safely (and roll back only their own work) inside a batch.
type pgDB interface {
	pgRunner
	Begin(ctx context.Context) (pgx.Tx, error)
}

// db returns the shared batch transaction when ctx carries one, else the
// pool. Every store method routes through it so that, inside WithBatchTx,
// claim, observation/baseline/review effects and CommitIngestBatch run on
// one connection and commit (or roll back) atomically, and no method takes
// a second pool connection that could wait on the batch's own row locks.
func (s *Store) db(ctx context.Context) pgDB {
	if tx, ok := ctx.Value(batchTxKey{}).(pgx.Tx); ok && tx != nil {
		return tx
	}
	return s.pool
}

// WithBatchTx runs fn inside one PostgreSQL transaction shared (via ctx) by
// every store call, mirroring the SQLite batch transaction: a failure before
// commit rolls back the ingest claim together with baselines, reviews and
// other effects, so a retry re-observes first sightings (isNew) and the
// post-commit enrichment enqueue is not lost. Nested calls reuse the outer
// transaction; nested store transactions become savepoints.
func (s *Store) WithBatchTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if tx, ok := ctx.Value(batchTxKey{}).(pgx.Tx); ok && tx != nil {
		return fn(ctx)
	}
	// The outermost batch is retried as a whole on PostgreSQL contention
	// (40P01 deadlock / 40001 serialization failure). This is safe because
	// callers stage every in-memory side effect (enrichment enqueues, DNS
	// grace buffering) until the transaction commits and reset that staging
	// at the start of fn, so a rolled-back attempt leaves no trace.
	var err error
	for attempt := 1; ; attempt++ {
		err = s.runBatchTx(ctx, fn)
		if err == nil || !isPGRetryable(err) || attempt >= batchTxMaxAttempts {
			return err
		}
		backoff := time.Duration(attempt)*5*time.Millisecond + time.Duration(rand.Int64N(int64(5*time.Millisecond)))
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return err
		case <-t.C:
		}
	}
}

// batchTxMaxAttempts bounds whole-batch retries on retryable contention.
const batchTxMaxAttempts = 5

func (s *Store) runBatchTx(ctx context.Context, fn func(ctx context.Context) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := fn(context.WithValue(ctx, batchTxKey{}, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Close() error { s.pool.Close(); return nil }

func (s *Store) Migrate(ctx context.Context) error {
	entries, err := fs.Glob(store.MigrationsFS, "migrations/postgres/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(entries)

	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockID); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockID)
	}()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			sha256 TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL
		)`); err != nil {
		return err
	}
	for _, path := range entries {
		version := filepath.Base(path)
		body, err := store.MigrationsFS.ReadFile(path)
		if err != nil {
			return err
		}
		sum := store.SHA256Hex(body)
		var existing string
		err = tx.QueryRow(ctx, `SELECT sha256 FROM schema_migrations WHERE version = $1`, version).Scan(&existing)
		if err == nil {
			if existing != sum {
				return fmt.Errorf("%w: %s", store.ErrMigrationDrift, version)
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, string(body)); err != nil {
			return fmt.Errorf("apply postgres migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations (version, sha256, applied_at) VALUES ($1, $2, $3)`,
			version, sum, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) UpsertAgentHeartbeat(ctx context.Context, a store.AgentRecord) error {
	if a.LastHeartbeatAt.IsZero() {
		a.LastHeartbeatAt = time.Now().UTC()
	}
	if a.HealthJSON == "" {
		a.HealthJSON = "{}"
	}
	if a.Role == "" {
		a.Role = "ingest_only"
	}
	_, err := s.db(ctx).Exec(ctx, `
		INSERT INTO agents (id, network_id, name, role, desired_revision, installed_revision, acked_revision, last_heartbeat_at, health_json, heartbeat_seq)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, 1)
		ON CONFLICT (id) DO UPDATE SET
			network_id = EXCLUDED.network_id,
			name = EXCLUDED.name,
			role = EXCLUDED.role,
			desired_revision = GREATEST(agents.desired_revision, EXCLUDED.desired_revision),
			installed_revision = GREATEST(agents.installed_revision, EXCLUDED.installed_revision),
			acked_revision = GREATEST(agents.acked_revision, EXCLUDED.acked_revision),
			last_heartbeat_at = EXCLUDED.last_heartbeat_at,
			health_json = EXCLUDED.health_json,
			heartbeat_seq = agents.heartbeat_seq + 1
	`, a.ID, a.NetworkID, a.Name, a.Role, a.DesiredRevision, a.InstalledRevision, a.AckedRevision, a.LastHeartbeatAt.UTC(), a.HealthJSON)
	return err
}

func (s *Store) ListAgents(ctx context.Context, networkIDs []string) ([]store.AgentRecord, error) {
	if len(networkIDs) == 0 {
		return []store.AgentRecord{}, nil
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, network_id, name, role, desired_revision, installed_revision, acked_revision, last_heartbeat_at, health_json::text,
			lost_at, lost_last_heartbeat_at, heartbeat_seq, lost_heartbeat_seq
		FROM agents WHERE network_id = ANY($1) ORDER BY id ASC`, networkIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AgentRecord, 0)
	for rows.Next() {
		var r store.AgentRecord
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.Name, &r.Role, &r.DesiredRevision, &r.InstalledRevision, &r.AckedRevision, &r.LastHeartbeatAt, &r.HealthJSON, &r.LostAt, &r.LostLastHeartbeatAt, &r.HeartbeatSeq, &r.LostHeartbeatSeq); err != nil {
			return nil, err
		}
		if r.LostAt != nil {
			t := r.LostAt.UTC()
			r.LostAt = &t
		}
		if r.LostLastHeartbeatAt != nil {
			t := r.LostLastHeartbeatAt.UTC()
			r.LostLastHeartbeatAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) MarkAgentLost(ctx context.Context, agentID string, silentBefore, lostAt time.Time) (bool, error) {
	tag, err := s.db(ctx).Exec(ctx, `
		UPDATE agents SET lost_at = $1, lost_last_heartbeat_at = last_heartbeat_at, lost_heartbeat_seq = heartbeat_seq
		WHERE id = $2 AND lost_at IS NULL AND last_heartbeat_at < $3`,
		lostAt.UTC(), agentID, silentBefore.UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) ClearAgentLost(ctx context.Context, agentID string, force bool) (bool, error) {
	tag, err := s.db(ctx).Exec(ctx, `
		UPDATE agents SET lost_at = NULL, lost_last_heartbeat_at = NULL, lost_heartbeat_seq = NULL
		WHERE id = $1 AND lost_at IS NOT NULL
		  AND ($2 OR lost_heartbeat_seq IS NULL OR heartbeat_seq <> lost_heartbeat_seq)`,
		agentID, force)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) UpsertHost(ctx context.Context, h store.HostRecord) error {
	now := time.Now().UTC()
	if h.CreatedAt.IsZero() {
		h.CreatedAt = now
	}
	if h.UpdatedAt.IsZero() {
		h.UpdatedAt = now
	}
	if h.Role == "" {
		h.Role = "unknown"
	}
	if h.Mode == "" {
		h.Mode = "observe"
	}
	if h.AgentAutonomy == "" {
		h.AgentAutonomy = "suggest_only"
	}
	if h.DisplayName == "" {
		h.DisplayName = h.ID
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO network_state (network_id, state_version) VALUES ($1, 0) ON CONFLICT DO NOTHING`, h.NetworkID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, context_json)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (network_id, id) DO UPDATE SET
			context_json = CASE WHEN hosts.context_version > 0 THEN hosts.context_json ELSE EXCLUDED.context_json END,
			display_name = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' THEN hosts.display_name ELSE EXCLUDED.display_name END,
			role = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' THEN hosts.role ELSE EXCLUDED.role END,
			mode = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' THEN hosts.mode ELSE EXCLUDED.mode END,
			protected = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' THEN hosts.protected ELSE EXCLUDED.protected END,
			agent_autonomy = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' THEN hosts.agent_autonomy ELSE EXCLUDED.agent_autonomy END,
			notes = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' OR hosts.context_version > 0 THEN hosts.notes ELSE EXCLUDED.notes END,
			updated_at = CASE WHEN hosts.mode_locked OR hosts.name_source = 'operator' THEN hosts.updated_at ELSE EXCLUDED.updated_at END
	`, h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, h.Protected, h.AgentAutonomy, h.Notes, h.CreatedAt.UTC(), h.UpdatedAt.UTC(), store.HostContextText(h.Context)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) GetHost(ctx context.Context, networkID, hostID string) (*store.HostRecord, error) {
	h, err := scanPGHost(s.db(ctx).QueryRow(ctx, `SELECT `+pgHostCols+` FROM hosts WHERE network_id = $1 AND id = $2`, networkID, hostID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (s *Store) ListHosts(ctx context.Context, networkIDs []string, limit int) ([]store.HostSummary, error) {
	if len(networkIDs) == 0 {
		return []store.HostSummary{}, nil
	}
	limit = store.NormalizeLimit(limit, 50, 200)
	rows, err := s.db(ctx).Query(ctx, `
		SELECT h.id, h.network_id, h.display_name, h.role, h.mode, h.protected, h.agent_autonomy, h.notes, h.name_source, h.created_at, h.updated_at, h.context_version, h.l7_inspect,
		       (SELECT COUNT(*) FROM egress_baselines b WHERE b.network_id = h.network_id AND b.host_id = h.id) AS baseline_cnt,
		       (SELECT COUNT(*) FROM review_items r WHERE r.network_id = h.network_id AND r.host_id = h.id AND r.status IN ('new','enriching','agent_triaged','needs_human')) AS pending_cnt
		FROM hosts h
		WHERE h.network_id = ANY($1)
		ORDER BY pending_cnt DESC, h.id ASC
		LIMIT $2`, networkIDs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.HostSummary, 0)
	for rows.Next() {
		var hs store.HostSummary
		if err := rows.Scan(&hs.ID, &hs.NetworkID, &hs.DisplayName, &hs.Role, &hs.Mode, &hs.Protected, &hs.AgentAutonomy, &hs.Notes, &hs.NameSource, &hs.CreatedAt, &hs.UpdatedAt, &hs.ContextVersion, &hs.L7Inspect, &hs.BaselineCount, &hs.PendingReviews); err != nil {
			return nil, err
		}
		out = append(out, hs)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		ipRows, err := s.db(ctx).Query(ctx, `
			SELECT ip FROM host_address_bindings
			WHERE network_id = $1 AND host_id = $2 AND valid_to IS NULL ORDER BY ip ASC`,
			out[i].NetworkID, out[i].ID)
		if err != nil {
			return nil, err
		}
		for ipRows.Next() {
			var ip string
			if err := ipRows.Scan(&ip); err == nil {
				out[i].ActiveIPs = append(out[i].ActiveIPs, ip)
			}
		}
		ipRows.Close()
	}
	return out, nil
}

func (s *Store) BindHostAddress(ctx context.Context, b store.AddressBinding) error {
	if b.ID == "" {
		b.ID = store.NewID()
	}
	if b.ValidFrom.IsZero() {
		b.ValidFrom = time.Now().UTC()
	}
	if b.Source == "" {
		b.Source = "observed"
	}
	if b.ValidTo != nil && !b.ValidTo.After(b.ValidFrom) {
		return store.ErrOverlapBinding
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, b.NetworkID, b.IP); err != nil {
		return err
	}
	if b.HostID, err = lockWriteHost(ctx, tx, b.NetworkID, b.HostID); err != nil {
		return err
	}
	var sameID, sameSource, sameMAC string
	var sameFrom time.Time
	err = tx.QueryRow(ctx, `
		SELECT id, valid_from, source, COALESCE(mac, '') FROM host_address_bindings
		WHERE network_id = $1 AND ip = $2 AND host_id = $3 AND valid_to IS NULL`,
		b.NetworkID, b.IP, b.HostID).Scan(&sameID, &sameFrom, &sameSource, &sameMAC)
	if err == nil && b.ValidTo == nil {
		if store.CanExtendOpenBackward(b, sameSource, sameMAC, sameFrom) {
			if err := pgExtendOpenBinding(ctx, tx, b, sameID, sameFrom); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}

	// Provenance preflight under the address lock (before any mutation): never
	// displace an open binding owned by a higher-provenance host.
	inRank, err := pgHostRank(ctx, tx, b.NetworkID, b.HostID, b.Source)
	if err != nil {
		return err
	}
	prows, err := tx.Query(ctx, `
		SELECT x.host_id, x.source, COALESCE(h.protected, false), COALESCE(h.mode_locked, false), COALESCE(h.name_source, 'config')
		FROM host_address_bindings x
		LEFT JOIN hosts h ON h.network_id = x.network_id AND h.id = x.host_id
		WHERE x.network_id = $1 AND x.ip = $2 AND x.host_id <> $3 AND x.valid_to IS NULL`,
		b.NetworkID, b.IP, b.HostID)
	if err != nil {
		return err
	}
	higher := false
	for prows.Next() {
		var hid, src, ns string
		var prot, locked bool
		if err := prows.Scan(&hid, &src, &prot, &locked, &ns); err != nil {
			prows.Close()
			return err
		}
		if store.BindingRank(hid, src, prot, locked, ns) > inRank {
			higher = true
		}
	}
	prows.Close()
	if err := prows.Err(); err != nil {
		return err
	}
	if higher {
		return store.ErrBindingPrecedence
	}
	if b.SupersedeProvisional && b.ValidTo == nil {
		// See sqlite.BindHostAddress: provisional unknown-* bindings fully
		// covered by the new binding are dropped; straddling ones truncated.
		if _, err := tx.Exec(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = $1 AND ip = $2 AND host_id <> $3 AND host_id LIKE 'unknown-%' AND valid_from >= $4`,
			b.NetworkID, b.IP, b.HostID, b.ValidFrom.UTC()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE host_address_bindings SET valid_to = $4
			WHERE network_id = $1 AND ip = $2 AND host_id <> $3 AND host_id LIKE 'unknown-%'
			  AND valid_from < $4 AND valid_to IS NOT NULL AND valid_to > $4`,
			b.NetworkID, b.IP, b.HostID, b.ValidFrom.UTC()); err != nil {
			return err
		}
	}
	if b.Source == store.SourceK8sPod && b.ValidTo == nil {
		// See sqlite.bindAddressTx: Pod IP recycling between k8s_pod holders.
		if _, err := tx.Exec(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = $1 AND ip = $2 AND host_id <> $3 AND source = $4 AND valid_from >= $5`,
			b.NetworkID, b.IP, b.HostID, store.SourceK8sPod, b.ValidFrom.UTC()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE host_address_bindings SET valid_to = $5
			WHERE network_id = $1 AND ip = $2 AND host_id <> $3 AND source = $4
			  AND valid_from < $5 AND valid_to IS NOT NULL AND valid_to > $5`,
			b.NetworkID, b.IP, b.HostID, store.SourceK8sPod, b.ValidFrom.UTC()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE host_address_bindings SET valid_to = $1
		WHERE network_id = $2 AND ip = $3 AND valid_to IS NULL AND valid_from < $1`,
		b.ValidFrom.UTC(), b.NetworkID, b.IP); err != nil {
		return err
	}

	var overlapCnt int
	if b.ValidTo == nil {
		err = tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM host_address_bindings
			WHERE network_id = $1 AND ip = $2 AND (valid_to IS NULL OR valid_to > $3)`,
			b.NetworkID, b.IP, b.ValidFrom.UTC()).Scan(&overlapCnt)
	} else {
		err = tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM host_address_bindings
			WHERE network_id = $1 AND ip = $2 AND valid_from < $3 AND (valid_to IS NULL OR valid_to > $4)`,
			b.NetworkID, b.IP, b.ValidTo.UTC(), b.ValidFrom.UTC()).Scan(&overlapCnt)
	}
	if err != nil {
		return err
	}
	if overlapCnt > 0 {
		return store.ErrOverlapBinding
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		b.ID, b.NetworkID, b.IP, b.HostID, b.MAC, b.Source, b.ValidFrom.UTC(), b.ValidTo); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// pgExtendOpenBinding mirrors sqlite extendOpenBindingTx (under the
// per-address advisory lock held by BindHostAddress).
func pgExtendOpenBinding(ctx context.Context, tx pgx.Tx, b store.AddressBinding, sameID string, sameFrom time.Time) error {
	newFrom := b.ValidFrom.UTC()
	provisional := ""
	if b.SupersedeProvisional {
		provisional = ` AND host_id NOT LIKE 'unknown-%'`
	}
	var blocking int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*) FROM host_address_bindings
		WHERE network_id = $1 AND ip = $2 AND id <> $3
		  AND valid_from < $4 AND (valid_to IS NULL OR valid_to > $5)`+provisional,
		b.NetworkID, b.IP, sameID, sameFrom, newFrom).Scan(&blocking); err != nil {
		return err
	}
	if blocking > 0 {
		return nil
	}
	if b.SupersedeProvisional {
		if _, err := tx.Exec(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = $1 AND ip = $2 AND id <> $3 AND host_id LIKE 'unknown-%'
			  AND valid_from >= $4 AND valid_from < $5`,
			b.NetworkID, b.IP, sameID, newFrom, sameFrom); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE host_address_bindings SET valid_to = $4
			WHERE network_id = $1 AND ip = $2 AND id <> $3 AND host_id LIKE 'unknown-%'
			  AND valid_from < $4 AND valid_to IS NOT NULL AND valid_to > $4`,
			b.NetworkID, b.IP, sameID, newFrom); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE host_address_bindings SET valid_from = $1 WHERE id = $2`, newFrom, sameID)
	return err
}

func (s *Store) ResolveHostAt(ctx context.Context, networkID, ip string, at time.Time) (*store.HostRecord, error) {
	var h store.HostRecord
	err := s.db(ctx).QueryRow(ctx, `
		SELECT h.id, h.network_id, h.display_name, h.role, h.mode, h.protected, h.agent_autonomy, h.notes, h.created_at, h.updated_at
		FROM host_address_bindings b
		JOIN hosts h ON h.network_id = b.network_id AND h.id = b.host_id
		WHERE b.network_id = $1 AND b.ip = $2
		  AND b.valid_from <= $3 AND (b.valid_to IS NULL OR b.valid_to > $3)
		ORDER BY b.valid_from DESC
		LIMIT 1`, networkID, ip, at.UTC()).
		Scan(&h.ID, &h.NetworkID, &h.DisplayName, &h.Role, &h.Mode, &h.Protected, &h.AgentAutonomy, &h.Notes, &h.CreatedAt, &h.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *Store) BeginIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64, payloadSHA256 string, recordCount int) (bool, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	// Ensure the per-epoch watermark row exists and lock it with FOR UPDATE so
	// concurrent PruneRetention cannot delete & advance pruned_through_seq while
	// a READ COMMITTED claim is in flight.
	if _, err := tx.Exec(ctx, `
		INSERT INTO ingest_batch_watermarks (agent_id, boot_epoch, pruned_through_seq, updated_at)
		VALUES ($1, $2, 0, $3)
		ON CONFLICT (agent_id, boot_epoch) DO NOTHING`,
		agentID, bootEpoch, now); err != nil {
		return false, err
	}
	var prunedThrough int64
	if err := tx.QueryRow(ctx, `
		SELECT pruned_through_seq FROM ingest_batch_watermarks
		WHERE agent_id = $1 AND boot_epoch = $2
		FOR UPDATE`,
		agentID, bootEpoch).Scan(&prunedThrough); err != nil {
		return false, err
	}
	if batchSeq <= prunedThrough {
		return false, store.ErrBatchPruned
	}

	tag, err := tx.Exec(ctx, `
		INSERT INTO ingest_batches (agent_id, boot_epoch, batch_seq, payload_sha256, record_count, status, received_at)
		VALUES ($1, $2, $3, $4, $5, 'in_progress', $6)
		ON CONFLICT (agent_id, boot_epoch, batch_seq) DO NOTHING`,
		agentID, bootEpoch, batchSeq, payloadSHA256, recordCount, now)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return false, tx.Commit(ctx)
	}
	var existingHash, status string
	if err := tx.QueryRow(ctx, `
		SELECT payload_sha256, status FROM ingest_batches
		WHERE agent_id = $1 AND boot_epoch = $2 AND batch_seq = $3`,
		agentID, bootEpoch, batchSeq).Scan(&existingHash, &status); err != nil {
		return false, err
	}
	if existingHash != payloadSHA256 {
		return false, store.ErrPayloadMismatch
	}
	if status == "committed" {
		return true, tx.Commit(ctx)
	}
	return false, store.ErrBatchInProgress
}

func (s *Store) CommitIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error {
	_, err := s.db(ctx).Exec(ctx, `
		UPDATE ingest_batches SET status = 'committed', committed_at = $1
		WHERE agent_id = $2 AND boot_epoch = $3 AND batch_seq = $4`,
		time.Now().UTC(), agentID, bootEpoch, batchSeq)
	return err
}

func (s *Store) AbortIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error {
	_, err := s.db(ctx).Exec(ctx, `
		DELETE FROM ingest_batches
		WHERE agent_id = $1 AND boot_epoch = $2 AND batch_seq = $3 AND status = 'in_progress'`,
		agentID, bootEpoch, batchSeq)
	return err
}

func (s *Store) InsertDNSObservation(ctx context.Context, obs store.DNSObservationRecord) error {
	if obs.ID == "" {
		obs.ID = store.NewID()
	}
	if obs.CNAMEJSON == "" {
		obs.CNAMEJSON = "[]"
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if obs.HostID, err = lockWriteHost(ctx, tx, obs.NetworkID, obs.HostID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO dns_observations (id, agent_id, network_id, host_id, client_ip, resolver_ip, sensor_source, qname, rrtype, rcode, resolved_ip, cname_chain_json, dns_ttl_sec, observed_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14, $15)`,
		obs.ID, obs.AgentID, obs.NetworkID, obs.HostID, obs.ClientIP, obs.ResolverIP, obs.SensorSource,
		obs.QName, obs.RRType, obs.RCode, obs.ResolvedIP, obs.CNAMEJSON, obs.DNSTTLSec,
		obs.ObservedAt.UTC(), obs.ExpiresAt.UTC()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) LookupRecentDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]store.DNSObservationRecord, error) {
	grace := at.UTC().Add(-30 * time.Second)
	return s.lookupDNS(ctx, networkID, hostID, resolvedIP, at, maxLookback, &grace)
}

func (s *Store) LookupStaleDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]store.DNSObservationRecord, error) {
	return s.lookupDNS(ctx, networkID, hostID, resolvedIP, at, maxLookback, nil)
}

// lookupDNS mirrors the sqlite store: expiryGrace nil drops the TTL bound.
func (s *Store) lookupDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration, expiryGrace *time.Time) ([]store.DNSObservationRecord, error) {
	atUTC := at.UTC()
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, agent_id, network_id, host_id, client_ip, resolver_ip, sensor_source, qname, rrtype, rcode, resolved_ip, cname_chain_json::text, dns_ttl_sec, observed_at, expires_at
		FROM dns_observations
		WHERE network_id = $1 AND host_id = $2 AND resolved_ip = $3
		  AND observed_at >= $4 AND observed_at <= $5
		  AND ($6::timestamptz IS NULL OR expires_at >= $6)
		ORDER BY observed_at DESC, id DESC
		LIMIT 10`,
		networkID, hostID, resolvedIP,
		atUTC.Add(-maxLookback), atUTC.Add(5*time.Second),
		expiryGrace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.DNSObservationRecord, 0)
	for rows.Next() {
		var r store.DNSObservationRecord
		if err := rows.Scan(&r.ID, &r.AgentID, &r.NetworkID, &r.HostID, &r.ClientIP, &r.ResolverIP, &r.SensorSource,
			&r.QName, &r.RRType, &r.RCode, &r.ResolvedIP, &r.CNAMEJSON, &r.DNSTTLSec, &r.ObservedAt, &r.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertFlowSummary(ctx context.Context, f store.FlowSummaryRecord) (store.FlowUpsertResult, error) {
	if f.ID == "" {
		f.ID = store.NewID()
	}
	if f.State == "" {
		f.State = "closed"
	}
	var res store.FlowUpsertResult
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize per-flow updates cleanly via transaction-scoped advisory lock.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, f.NetworkID+":"+f.SensorInstanceID, f.SensorRunID+":"+f.SensorFlowID); err != nil {
		return res, err
	}
	if f.HostID, err = lockWriteHost(ctx, tx, f.NetworkID, f.HostID); err != nil {
		return res, err
	}
	var prevOut, prevIn int64
	var prevSNI, prevHost, prevMatched string
	err = tx.QueryRow(ctx, `
		SELECT bytes_out, bytes_in, sni, http_host, matched_domain, duration_sec
		FROM flow_summaries
		WHERE network_id = $1 AND agent_id = $2 AND sensor_instance_id = $3 AND sensor_run_id = $4 AND sensor_flow_id = $5`,
		f.NetworkID, f.AgentID, f.SensorInstanceID, f.SensorRunID, f.SensorFlowID).
		Scan(&prevOut, &prevIn, &prevSNI, &prevHost, &prevMatched, &res.PrevDurationSec)
	if err == nil {
		if f.BytesOut > prevOut {
			res.DeltaBytesOut = f.BytesOut - prevOut
		}
		if f.BytesIn > prevIn {
			res.DeltaBytesIn = f.BytesIn - prevIn
		}
		if prevMatched != "" {
			res.ExistingDomain = prevMatched
		} else if prevSNI != "" {
			res.ExistingDomain = prevSNI
		} else if prevHost != "" {
			res.ExistingDomain = prevHost
		}
	} else if errors.Is(err, pgx.ErrNoRows) {
		res.Inserted = true
		res.DeltaBytesOut = f.BytesOut
		res.DeltaBytesIn = f.BytesIn
	} else {
		return res, err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO flow_summaries (id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, capture_point, network_id, host_id, src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, app_proto, bytes_out, bytes_in, duration_sec, started_at, ended_at, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)
		ON CONFLICT (network_id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id) DO UPDATE SET
			sni = CASE WHEN EXCLUDED.sni != '' THEN EXCLUDED.sni ELSE flow_summaries.sni END,
			http_host = CASE WHEN EXCLUDED.http_host != '' THEN EXCLUDED.http_host ELSE flow_summaries.http_host END,
			matched_domain = CASE WHEN EXCLUDED.matched_domain != '' THEN EXCLUDED.matched_domain ELSE flow_summaries.matched_domain END,
			app_proto = CASE WHEN EXCLUDED.app_proto != '' THEN EXCLUDED.app_proto ELSE flow_summaries.app_proto END,
			bytes_out = GREATEST(flow_summaries.bytes_out, EXCLUDED.bytes_out),
			bytes_in = GREATEST(flow_summaries.bytes_in, EXCLUDED.bytes_in),
			duration_sec = GREATEST(flow_summaries.duration_sec, EXCLUDED.duration_sec),
			ended_at = GREATEST(flow_summaries.ended_at, EXCLUDED.ended_at),
			state = CASE WHEN EXCLUDED.state = 'closed' THEN 'closed' ELSE flow_summaries.state END
	`, f.ID, f.AgentID, f.SensorInstanceID, f.SensorRunID, f.SensorFlowID, f.CapturePoint, f.NetworkID, f.HostID,
		f.SrcIP, f.SrcPort, f.DstIP, f.L4Proto, f.DstPort, f.SNI, f.HTTPHost, f.MatchedDomain, f.AppProto,
		f.BytesOut, f.BytesIn, f.DurationSec, f.StartedAt.UTC(), f.EndedAt.UTC(), f.State); err != nil {
		return res, err
	}
	return res, tx.Commit(ctx)
}

func (s *Store) UpdateFlowMatchedDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID, matchedDomain string) error {
	_, err := s.db(ctx).Exec(ctx, `
		UPDATE flow_summaries SET matched_domain = $1
		WHERE network_id = $2 AND agent_id = $3 AND sensor_instance_id = $4 AND sensor_run_id = $5 AND sensor_flow_id = $6
		  AND matched_domain = ''`,
		matchedDomain, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID)
	return err
}

func (s *Store) LookupFlowDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID string) (string, error) {
	if sensorFlowID == "" {
		return "", nil
	}
	var matched, sni, httpHost string
	err := s.db(ctx).QueryRow(ctx, `
		SELECT matched_domain, sni, http_host
		FROM flow_summaries
		WHERE network_id = $1 AND agent_id = $2 AND sensor_instance_id = $3 AND sensor_run_id = $4 AND sensor_flow_id = $5`,
		networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID).
		Scan(&matched, &sni, &httpHost)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return store.PickFlowDomain(sni, httpHost, matched), nil
}

func (s *Store) LookupPeerFlows(ctx context.Context, q store.PeerFlowQuery) (out []store.FlowSummaryRecord, err error) {
	start := time.Now()
	defer func() { store.LogSlowQuery("lookup_peer_flows", "postgres", time.Since(start), false, len(out), err) }()
	limit := store.NormalizeLimit(q.Limit, 32, 64)
	// idx_flows_dst (network_id, dst_ip, started_at) bounds the scan.
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, capture_point, network_id, host_id, src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, app_proto, bytes_out, bytes_in, duration_sec, started_at, ended_at, state
		FROM flow_summaries
		WHERE network_id = $1 AND dst_ip = $2 AND started_at >= $3 AND started_at <= $4
		  AND src_ip = $5 AND src_port = $6 AND dst_port = $7 AND l4_proto = $8
		ORDER BY started_at, id
		LIMIT $9`,
		q.NetworkID, q.DstIP, q.From.UTC(), q.To.UTC(), q.SrcIP, q.SrcPort, q.DstPort, q.L4Proto, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out = make([]store.FlowSummaryRecord, 0)
	for rows.Next() {
		var r store.FlowSummaryRecord
		if err := rows.Scan(&r.ID, &r.AgentID, &r.SensorInstanceID, &r.SensorRunID, &r.SensorFlowID, &r.CapturePoint, &r.NetworkID, &r.HostID,
			&r.SrcIP, &r.SrcPort, &r.DstIP, &r.L4Proto, &r.DstPort, &r.SNI, &r.HTTPHost, &r.MatchedDomain, &r.AppProto,
			&r.BytesOut, &r.BytesIn, &r.DurationSec, &r.StartedAt, &r.EndedAt, &r.State); err != nil {
			return nil, err
		}
		r.StartedAt, r.EndedAt = r.StartedAt.UTC(), r.EndedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// flowTimelineSQL builds the flow timeline query for q (len(q.NetworkIDs) > 0).
func flowTimelineSQL(q store.FlowTimelineQuery) (string, []any) {
	limit := store.NormalizeLimit(q.Limit, 50, 200)
	args := []any{q.NetworkIDs}
	where := []string{"network_id = ANY($1)"}
	idx := 2
	if q.HostID != "" {
		where = append(where, fmt.Sprintf("host_id = $%d", idx))
		args = append(args, q.HostID)
		idx++
	}
	if q.Since != nil {
		where = append(where, fmt.Sprintf("started_at >= $%d", idx))
		args = append(args, q.Since.UTC())
		idx++
	}
	if q.Until != nil {
		where = append(where, fmt.Sprintf("started_at <= $%d", idx))
		args = append(args, q.Until.UTC())
		idx++
	}
	const cols = `id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, capture_point, network_id, host_id, src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, app_proto, bytes_out, bytes_in, duration_sec, started_at, ended_at, state`
	var query string
	if q.Target == "" {
		query = fmt.Sprintf(`SELECT %s FROM flow_summaries WHERE %s ORDER BY started_at DESC LIMIT $%d OFFSET $%d`,
			cols, strings.Join(where, " AND "), idx, idx+1)
		args = append(args, limit, q.Offset)
	} else if targetCols, target := store.FlowTimelineTarget(q.Target); len(targetCols) == 1 {
		// IP literal: a single (network_id, dst_ip, started_at DESC) walk.
		query = fmt.Sprintf(`SELECT %s FROM flow_summaries WHERE %s AND %s = $%d ORDER BY started_at DESC LIMIT $%d OFFSET $%d`,
			cols, strings.Join(where, " AND "), targetCols[0], idx, idx+1, idx+2)
		args = append(args, target, limit, q.Offset)
	} else {
		// Domain: one bounded index walk per target column, newest first;
		// the union of each column's newest limit+offset rows contains the
		// page (an OR across columns defeats every index).
		tIdx, nIdx := idx, idx+1
		args = append(args, target, limit+q.Offset)
		var branches []string
		for _, col := range targetCols {
			branches = append(branches, fmt.Sprintf(`(SELECT id FROM flow_summaries WHERE %s AND %s = $%d ORDER BY started_at DESC LIMIT $%d)`,
				strings.Join(where, " AND "), col, tIdx, nIdx))
		}
		query = fmt.Sprintf(`SELECT %s FROM flow_summaries WHERE id IN (%s) ORDER BY started_at DESC LIMIT $%d OFFSET $%d`,
			cols, strings.Join(branches, " UNION "), idx+2, idx+3)
		args = append(args, limit, q.Offset)
	}
	return query, args
}

func (s *Store) ListFlowTimeline(ctx context.Context, q store.FlowTimelineQuery) (out []store.FlowSummaryRecord, err error) {
	if len(q.NetworkIDs) == 0 {
		return []store.FlowSummaryRecord{}, nil
	}
	start := time.Now()
	defer func() {
		store.LogSlowQuery("list_flow_timeline", "postgres", time.Since(start), q.Target != "", len(out), err)
	}()
	query, args := flowTimelineSQL(q)
	rows, err := s.db(ctx).Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out = make([]store.FlowSummaryRecord, 0)
	for rows.Next() {
		var r store.FlowSummaryRecord
		if err := rows.Scan(&r.ID, &r.AgentID, &r.SensorInstanceID, &r.SensorRunID, &r.SensorFlowID, &r.CapturePoint, &r.NetworkID, &r.HostID,
			&r.SrcIP, &r.SrcPort, &r.DstIP, &r.L4Proto, &r.DstPort, &r.SNI, &r.HTTPHost, &r.MatchedDomain, &r.AppProto,
			&r.BytesOut, &r.BytesIn, &r.DurationSec, &r.StartedAt, &r.EndedAt, &r.State); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) InsertExternalSignal(ctx context.Context, sig store.ExternalSignalRecord) (bool, error) {
	if sig.ID == "" {
		sig.ID = store.NewID()
	}
	if sig.RawSummaryJSON == "" {
		sig.RawSummaryJSON = "{}"
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if sig.HostID, err = lockWriteHost(ctx, tx, sig.NetworkID, sig.HostID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO external_signals (id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at, suppressed_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::jsonb, $17, $18)
		ON CONFLICT (network_id, agent_id, sensor_instance_id, sensor_run_id, source_event_id) DO NOTHING`,
		sig.ID, sig.AgentID, sig.SensorInstanceID, sig.SensorRunID, sig.SourceEventID, sig.NetworkID, sig.HostID,
		sig.Source, sig.SignalType, sig.SensorFlowID, sig.Indicator, sig.Domain, sig.DomainSource, sig.Severity, sig.SignatureOrScenario,
		sig.RawSummaryJSON, sig.ObservedAt.UTC(), sig.SuppressedBy)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, tx.Commit(ctx)
}

func (s *Store) ListExternalSignalsForHost(ctx context.Context, networkID, hostID string, limit int, includeSuppressed bool) ([]store.ExternalSignalRecord, error) {
	limit = store.NormalizeLimit(limit, 20, 100)
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json::text, observed_at, suppressed_by
		FROM external_signals WHERE network_id = $1 AND host_id = $2 AND ($4::boolean OR suppressed_by = '')
		ORDER BY observed_at DESC LIMIT $3`,
		networkID, hostID, limit, includeSuppressed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ExternalSignalRecord, 0)
	for rows.Next() {
		var r store.ExternalSignalRecord
		if err := rows.Scan(&r.ID, &r.AgentID, &r.SensorInstanceID, &r.SensorRunID, &r.SourceEventID, &r.NetworkID, &r.HostID,
			&r.Source, &r.SignalType, &r.SensorFlowID, &r.Indicator, &r.Domain, &r.DomainSource, &r.Severity, &r.SignatureOrScenario,
			&r.RawSummaryJSON, &r.ObservedAt, &r.SuppressedBy); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) BaselineExists(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (bool, error) {
	var id string
	err := s.db(ctx).QueryRow(ctx, `
		SELECT id FROM egress_baselines
		WHERE network_id = $1 AND host_id = $2 AND target_type = $3 AND target = $4 AND l4_proto = $5 AND dst_port = $6`,
		networkID, hostID, targetType, target, l4Proto, dstPort).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) BaselineFirstSeen(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (time.Time, bool, error) {
	var fs time.Time
	err := s.db(ctx).QueryRow(ctx, `
		SELECT first_seen FROM egress_baselines
		WHERE network_id = $1 AND host_id = $2 AND target_type = $3 AND target = $4 AND l4_proto = $5 AND dst_port = $6`,
		networkID, hostID, targetType, target, l4Proto, dstPort).Scan(&fs)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return fs.UTC(), true, nil
}

// UpsertBaseline uses atomic INSERT ... ON CONFLICT DO UPDATE (race-free under concurrency).
func (s *Store) UpsertBaseline(ctx context.Context, b store.BaselineRecord) (bool, error) {
	if b.ID == "" {
		b.ID = store.NewID()
	}
	inc := b.HitCount
	if inc <= 0 {
		inc = 1
	}
	normSources := store.MergeCSV("", b.SignalSources)

	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if b.HostID, err = lockWriteHost(ctx, tx, b.NetworkID, b.HostID); err != nil {
		return false, err
	}

	const keyWhere = `network_id = $1 AND host_id = $2 AND target_type = $3 AND target = $4 AND l4_proto = $5 AND dst_port = $6`
	// accumulate is the aggregate update shared by both update paths; it
	// matches the insert's ON CONFLICT semantics (first_seen unchanged).
	const accumulate = `
		last_seen = GREATEST(last_seen, $7),
		hit_count = hit_count + $8,
		bytes_out_total = bytes_out_total + $9,
		bytes_in_total = bytes_in_total + $10,
		max_flow_duration_sec = GREATEST(max_flow_duration_sec, $11),
		beacon_score = GREATEST(beacon_score, $12)`
	key := []any{b.NetworkID, b.HostID, b.TargetType, b.Target, b.L4Proto, b.DstPort}
	upd := append(append([]any{}, key...), b.LastSeen.UTC(), inc, b.BytesOutTotal, b.BytesInTotal, b.MaxFlowDurationSec, b.BeaconScore)

	var isNew, inserted bool
	var existingID, existingSources string
	for attempt := 0; ; attempt++ {
		// 1. Insert a new key. ON CONFLICT DO NOTHING waits for a concurrent
		// uncommitted insert of the same key, then reports the conflict.
		err = tx.QueryRow(ctx, `
			INSERT INTO egress_baselines (id, network_id, host_id, target_type, target, etld_plus_one, l4_proto, dst_port, signal_sources, first_seen, last_seen, hit_count, bytes_out_total, bytes_in_total, max_flow_duration_sec, beacon_score, exempt_only)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
			ON CONFLICT (network_id, host_id, target_type, target, l4_proto, dst_port) DO NOTHING
			RETURNING id`,
			b.ID, b.NetworkID, b.HostID, b.TargetType, b.Target, b.ETLDPlusOne, b.L4Proto, b.DstPort,
			normSources, b.FirstSeen.UTC(), b.LastSeen.UTC(),
			inc, b.BytesOutTotal, b.BytesInTotal, b.MaxFlowDurationSec, b.BeaconScore, b.ExemptOnly).Scan(&existingID)
		if err == nil {
			isNew, inserted = true, true
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		// 2. An eligible sighting of an exempt-only row flips the flag in
		// the same row-locked UPDATE that records it: the first eligible
		// sighting is reported as new, exactly once, even under concurrency.
		if !b.ExemptOnly {
			err = tx.QueryRow(ctx, `UPDATE egress_baselines SET exempt_only = FALSE,`+accumulate+`
				WHERE `+keyWhere+` AND exempt_only RETURNING id, signal_sources`, upd...).Scan(&existingID, &existingSources)
			if err == nil {
				isNew = true
				break
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return false, err
			}
		}
		// 3. Plain accumulate (an exempt sighting keeps exempt_only as is:
		// old AND true == old).
		err = tx.QueryRow(ctx, `UPDATE egress_baselines SET`+accumulate+`
			WHERE `+keyWhere+` RETURNING id, signal_sources`, upd...).Scan(&existingID, &existingSources)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		// The row vanished between steps (e.g. pruned): start over.
		if attempt >= 2 {
			return false, fmt.Errorf("upsert baseline: key kept disappearing concurrently")
		}
	}
	if !inserted && normSources != "" {
		merged := store.MergeCSV(existingSources, normSources)
		if merged != existingSources {
			if _, err := tx.Exec(ctx, `UPDATE egress_baselines SET signal_sources = $1 WHERE id = $2`, merged, existingID); err != nil {
				return false, err
			}
		}
	}
	return isNew, tx.Commit(ctx)
}

func (s *Store) CountNewBaselinesSince(ctx context.Context, networkID, hostID string, since time.Time) (int, error) {
	var cnt int
	err := s.db(ctx).QueryRow(ctx, `
		SELECT COUNT(*) FROM egress_baselines
		WHERE network_id = $1 AND host_id = $2 AND first_seen >= $3`,
		networkID, hostID, since.UTC()).Scan(&cnt)
	return cnt, err
}

func (s *Store) ListBaselines(ctx context.Context, q store.BaselineQuery) ([]store.BaselineRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.BaselineRecord{}, nil
	}
	limit := store.NormalizeLimit(q.Limit, 50, 200)
	args := []any{q.NetworkIDs}
	where := []string{"network_id = ANY($1)"}
	idx := 2
	if q.HostID != "" {
		where = append(where, fmt.Sprintf("host_id = $%d", idx))
		args = append(args, q.HostID)
		idx++
	}
	if q.TargetType != "" {
		where = append(where, fmt.Sprintf("target_type = $%d", idx))
		args = append(args, q.TargetType)
		idx++
	}
	if q.Search != "" {
		where = append(where, fmt.Sprintf("(target ILIKE $%d OR etld_plus_one ILIKE $%d)", idx, idx))
		args = append(args, "%"+q.Search+"%")
		idx++
	}
	if q.ExactTarget != "" {
		where = append(where, fmt.Sprintf("target = $%d", idx))
		args = append(args, q.ExactTarget)
		idx++
	}
	if q.FanoutOnly {
		where = append(where, "signal_sources <> 'dns' AND NOT exempt_only")
	}
	order, offset := "last_seen DESC", q.Offset
	if q.ByID {
		order, offset = "id ASC", 0
		if q.AfterID != "" {
			where = append(where, fmt.Sprintf("id > $%d", idx))
			args = append(args, q.AfterID)
			idx++
		}
	}
	args = append(args, limit, offset)
	rows, err := s.db(ctx).Query(ctx, fmt.Sprintf(`
		SELECT id, network_id, host_id, target_type, target, etld_plus_one, l4_proto, dst_port, signal_sources, first_seen, last_seen, hit_count, bytes_out_total, bytes_in_total, max_flow_duration_sec, beacon_score, exempt_only
		FROM egress_baselines WHERE %s ORDER BY %s LIMIT $%d OFFSET $%d`,
		strings.Join(where, " AND "), order, idx, idx+1), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.BaselineRecord, 0)
	for rows.Next() {
		var r store.BaselineRecord
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.ETLDPlusOne,
			&r.L4Proto, &r.DstPort, &r.SignalSources, &r.FirstSeen, &r.LastSeen, &r.HitCount,
			&r.BytesOutTotal, &r.BytesInTotal, &r.MaxFlowDurationSec, &r.BeaconScore, &r.ExemptOnly); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertActiveReview uses atomic INSERT ... ON CONFLICT targeting the active partial unique index.
func (s *Store) UpsertActiveReview(ctx context.Context, r store.ReviewItemRecord) (bool, *store.ReviewItemRecord, error) {
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = store.NewID()
	}
	if r.Status == "" {
		r.Status = "needs_human"
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	if r.EvidenceJSON == "" {
		r.EvidenceJSON = "{}"
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return false, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if r.HostID, err = lockWriteHost(ctx, tx, r.NetworkID, r.HostID); err != nil {
		return false, nil, err
	}

	var (
		existingID, existingReasons string
		finalRisk                   int
		finalVer, finalOcc          int64
		finalUpdated, finalLastOcc  time.Time
		finalCreated                time.Time
		created                     bool
	)
	err = tx.QueryRow(ctx, `
		INSERT INTO review_items (id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at, last_occurrence_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, 1, $11, $12::jsonb, 1, $13, $14, $14)
		ON CONFLICT (network_id, host_id, target_type, target, l4_proto, dst_port)
		WHERE status IN ('new', 'enriching', 'agent_triaged', 'needs_human')
		DO UPDATE SET
			risk_score = GREATEST(review_items.risk_score, EXCLUDED.risk_score),
			version = review_items.version + 1,
			evidence_digest = CASE WHEN EXCLUDED.risk_score >= review_items.risk_score AND EXCLUDED.evidence_digest != '' THEN EXCLUDED.evidence_digest ELSE review_items.evidence_digest END,
			evidence_json = CASE WHEN EXCLUDED.risk_score >= review_items.risk_score AND EXCLUDED.evidence_json != '{}'::jsonb THEN EXCLUDED.evidence_json ELSE review_items.evidence_json END,
			occurrence_count = review_items.occurrence_count + 1,
			-- Event-time semantics (same as SQLite): the supplied activity
			-- time, never moving backwards for out-of-order observations.
			updated_at = GREATEST(review_items.updated_at, EXCLUDED.updated_at),
			-- Every upsert is a real sighting (occurrence_count + 1).
			-- GREATEST ignores a NULL (pre-0013) value.
			last_occurrence_at = GREATEST(review_items.last_occurrence_at, EXCLUDED.last_occurrence_at)
		RETURNING id, trigger_reasons_json::text, risk_score, version, occurrence_count, updated_at, last_occurrence_at, created_at, (xmax = 0) AS inserted`,
		r.ID, r.NetworkID, r.HostID, r.TargetType, r.Target, r.L4Proto, r.DstPort,
		store.MarshalStringSlice(r.TriggerReasons), r.Status, r.RiskScore, r.EvidenceDigest, r.EvidenceJSON,
		r.CreatedAt.UTC(), r.UpdatedAt.UTC()).
		Scan(&existingID, &existingReasons, &finalRisk, &finalVer, &finalOcc, &finalUpdated, &finalLastOcc, &finalCreated, &created)
	if err != nil {
		return false, nil, err
	}

	mergedReasons := store.MergeStringSlices(store.UnmarshalStringSlice(existingReasons), r.TriggerReasons)
	if !created {
		mergedJSON := store.MarshalStringSlice(mergedReasons)
		if mergedJSON != existingReasons {
			if _, err := tx.Exec(ctx, `UPDATE review_items SET trigger_reasons_json = $1::jsonb WHERE id = $2`, mergedJSON, existingID); err != nil {
				return false, nil, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, nil, err
	}
	out := r
	out.ID = existingID
	out.TriggerReasons = mergedReasons
	out.RiskScore = finalRisk
	out.Version = finalVer
	out.OccurrenceCount = finalOcc
	out.UpdatedAt = finalUpdated.UTC()
	out.CreatedAt = finalCreated.UTC() // the stored row's, not this sighting's
	lo := finalLastOcc.UTC()
	out.LastOccurrenceAt = &lo
	return created, &out, nil
}

func (s *Store) CountActiveReviews(ctx context.Context, networkID, hostID string) (int, error) {
	var cnt int
	err := s.db(ctx).QueryRow(ctx, `
		SELECT COUNT(*) FROM review_items
		WHERE network_id = $1 AND host_id = $2 AND status IN ('new','enriching','agent_triaged','needs_human')`,
		networkID, hostID).Scan(&cnt)
	return cnt, err
}

// pgReviewWhere renders q's filters (excluding pagination); idx is the next
// free placeholder number.
func pgReviewWhere(q store.ReviewQuery) (where []string, args []any, idx int) {
	args = []any{q.NetworkIDs}
	where = []string{"network_id = ANY($1)"}
	idx = 2
	add := func(cond string, v any) {
		where = append(where, fmt.Sprintf(cond, idx))
		args = append(args, v)
		idx++
	}
	if q.HostID != "" {
		add("host_id = $%d", q.HostID)
	}
	if q.Status != "" {
		add("status = $%d", q.Status)
	}
	if len(q.Statuses) > 0 {
		add("status = ANY($%d)", q.Statuses)
	}
	if q.Target != "" {
		add("target = $%d", q.Target)
	}
	if q.TargetType != "" {
		add("target_type = $%d", q.TargetType)
	}
	if q.L4Proto != nil {
		add("l4_proto = $%d", *q.L4Proto)
	}
	if q.DstPort != nil {
		add("dst_port = $%d", *q.DstPort)
	}
	if q.MinRisk > 0 {
		add("risk_score >= $%d", q.MinRisk)
	}
	for _, reason := range q.AllTriggerReasons() {
		add("trigger_reasons_json ? $%d", reason)
	}
	if q.ActiveOnly {
		where = append(where, "status IN ('new', 'enriching', 'agent_triaged', 'needs_human')")
	}
	if q.Role != "" {
		add(store.ReviewHostRoleSQL+" = $%d", q.Role)
	}
	// SQL supersets of the Go-side post filters (ReviewMatchesPost).
	if q.IDSSID != nil {
		where = append(where, "trigger_reasons_json ? 'ids_alert'")
	}
	for _, d := range q.Domains {
		where = append(where, store.ReviewDomainPrefilterSQL(d))
	}
	return where, args, idx
}

func (s *Store) CountReviewItems(ctx context.Context, q store.ReviewQuery) (int, error) {
	if len(q.NetworkIDs) == 0 {
		return 0, nil
	}
	where, args, _ := pgReviewWhere(q)
	if q.NeedsPostFilter() {
		n := 0
		err := s.streamReviews(ctx, where, args, "id ASC", "evidence_json::text", "", func(r store.ReviewItemRecord, name, _ string) bool {
			if store.ReviewMatchesPost(q, r, name) {
				n++
			}
			return true
		})
		return n, err
	}
	var n int
	err := s.db(ctx).QueryRow(ctx, `SELECT COUNT(*) FROM review_items WHERE `+strings.Join(where, " AND "), args...).Scan(&n)
	return n, err
}

func (s *Store) ListReviewItems(ctx context.Context, q store.ReviewQuery) ([]store.ReviewItemRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.ReviewItemRecord{}, nil
	}
	limit := store.NormalizeLimit(q.Limit, 50, 200)
	where, args, idx := pgReviewWhere(q)
	reviewOrder, reviewOffset := "risk_score DESC, updated_at DESC, id DESC", q.Offset
	switch {
	case q.ByID:
		reviewOrder, reviewOffset = "id ASC", 0
		if q.AfterID != "" {
			where = append(where, fmt.Sprintf("id > $%d", idx))
			args = append(args, q.AfterID)
			idx++
		}
	case q.Order == store.ReviewOrderNewest:
		reviewOrder = "created_at DESC, id DESC"
		if q.After != nil {
			reviewOffset = 0
			where = append(where, fmt.Sprintf("(created_at, id) < ($%d, $%d)", idx, idx+1))
			args = append(args, q.After.CreatedAt.UTC(), q.After.ID)
			idx += 2
		}
	default:
		if q.After != nil {
			reviewOffset = 0
			where = append(where, fmt.Sprintf("(risk_score < $%d OR (risk_score = $%d AND (updated_at, id) < ($%d, $%d)))", idx, idx, idx+1, idx+2))
			args = append(args, q.After.RiskScore, q.After.UpdatedAt.UTC(), q.After.ID)
			idx += 3
		}
	}
	out := make([]store.ReviewItemRecord, 0)
	if q.NeedsPostFilter() {
		// Go-side filters: stream candidates in order, paginate after matching.
		skipped := 0
		err := s.streamReviews(ctx, where, args, reviewOrder, "evidence_json::text", "", func(r store.ReviewItemRecord, name, _ string) bool {
			if !store.ReviewMatchesPost(q, r, name) {
				return true
			}
			if skipped < reviewOffset {
				skipped++
				return true
			}
			out = append(out, r)
			return len(out) < limit
		})
		return out, err
	}
	err := s.streamReviews(ctx, where, append(args, limit, reviewOffset), reviewOrder, "evidence_json::text",
		fmt.Sprintf("LIMIT $%d OFFSET $%d", idx, idx+1), func(r store.ReviewItemRecord, _, _ string) bool {
			out = append(out, r)
			return true
		})
	return out, err
}

// streamReviews runs one review_items query (with each row's host display
// name and role bucket) and calls fn per row until it returns false.
// evidenceCol is the SQL expression read into EvidenceJSON.
func (s *Store) streamReviews(ctx context.Context, where []string, args []any, order, evidenceCol, tail string, fn func(r store.ReviewItemRecord, name, role string) bool) error {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json::text, status, risk_score, version, evidence_digest, `+evidenceCol+`, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at,
		       `+store.ReviewHostNameSQL+`, `+store.ReviewHostRoleSQL+`
		FROM review_items WHERE `+strings.Join(where, " AND ")+` ORDER BY `+order+" "+tail, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r store.ReviewItemRecord
		var reasonsRaw, name, role string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &r.CreatedAt, &r.UpdatedAt, &r.ResolvedAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &r.LastOccurrenceAt, &name, &role); err != nil {
			return err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
		if !fn(r, name, role) {
			break
		}
	}
	return rows.Err()
}

// GroupReviews streams every matching review row once (exact counts) into the
// dialect-neutral store.ReviewGrouper.
func (s *Store) GroupReviews(ctx context.Context, q store.ReviewGroupQuery) (*store.ReviewGroupResult, error) {
	if err := store.NormalizeReviewGroupQuery(&q); err != nil {
		return nil, err
	}
	g := store.NewReviewGrouper(q)
	if len(q.NetworkIDs) == 0 {
		return g.Finish(), nil
	}
	rq := q.RowQuery()
	where, args, _ := pgReviewWhere(rq)
	evidence := "''"
	if q.ReadsIDSEvidence() {
		evidence = "CASE WHEN trigger_reasons_json ? 'ids_alert' THEN evidence_json::text ELSE '' END"
	}
	err := s.streamReviews(ctx, where, args, "id ASC", evidence, "", func(r store.ReviewItemRecord, name, role string) bool {
		if store.ReviewMatchesPost(rq, r, name) {
			g.Add(r, name, role)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	return g.Finish(), nil
}

func (s *Store) GetReviewDetail(ctx context.Context, networkIDs []string, reviewID string) (*store.ReviewDetail, error) {
	if len(networkIDs) == 0 {
		return nil, store.ErrNotFound
	}
	var r store.ReviewItemRecord
	var reasonsRaw string
	err := s.db(ctx).QueryRow(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json::text, status, risk_score, version, evidence_digest, evidence_json::text, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at
		FROM review_items WHERE id = $1 AND network_id = ANY($2)`, reviewID, networkIDs).
		Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &r.CreatedAt, &r.UpdatedAt, &r.ResolvedAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &r.LastOccurrenceAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
	host, _ := s.GetHost(ctx, r.NetworkID, r.HostID)
	signals, match, err := s.correlatedSignals(ctx, r, store.ReviewSignalLimit)
	if err != nil {
		return nil, err
	}
	aRows, err := s.db(ctx).Query(ctx, `
		SELECT id, review_item_id, actor_type, actor_id, provider, model_name, prompt_version, evidence_digest, recommended_action, risk_score, confidence, reasoning, evidence_refs_json::text, created_at
		FROM agent_assessments WHERE review_item_id = $1 ORDER BY created_at DESC LIMIT 20`, reviewID)
	if err != nil {
		return nil, err
	}
	defer aRows.Close()
	assessments := make([]store.AssessmentRecord, 0)
	for aRows.Next() {
		var a store.AssessmentRecord
		if err := aRows.Scan(&a.ID, &a.ReviewItemID, &a.ActorType, &a.ActorID, &a.Provider, &a.ModelName,
			&a.PromptVersion, &a.EvidenceDigest, &a.RecommendedAction, &a.RiskScore, &a.Confidence,
			&a.Reasoning, &a.EvidenceRefsJSON, &a.CreatedAt); err != nil {
			return nil, err
		}
		assessments = append(assessments, a)
	}
	resolved, err := s.reverseResolvedDomains(ctx, r, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return &store.ReviewDetail{
		Item:            r,
		Host:            host,
		Assessments:     assessments,
		ExternalSignals: signals,
		Enrichment:      s.lookupEnrichmentForTarget(ctx, r.TargetType, r.Target),

		ExternalSignalsMatch: match,
		ResolvedDomains:      resolved,
	}, nil
}

// pgReverseDNSSQL: args network_id, resolved_ip, observed_at lower bound,
// scan row cap, distinct domain cap.
const pgReverseDNSSQL = `
		SELECT qname, MAX(observed_at) AS last_seen FROM (
			SELECT qname, observed_at FROM dns_observations
			WHERE network_id = $1 AND resolved_ip = $2 AND observed_at >= $3
			ORDER BY observed_at DESC LIMIT $4
		) recent WHERE qname <> '' GROUP BY qname ORDER BY last_seen DESC, qname ASC LIMIT $5`

// reverseResolvedDomains lists the distinct qnames any host of r's network
// resolved to r's raw_ip target within store.ReverseDNSWindow (newest first).
// The inner query is one bounded idx_dns_net_resolved_ip_observed range walk.
func (s *Store) reverseResolvedDomains(ctx context.Context, r store.ReviewItemRecord, now time.Time) ([]string, error) {
	ip, ok := store.ReverseDNSTarget(r)
	if !ok {
		return nil, nil
	}
	rows, err := s.db(ctx).Query(ctx, pgReverseDNSSQL,
		r.NetworkID, ip, now.Add(-store.ReverseDNSWindow), store.ReverseDNSScanRows, store.ReverseDNSMaxDomains)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var q string
		var last time.Time
		if err := rows.Scan(&q, &last); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (s *Store) InsertAssessment(ctx context.Context, a store.AssessmentRecord) error {
	if a.ID == "" {
		a.ID = store.NewID()
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	if a.EvidenceRefsJSON == "" {
		a.EvidenceRefsJSON = "[]"
	}
	_, err := s.db(ctx).Exec(ctx, `
		INSERT INTO agent_assessments (id, review_item_id, actor_type, actor_id, provider, model_name, prompt_version, evidence_digest, recommended_action, risk_score, confidence, reasoning, evidence_refs_json, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14)`,
		a.ID, a.ReviewItemID, a.ActorType, a.ActorID, a.Provider, a.ModelName, a.PromptVersion,
		a.EvidenceDigest, a.RecommendedAction, a.RiskScore, a.Confidence, a.Reasoning,
		a.EvidenceRefsJSON, a.CreatedAt.UTC())
	return err
}

func (s *Store) ListPolicyRules(ctx context.Context, networkIDs []string, scopeType, scopeID string) ([]store.PolicyRuleRecord, error) {
	if len(networkIDs) == 0 {
		return []store.PolicyRuleRecord{}, nil
	}
	args := []any{networkIDs}
	where := []string{"network_id = ANY($1)"}
	idx := 2
	if scopeType != "" {
		where = append(where, fmt.Sprintf("scope_type = $%d", idx))
		args = append(args, scopeType)
		idx++
	}
	if scopeID != "" {
		where = append(where, fmt.Sprintf("scope_id = $%d", idx))
		args = append(args, scopeID)
		idx++
	}
	rows, err := s.db(ctx).Query(ctx, fmt.Sprintf(`
		SELECT `+pgRuleCols+`
		FROM policy_rules WHERE %s ORDER BY created_at DESC LIMIT 200`, strings.Join(where, " AND ")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGRules(rows)
}

func (s *Store) ListActivePolicyRules(ctx context.Context, networkID string, now time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT `+pgRuleCols+`
		FROM policy_rules
		WHERE network_id = $1 AND enabled = TRUE AND revoked_at IS NULL AND expired_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $2)
		ORDER BY created_at DESC`, networkID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPGRules(rows)
}

const pgRuleCols = "id, network_id, scope_type, scope_id, action, match_type, pattern, l4_proto, dst_port, expires_at, created_by, reason, enabled, created_at, revoked_at, kind, expired_at, review_item_id"

func scanPGRules(rows pgx.Rows) ([]store.PolicyRuleRecord, error) {
	out := make([]store.PolicyRuleRecord, 0)
	for rows.Next() {
		var r store.PolicyRuleRecord
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.ScopeType, &r.ScopeID, &r.Action, &r.MatchType, &r.Pattern,
			&r.L4Proto, &r.DstPort, &r.ExpiresAt, &r.CreatedBy, &r.Reason, &r.Enabled, &r.CreatedAt, &r.RevokedAt,
			&r.Kind, &r.ExpiredAt, &r.ReviewItemID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListAuditLog(ctx context.Context, networkIDs []string, limit int) ([]store.PolicyAuditRecord, error) {
	if len(networkIDs) == 0 {
		return []store.PolicyAuditRecord{}, nil
	}
	limit = store.NormalizeLimit(limit, 50, 200)
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, network_id, revision, actor_type, actor_id, token_id, request_id, idempotency_key, action, target_ref, old_value_json::text, new_value_json::text, reason, created_at, assessment_id, proposal_hash
		FROM policy_audit_log WHERE network_id = ANY($1) ORDER BY created_at DESC LIMIT $2`, networkIDs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.PolicyAuditRecord, 0)
	for rows.Next() {
		var r store.PolicyAuditRecord
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.Revision, &r.ActorType, &r.ActorID, &r.TokenID,
			&r.RequestID, &r.IdempotencyKey, &r.Action, &r.TargetRef, &r.OldValueJSON, &r.NewValueJSON,
			&r.Reason, &r.CreatedAt, &r.AssessmentID, &r.ProposalHash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) EnqueueAlert(ctx context.Context, a store.AlertOutboxRecord) (bool, error) {
	if a.ID == "" {
		a.ID = store.NewID()
	}
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	if a.NextAttempt.IsZero() {
		a.NextAttempt = now
	}
	tag, err := s.db(ctx).Exec(ctx, `
		INSERT INTO alert_outbox (id, network_id, review_item_id, dedup_key, severity, title, body, status, attempts, last_error, next_attempt, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $10, 0, '', $8, $9)
		ON CONFLICT (dedup_key) DO NOTHING`,
		a.ID, a.NetworkID, a.ReviewItemID, a.DedupKey, a.Severity, a.Title, a.Body, a.NextAttempt.UTC(), a.CreatedAt.UTC(), store.EnqueueStatus(a.Status))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) ClaimPendingAlerts(ctx context.Context, limit int, now time.Time, lease time.Duration) ([]store.AlertOutboxRecord, error) {
	limit = store.NormalizeLimit(limit, 20, 100)
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		WITH claimed AS (
			SELECT id FROM alert_outbox
			WHERE status = 'pending' AND next_attempt <= $1
			ORDER BY created_at ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE alert_outbox a
		SET next_attempt = $3
		FROM claimed
		WHERE a.id = claimed.id
		RETURNING a.id, a.network_id, a.review_item_id, a.dedup_key, a.severity, a.title, a.body, a.status, a.attempts, a.last_error, a.next_attempt, a.created_at`,
		now.UTC(), limit, now.UTC().Add(lease))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AlertOutboxRecord, 0)
	for rows.Next() {
		var r store.AlertOutboxRecord
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.ReviewItemID, &r.DedupKey, &r.Severity,
			&r.Title, &r.Body, &r.Status, &r.Attempts, &r.LastError, &r.NextAttempt, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, tx.Commit(ctx)
}

func (s *Store) SupersedeAlert(ctx context.Context, dedupKey, reason string) (bool, time.Time, error) {
	// Row-locks against a concurrent claim (FOR UPDATE SKIP LOCKED): the
	// returned next_attempt is the post-claim lease expiry when a dispatcher
	// claimed it first.
	var next time.Time
	err := s.db(ctx).QueryRow(ctx, `
		UPDATE alert_outbox SET status = 'failed', last_error = $1
		WHERE dedup_key = $2 AND status = 'pending'
		RETURNING next_attempt`, "superseded: "+reason, dedupKey).Scan(&next)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	return true, next.UTC(), nil
}

func (s *Store) MarkAlertResult(ctx context.Context, id string, sent bool, errMsg string, nextRetry *time.Time) error {
	now := time.Now().UTC()
	if sent {
		_, err := s.db(ctx).Exec(ctx, `
			UPDATE alert_outbox SET status = 'sent', attempts = attempts + 1, last_error = '', sent_at = $1
			WHERE id = $2 AND (status = 'pending' OR (status = 'failed' AND last_error LIKE 'superseded:%'))`, now, id)
		return err
	}
	if nextRetry != nil {
		_, err := s.db(ctx).Exec(ctx, `
			UPDATE alert_outbox SET status = 'pending', attempts = attempts + 1, last_error = $1, next_attempt = $2
			WHERE id = $3 AND status = 'pending'`, errMsg, nextRetry.UTC(), id)
		return err
	}
	_, err := s.db(ctx).Exec(ctx, `
		UPDATE alert_outbox SET status = 'failed', attempts = attempts + 1, last_error = $1, next_attempt = $2
		WHERE id = $3 AND status = 'pending'`, errMsg, now, id)
	return err
}

func (s *Store) OlderPendingAlert(ctx context.Context, prefixes []string, a store.AlertOutboxRecord) (bool, time.Time, error) {
	if len(prefixes) == 0 {
		return false, time.Time{}, nil
	}
	var next *time.Time
	err := s.db(ctx).QueryRow(ctx, `
		SELECT MIN(next_attempt) FROM alert_outbox
		WHERE status = 'pending' AND (created_at, id) < ($1, $2)
		AND EXISTS (SELECT 1 FROM unnest($3::text[]) p WHERE starts_with(dedup_key, p))`,
		a.CreatedAt.UTC(), a.ID, prefixes).Scan(&next)
	if err != nil {
		return false, time.Time{}, err
	}
	if next == nil {
		return false, time.Time{}, nil
	}
	return true, next.UTC(), nil
}

func (s *Store) DeferAlert(ctx context.Context, id string, next time.Time) error {
	_, err := s.db(ctx).Exec(ctx, `UPDATE alert_outbox SET next_attempt = $1 WHERE id = $2 AND status = 'pending'`, next.UTC(), id)
	return err
}

func (s *Store) PruneRetention(ctx context.Context, cfg config.RetentionConfig, alertDedupWindow time.Duration, now time.Time) (store.RetentionStats, error) {
	var stats store.RetentionStats
	nowUTC := now.UTC()
	var dnsCutoff time.Time
	if cfg.DNSHours > 0 {
		dnsCutoff = nowUTC.Add(-time.Duration(cfg.DNSHours) * time.Hour)
	} else {
		dnsDays := cfg.DNSDays
		if dnsDays <= 0 {
			dnsDays = 7
		}
		dnsCutoff = nowUTC.AddDate(0, 0, -dnsDays)
	}
	flowDays := cfg.FlowDays
	if flowDays <= 0 {
		flowDays = 14
	}
	staleActiveFlowDays := max(flowDays*2, 30)
	sigDays := cfg.ExternalSignalsDays
	if sigDays <= 0 {
		sigDays = 30
	}
	revDays := cfg.ResolvedReviewsDays
	if revDays <= 0 {
		revDays = 90
	}
	batchDays := max(flowDays, 30)
	alertRetention := 30 * 24 * time.Hour
	if alertDedupWindow > 0 && 2*alertDedupWindow > alertRetention {
		alertRetention = 2 * alertDedupWindow
	}

	// Coordinate across replicas with a session-level advisory lock on a dedicated conn.
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return stats, err
	}
	defer conn.Release()

	const pruneLockID int64 = 0x6578697477617265 // "exitware"
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, pruneLockID).Scan(&locked); err != nil {
		return stats, err
	}
	if !locked {
		return stats, nil
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, pruneLockID)
	}()

	const (
		chunkSize      = 5000
		batchChunkSize = 2000
		maxChunks      = 20
	)
	delChunked := func(table, where string, arg any) (int64, error) {
		var total int64
		q := fmt.Sprintf(`DELETE FROM %s WHERE ctid IN (SELECT ctid FROM %s WHERE %s LIMIT %d)`, table, table, where, chunkSize)
		for chunk := 0; chunk < maxChunks; chunk++ {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			tag, err := conn.Exec(ctx, q, arg)
			if err != nil {
				return total, err
			}
			n := tag.RowsAffected()
			total += n
			if n < chunkSize {
				return total, nil
			}
		}
		return total, nil
	}

	if stats.DNSDeleted, err = delChunked("dns_observations", `observed_at < $1`, dnsCutoff); err != nil {
		return stats, err
	}
	closedFlows, err := delChunked("flow_summaries", `state = 'closed' AND ended_at < $1`, nowUTC.AddDate(0, 0, -flowDays))
	if err != nil {
		return stats, err
	}
	staleActiveFlows, err := delChunked("flow_summaries", `state = 'active' AND ended_at < $1`, nowUTC.AddDate(0, 0, -staleActiveFlowDays))
	if err != nil {
		return stats, err
	}
	stats.FlowsDeleted = closedFlows + staleActiveFlows
	if stats.ExternalSignalsDeleted, err = delChunked("external_signals", `observed_at < $1`, nowUTC.AddDate(0, 0, -sigDays)); err != nil {
		return stats, err
	}
	if stats.ResolvedReviewsDeleted, err = delChunked("review_items", `status IN ('approved','denied','suppressed') AND resolved_at IS NOT NULL AND resolved_at < $1`, nowUTC.AddDate(0, 0, -revDays)); err != nil {
		return stats, err
	}

	// Prune old committed ingest_batches per (agent_id, boot_epoch) in deterministic
	// sorted order while locking the epoch's watermark row with FOR UPDATE so concurrent
	// BeginIngestBatch claims serialize against watermark advancement and deletion.
	// Any never-seen gaps below the committed prefix are rejected by the watermark by design.
	batchCutoff := nowUTC.AddDate(0, 0, -batchDays)
	type epochKey struct {
		agentID   string
		bootEpoch string
	}
	// Select only epochs whose earliest extant sequence (MIN(batch_seq)) is actually
	// eligible for pruning so blocked epochs never starve unrelated epochs.
	var epochs []epochKey
	epRows, err := conn.Query(ctx, `
		SELECT b.agent_id, b.boot_epoch
		FROM ingest_batches b
		JOIN (
			SELECT agent_id, boot_epoch, MIN(batch_seq) AS min_seq
			FROM ingest_batches
			GROUP BY agent_id, boot_epoch
		) first_row
		  ON b.agent_id = first_row.agent_id
		 AND b.boot_epoch = first_row.boot_epoch
		 AND b.batch_seq = first_row.min_seq
		WHERE b.status = 'committed' AND b.received_at < $1
		ORDER BY b.agent_id ASC, b.boot_epoch ASC
		LIMIT 64`, batchCutoff)
	if err != nil {
		return stats, err
	}
	for epRows.Next() {
		var ek epochKey
		if err := epRows.Scan(&ek.agentID, &ek.bootEpoch); err != nil {
			epRows.Close()
			return stats, err
		}
		epochs = append(epochs, ek)
	}
	if err := epRows.Err(); err != nil {
		epRows.Close()
		return stats, err
	}
	epRows.Close()

	chunksUsed := 0
	for _, ek := range epochs {
		for chunksUsed < maxChunks {
			if err := ctx.Err(); err != nil {
				return stats, err
			}
			tx, err := conn.Begin(ctx)
			if err != nil {
				return stats, err
			}
			// Create zero watermark row if absent, then lock it before reading prefix.
			if _, err := tx.Exec(ctx, `
				INSERT INTO ingest_batch_watermarks (agent_id, boot_epoch, pruned_through_seq, updated_at)
				VALUES ($1, $2, 0, $3)
				ON CONFLICT (agent_id, boot_epoch) DO NOTHING`,
				ek.agentID, ek.bootEpoch, nowUTC); err != nil {
				_ = tx.Rollback(ctx)
				return stats, err
			}
			var existingWM int64
			if err := tx.QueryRow(ctx, `
				SELECT pruned_through_seq FROM ingest_batch_watermarks
				WHERE agent_id = $1 AND boot_epoch = $2
				FOR UPDATE`,
				ek.agentID, ek.bootEpoch).Scan(&existingWM); err != nil {
				_ = tx.Rollback(ctx)
				return stats, err
			}
			rows, err := tx.Query(ctx, `
				SELECT batch_seq, status, received_at
				FROM ingest_batches
				WHERE agent_id = $1 AND boot_epoch = $2
				ORDER BY batch_seq ASC
				LIMIT $3`, ek.agentID, ek.bootEpoch, batchChunkSize)
			if err != nil {
				_ = tx.Rollback(ctx)
				return stats, err
			}
			var lastSafeSeq int64
			var safeCount int
			for rows.Next() {
				var seq int64
				var status string
				var recvAt time.Time
				if err := rows.Scan(&seq, &status, &recvAt); err != nil {
					rows.Close()
					_ = tx.Rollback(ctx)
					return stats, err
				}
				if status != "committed" || !recvAt.Before(batchCutoff) {
					break
				}
				lastSafeSeq = seq
				safeCount++
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				_ = tx.Rollback(ctx)
				return stats, err
			}
			rows.Close()

			var deleted int64
			if safeCount > 0 {
				if _, err := tx.Exec(ctx, `
					UPDATE ingest_batch_watermarks
					SET pruned_through_seq = GREATEST(pruned_through_seq, $3),
					    updated_at = $4
					WHERE agent_id = $1 AND boot_epoch = $2`,
					ek.agentID, ek.bootEpoch, lastSafeSeq, nowUTC); err != nil {
					_ = tx.Rollback(ctx)
					return stats, err
				}
				tag, err := tx.Exec(ctx, `
					DELETE FROM ingest_batches
					WHERE agent_id = $1 AND boot_epoch = $2 AND batch_seq <= $3`,
					ek.agentID, ek.bootEpoch, lastSafeSeq)
				if err != nil {
					_ = tx.Rollback(ctx)
					return stats, err
				}
				deleted = tag.RowsAffected()
			}
			if err := tx.Commit(ctx); err != nil {
				return stats, err
			}
			chunksUsed++
			stats.IngestBatchesDeleted += deleted
			if safeCount < batchChunkSize {
				break
			}
		}
		if chunksUsed >= maxChunks {
			break
		}
	}

	// Orphan unknown-* GC: provisional per-IP hosts that no longer hold an
	// active address binding and are referenced by no baseline, flow, review,
	// signal, DNS observation, or host-scoped policy rule (history included).
	// Closed bindings are removed by ON DELETE CASCADE.
	if stats.OrphanHostsDeleted, err = s.pruneOrphanHosts(ctx, nowUTC.AddDate(0, 0, -max(flowDays, 7))); err != nil {
		return stats, err
	}

	alertCutoff := nowUTC.Add(-alertRetention)
	sentDeleted, err := delChunked("alert_outbox", `status = 'sent' AND sent_at IS NOT NULL AND sent_at < $1`, alertCutoff)
	if err != nil {
		return stats, err
	}
	failedDeleted, err := delChunked("alert_outbox", `status = 'failed' AND next_attempt < $1`, alertCutoff)
	if err != nil {
		return stats, err
	}
	// Alerts recorded as undelivered without a send attempt (no channel,
	// excluded category, too old) are kept only as long as a dedup key can
	// still recur, so a server without channels does not pile them up.
	undeliveredCutoff := nowUTC.Add(-max(24*time.Hour, 2*alertDedupWindow))
	undeliveredDeleted, err := delChunked("alert_outbox", `status = 'failed' AND last_error LIKE 'undelivered:%' AND next_attempt < $1`, undeliveredCutoff)
	if err != nil {
		return stats, err
	}
	// Alerts included in a sent digest age out like sent ones. Held alerts
	// are kept until a digest takes them.
	digestedDeleted, err := delChunked("alert_outbox", `status = 'digested' AND sent_at IS NOT NULL AND sent_at < $1`, alertCutoff)
	if err != nil {
		return stats, err
	}
	// Finished digest periods age out too, except the latest one, which
	// anchors the next period's start.
	if _, err := delChunked("alert_digests", `status <> 'pending' AND created_at < $1 AND period_end < (SELECT MAX(period_end) FROM alert_digests)`, alertCutoff); err != nil {
		return stats, err
	}
	stats.AlertsDeleted = sentDeleted + failedDeleted + undeliveredDeleted + digestedDeleted
	if stats.NoncesDeleted, err = delChunked("confirmation_nonces", `expires_at < $1`, nowUTC.Add(-24*time.Hour)); err != nil {
		return stats, err
	}
	// External TI decisions are inert once expired (matching already filters
	// expires_at > now); keep a 24h forensic tail, then prune in bounded chunks.
	if stats.ExternalDecisionsDeleted, err = delChunked("external_decisions", `expires_at < $1`, nowUTC.Add(-24*time.Hour)); err != nil {
		return stats, err
	}
	// Note: idempotency_ledger is intentionally NOT pruned so policy write
	// replay and digest-mismatch guarantees remain durable across time.
	return stats, nil
}

// ---- Daily alert digest ----

func (s *Store) HoldAlert(ctx context.Context, id string) error {
	_, err := s.db(ctx).Exec(ctx, `UPDATE alert_outbox SET status = 'held', last_error = '' WHERE id = $1 AND status = 'pending'`, id)
	return err
}

const pgDigestCols = `id, period_key, period_start, period_end, status, item_count, attempts, last_error, next_attempt, lease_until, merged_into, created_at, sent_at`

func pgScanDigest(row pgx.Row) (*store.AlertDigestRecord, error) {
	var d store.AlertDigestRecord
	if err := row.Scan(&d.ID, &d.PeriodKey, &d.PeriodStart, &d.PeriodEnd, &d.Status, &d.ItemCount, &d.Attempts, &d.LastError,
		&d.NextAttempt, &d.LeaseUntil, &d.MergedInto, &d.CreatedAt, &d.SentAt); err != nil {
		return nil, err
	}
	d.PeriodStart, d.PeriodEnd = d.PeriodStart.UTC(), d.PeriodEnd.UTC()
	d.NextAttempt, d.LeaseUntil, d.CreatedAt = d.NextAttempt.UTC(), d.LeaseUntil.UTC(), d.CreatedAt.UTC()
	if d.SentAt != nil {
		t := d.SentAt.UTC()
		d.SentAt = &t
	}
	return &d, nil
}

func (s *Store) OpenAlertDigest(ctx context.Context, p store.DigestPeriod) (*store.AlertDigestRecord, error) {
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Serialise digest creation across servers sharing the database; held
	// alerts written concurrently wait for the next period.
	if _, err := tx.Exec(ctx, `LOCK TABLE alert_digests IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	now, end := p.Now.UTC(), p.End.UTC()
	var n int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM alert_digests WHERE period_key = $1`, p.Key).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, nil
	}
	var total, future int
	var lastEnd *time.Time
	cut := now.Add(store.DigestFutureTolerance)
	if err := tx.QueryRow(ctx, `SELECT COUNT(*), MAX(period_end) FILTER (WHERE period_end <= $1), COUNT(*) FILTER (WHERE period_end > $1) FROM alert_digests`, cut).Scan(&total, &lastEnd, &future); err != nil {
		return nil, err
	}
	rec := store.AlertDigestRecord{
		ID: store.NewID(), PeriodKey: p.Key, PeriodEnd: end, NextAttempt: now,
		LeaseUntil: time.Unix(0, 0).UTC(), CreatedAt: now, IgnoredFuture: future,
	}
	if total == 0 {
		rec.Status, rec.PeriodStart, rec.LastError = "skipped", end, "anchor: digest enabled; held alerts go into the next digest"
	} else {
		if lastEnd != nil && !lastEnd.Before(end) {
			return nil, nil
		}
		var leased int
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM alert_digests WHERE status = 'pending' AND lease_until > $1 AND lease_until <= $2`, now, cut).Scan(&leased); err != nil {
			return nil, err
		}
		if leased > 0 {
			return nil, nil
		}
		if lastEnd != nil {
			rec.PeriodStart = lastEnd.UTC()
		} else {
			rec.PeriodStart = end.Add(-24 * time.Hour) // every earlier row is a clock error
		}
		var minStart *time.Time
		if err := tx.QueryRow(ctx, `SELECT MIN(period_start) FROM alert_digests WHERE status = 'pending' AND period_start <= $1`, cut).Scan(&minStart); err != nil {
			return nil, err
		}
		if minStart != nil {
			rec.PeriodStart = minStart.UTC()
		}
		rec.Status = "pending"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO alert_digests (`+pgDigestCols+`) VALUES ($1, $2, $3, $4, $5, 0, 0, $6, $7, $8, '', $9, NULL)`,
		rec.ID, rec.PeriodKey, rec.PeriodStart, end, rec.Status, rec.LastError, now, rec.LeaseUntil, now); err != nil {
		return nil, err
	}
	if rec.Status == "pending" {
		if _, err := tx.Exec(ctx, `UPDATE alert_digests SET status = 'merged', merged_into = $1, lease_until = $2 WHERE status = 'pending' AND id <> $1`,
			rec.ID, rec.LeaseUntil); err != nil {
			return nil, err
		}
		tag, err := tx.Exec(ctx, `UPDATE alert_outbox SET digest_id = $1 WHERE status = 'held' AND (created_at < $2 OR created_at > $3)`, rec.ID, end, cut)
		if err != nil {
			return nil, err
		}
		rec.ItemCount = int(tag.RowsAffected())
		if rec.ItemCount == 0 {
			rec.Status, rec.LastError = "skipped", "nothing to report"
		}
		if _, err := tx.Exec(ctx, `UPDATE alert_digests SET item_count = $1, status = $2, last_error = $3 WHERE id = $4`,
			rec.ItemCount, rec.Status, rec.LastError, rec.ID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ClaimAlertDigest(ctx context.Context, now time.Time, lease time.Duration) (*store.AlertDigestRecord, error) {
	d, err := pgScanDigest(s.db(ctx).QueryRow(ctx, `
		WITH c AS (
			SELECT id FROM alert_digests
			WHERE status = 'pending' AND next_attempt <= $1 AND lease_until <= $1
			ORDER BY period_end ASC LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE alert_digests d SET lease_until = $2 FROM c WHERE d.id = c.id
		RETURNING d.id, d.period_key, d.period_start, d.period_end, d.status, d.item_count, d.attempts, d.last_error,
			d.next_attempt, d.lease_until, d.merged_into, d.created_at, d.sent_at`,
		now.UTC(), now.UTC().Add(lease)))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

func (s *Store) ListAlertDigestItems(ctx context.Context, digestID string) ([]store.DigestItem, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT a.id, a.network_id, a.review_item_id, a.severity, a.title, a.created_at,
			COALESCE(r.host_id, ''), COALESCE(h.display_name, ''), COALESCE(h.role, ''), COALESCE(h.protected, FALSE),
			COALESCE(r.target_type, ''), COALESCE(r.target, ''), COALESCE(r.l4_proto, ''), COALESCE(r.dst_port, 0),
			COALESCE(r.trigger_reasons_json::text, '[]'), COALESCE(r.evidence_json::text, '{}'), COALESCE(r.risk_score, 0),
			COALESCE(r.status, ''), COALESCE(r.occurrence_count, 0), COALESCE(r.created_at, a.created_at)
		FROM alert_outbox a
		LEFT JOIN review_items r ON r.id = a.review_item_id
		LEFT JOIN hosts h ON h.network_id = r.network_id AND h.id = r.host_id
		WHERE a.digest_id = $1
		ORDER BY a.created_at ASC, a.id ASC`, digestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.DigestItem
	for rows.Next() {
		var it store.DigestItem
		if err := rows.Scan(&it.AlertID, &it.NetworkID, &it.ReviewItemID, &it.Severity, &it.Title, &it.CreatedAt,
			&it.HostID, &it.HostName, &it.HostRole, &it.HostProtected, &it.TargetType, &it.Target, &it.Proto, &it.Port,
			&it.ReasonsJSON, &it.EvidenceJSON, &it.Risk, &it.ReviewStatus, &it.Occurrences, &it.ReviewCreatedAt); err != nil {
			return nil, err
		}
		it.CreatedAt, it.ReviewCreatedAt = it.CreatedAt.UTC(), it.ReviewCreatedAt.UTC()
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *Store) AlertDigestStats(ctx context.Context, start, end time.Time, severities []string) (store.DigestStats, error) {
	var st store.DigestStats
	if err := s.db(ctx).QueryRow(ctx, `SELECT COUNT(*) FROM review_items WHERE status = ANY($1::text[])`, store.ActiveReviewStatuses).Scan(&st.OpenReviews); err != nil {
		return st, err
	}
	if err := s.db(ctx).QueryRow(ctx, `
		SELECT COUNT(*) FROM review_items r
		WHERE r.status = ANY($1::text[])
		  AND COALESCE(r.last_occurrence_at, r.updated_at) >= $2 AND COALESCE(r.last_occurrence_at, r.updated_at) < $3
		  AND NOT EXISTS (SELECT 1 FROM alert_outbox o WHERE o.review_item_id = r.id)`, store.ActiveReviewStatuses, start.UTC(), end.UTC()).Scan(&st.ConsoleOnly); err != nil {
		return st, err
	}
	if len(severities) == 0 {
		return st, nil
	}
	rows, err := s.db(ctx).Query(ctx, `
		SELECT id, network_id, review_item_id, dedup_key, severity, title, status, created_at, sent_at
		FROM alert_outbox
		WHERE status = 'sent' AND review_item_id <> '' AND sent_at >= $1 AND sent_at < $2 AND severity = ANY($3::text[])
		ORDER BY sent_at ASC, id ASC`, start.UTC(), end.UTC(), severities)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var a store.AlertOutboxRecord
		if err := rows.Scan(&a.ID, &a.NetworkID, &a.ReviewItemID, &a.DedupKey, &a.Severity, &a.Title, &a.Status, &a.CreatedAt, &a.SentAt); err != nil {
			return st, err
		}
		a.CreatedAt = a.CreatedAt.UTC()
		if a.SentAt != nil {
			t := a.SentAt.UTC()
			a.SentAt = &t
		}
		st.Immediate = append(st.Immediate, a)
	}
	return st, rows.Err()
}

func (s *Store) MarkAlertDigestResult(ctx context.Context, id string, sent bool, errMsg string, next time.Time) error {
	now := time.Now().UTC()
	epoch := time.Unix(0, 0).UTC()
	if !sent {
		_, err := s.db(ctx).Exec(ctx, `UPDATE alert_digests SET attempts = attempts + 1, last_error = $1, next_attempt = $2, lease_until = $3 WHERE id = $4 AND status = 'pending'`,
			errMsg, next.UTC(), epoch, id)
		return err
	}
	tx, err := s.db(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE alert_digests SET status = 'sent', attempts = attempts + 1, last_error = $4, sent_at = $1, lease_until = $2 WHERE id = $3`, now, epoch, id, errMsg); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_outbox SET status = 'digested', sent_at = $1 WHERE digest_id = $2 AND status = 'held'`, now, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) RecentFlowNames(ctx context.Context, networkID, hostID, dstIP, proto string, dstPort int, since, until time.Time) ([]string, error) {
	rows, err := s.db(ctx).Query(ctx, `
		SELECT sni, http_host, matched_domain
		FROM flow_summaries
		WHERE network_id = $1 AND dst_ip = $2 AND host_id = $3 AND l4_proto = $4 AND dst_port = $5
		  AND started_at >= $6 AND started_at <= $7
		  AND (sni <> '' OR http_host <> '' OR matched_domain <> '')
		GROUP BY sni, http_host, matched_domain
		ORDER BY MAX(started_at) DESC
		LIMIT 50`, networkID, dstIP, hostID, proto, dstPort, since.UTC(), until.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names store.NameSet
	for rows.Next() {
		var sni, hh, md string
		if err := rows.Scan(&sni, &hh, &md); err != nil {
			return nil, err
		}
		names.Add(sni, hh, md)
	}
	return names.List(), rows.Err()
}
