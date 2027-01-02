package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

type Store struct {
	writer *sql.DB
	reader *sql.DB
	gc     store.GCCursor
}

func Open(ctx context.Context, cfg config.DatabaseConfig) (*Store, error) {
	syncMode := strings.ToUpper(strings.TrimSpace(cfg.SQLiteSyncMode))
	if syncMode != "NORMAL" {
		syncMode = "FULL"
	}

	dsn := cfg.DSN
	if !strings.HasPrefix(dsn, "file:") && dsn != ":memory:" {
		if dir := filepath.Dir(dsn); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("mkdir sqlite dir: %w", err)
			}
		}
	}

	connDSN := buildDSN(dsn, syncMode)
	writer, err := sql.Open("sqlite", connDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	writer.SetConnMaxLifetime(0)

	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("ping sqlite writer: %w", err)
	}

	reader := writer
	if dsn != ":memory:" && !strings.Contains(dsn, "mode=memory") {
		r, err := sql.Open("sqlite", connDSN)
		if err != nil {
			_ = writer.Close()
			return nil, fmt.Errorf("open sqlite reader: %w", err)
		}
		maxReads := cfg.MaxOpenConns
		if maxReads <= 0 {
			maxReads = 8
		}
		r.SetMaxOpenConns(maxReads)
		r.SetMaxIdleConns(maxReads)
		if err := r.PingContext(ctx); err != nil {
			_ = r.Close()
			_ = writer.Close()
			return nil, fmt.Errorf("ping sqlite reader: %w", err)
		}
		reader = r
	}

	return &Store{writer: writer, reader: reader}, nil
}

type batchTxKey struct{}

type queryRower interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) readExec(ctx context.Context) queryRower {
	if tx, ok := ctx.Value(batchTxKey{}).(*sql.Tx); ok && tx != nil {
		return tx
	}
	return s.reader
}

func buildDSN(raw, syncMode string) string {
	base := raw
	if !strings.HasPrefix(base, "file:") && base != ":memory:" {
		base = "file:" + base
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	params := url.Values{}
	params.Add("_pragma", "journal_mode(WAL)")
	params.Add("_pragma", "foreign_keys(ON)")
	params.Add("_pragma", "busy_timeout(5000)")
	params.Add("_pragma", "synchronous("+syncMode+")")
	params.Add("_pragma", "cache_size(-32768)")           // 32 MiB page cache per connection
	params.Add("_pragma", "temp_store(MEMORY)")           // keep temp B-trees/sorts in RAM
	params.Add("_pragma", "mmap_size(134217728)")         // 128 MiB mmap for fast index reads
	params.Add("_pragma", "wal_autocheckpoint(2000)")     // ~8 MiB WAL checkpoint interval
	params.Add("_pragma", "journal_size_limit(67108864)") // cap WAL file size at 64 MiB
	params.Add("_txlock", "immediate")
	return base + sep + params.Encode()
}

func (s *Store) Driver() string { return "sqlite" }

func (s *Store) Close() error {
	if s.writer != nil {
		_, _ = s.writer.Exec("PRAGMA optimize")
		_, _ = s.writer.Exec("PRAGMA wal_checkpoint(PASSIVE)")
	}
	var err1 error
	if s.reader != nil && s.reader != s.writer {
		err1 = s.reader.Close()
	}
	err2 := s.writer.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// WithBatchTx executes fn inside a single BEGIN IMMEDIATE write transaction on s.writer.
// All store reads and writes using the passed ctx share that transaction, collapsing
// hundreds of per-event commits/fsyncs into one atomic commit.
func (s *Store) WithBatchTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if tx, ok := ctx.Value(batchTxKey{}).(*sql.Tx); ok && tx != nil {
		return fn(ctx)
	}
	var tx *sql.Tx
	var err error
	for attempt := 0; attempt < 6; attempt++ {
		tx, err = s.writer.BeginTx(ctx, nil)
		if err == nil {
			break
		}
		if !isBusyErr(err) {
			return err
		}
		time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
	}
	if err != nil {
		return err
	}
	txCtx := context.WithValue(ctx, batchTxKey{}, tx)
	if err := fn(txCtx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func isBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

func (s *Store) withWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if tx, ok := ctx.Value(batchTxKey{}).(*sql.Tx); ok && tx != nil {
		return fn(tx)
	}
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			if isBusyErr(err) {
				lastErr = err
				time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
				continue
			}
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			if isBusyErr(err) {
				lastErr = err
				time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
				continue
			}
			return err
		}
		if err := tx.Commit(); err != nil {
			if isBusyErr(err) {
				lastErr = err
				time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
				continue
			}
			return err
		}
		return nil
	}
	return lastErr
}

// Migrate applies pending embedded SQLite migrations in one transaction on the
// dedicated writer connection.
//
// Some migrations rebuild a parent table (CREATE x_new / INSERT SELECT / DROP x /
// RENAME x_new TO x). With foreign_keys=ON the DROP would cascade-delete every
// child row (host_address_bindings, host_mac_aliases), and PRAGMA foreign_keys is
// a no-op inside a transaction, so enforcement is switched off on the pinned
// writer connection BEFORE the transaction begins, PRAGMA foreign_key_check must
// return zero rows before commit, and enforcement is restored afterwards on the
// same connection (success or failure).
func (s *Store) Migrate(ctx context.Context) (retErr error) {
	entries, err := fs.Glob(store.MigrationsFS, "migrations/sqlite/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(entries)

	conn, err := s.writer.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return fmt.Errorf("disable sqlite foreign keys for migration: %w", err)
	}
	defer func() {
		if _, err := conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`); err != nil {
			// Never hand a connection without FK enforcement back to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			if retErr == nil {
				retErr = fmt.Errorf("restore sqlite foreign keys after migration: %w", err)
			}
		}
	}()

	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		err := s.migrateOnConn(ctx, conn, entries)
		if err == nil {
			return nil
		}
		if !isBusyErr(err) {
			return err
		}
		lastErr = err
		time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
	}
	return lastErr
}

func (s *Store) migrateOnConn(ctx context.Context, conn *sql.Conn, entries []string) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			sha256 TEXT NOT NULL,
			applied_at TEXT NOT NULL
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
		err = tx.QueryRowContext(ctx, `SELECT sha256 FROM schema_migrations WHERE version = ?`, version).Scan(&existing)
		if err == nil {
			if existing != sum {
				return fmt.Errorf("%w: %s", store.ErrMigrationDrift, version)
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var preserved []schemaObject
		if table, ok := tableRebuildMigrations[version]; ok {
			if preserved, err = captureTableObjects(ctx, tx, table); err != nil {
				return fmt.Errorf("apply sqlite migration %s: %w", version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			return fmt.Errorf("apply sqlite migration %s: %w", version, err)
		}
		if err := restoreTableObjects(ctx, tx, preserved); err != nil {
			return fmt.Errorf("apply sqlite migration %s: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, sha256, applied_at) VALUES (?, ?, ?)`,
			version, sum, store.FormatTime(time.Now().UTC()),
		); err != nil {
			return err
		}
	}
	if err := checkForeignKeys(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// tableRebuildMigrations maps migrations that rebuild a table (CREATE x_new /
// INSERT SELECT / DROP x / RENAME x_new TO x) to that table. DROP TABLE also
// drops every trigger and index attached to it; the migration recreates only
// the stock indexes, so any other (operator-added) trigger or index is
// captured from sqlite_master before the migration and recreated verbatim
// afterwards in the same transaction. If one cannot be recreated the whole
// migration rolls back (fail closed).
var tableRebuildMigrations = map[string]string{
	"0011_k8s_pod_source.sql":               "host_address_bindings",
	"0012_triage_p1_indexes_and_prefix.sql": "signal_suppressions",
	"0017_alert_digest.sql":                 "alert_outbox",
}

type schemaObject struct{ typ, name, sql string }

func captureTableObjects(ctx context.Context, tx *sql.Tx, table string) ([]schemaObject, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT type, name, sql FROM sqlite_master
		WHERE tbl_name = ? AND type IN ('index', 'trigger') AND sql IS NOT NULL
		ORDER BY CASE type WHEN 'index' THEN 0 ELSE 1 END, name`, table)
	if err != nil {
		return nil, fmt.Errorf("capture %s triggers/indexes: %w", table, err)
	}
	defer rows.Close()
	var out []schemaObject
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.typ, &o.name, &o.sql); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func restoreTableObjects(ctx context.Context, tx *sql.Tx, objs []schemaObject) error {
	for _, o := range objs {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = ? AND name = ?`, o.typ, o.name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue // recreated by the migration itself (stock index)
		}
		if _, err := tx.ExecContext(ctx, o.sql); err != nil {
			return fmt.Errorf("recreate %s %s after table rebuild: %w", o.typ, o.name, err)
		}
	}
	return nil
}

// checkForeignKeys fails when PRAGMA foreign_key_check reports any violation.
func checkForeignKeys(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("sqlite foreign_key_check: %w", err)
	}
	defer rows.Close()
	var violations []string
	for rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fkid int64
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return fmt.Errorf("sqlite foreign_key_check scan: %w", err)
		}
		if len(violations) < 10 {
			violations = append(violations, fmt.Sprintf("%s(rowid=%v)->%s", table, rowid.Int64, parent))
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite foreign_key_check: %w", err)
	}
	if len(violations) > 0 {
		return fmt.Errorf("sqlite migration left foreign key violations: %s", strings.Join(violations, ", "))
	}
	return nil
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
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO agents (id, network_id, name, role, desired_revision, installed_revision, acked_revision, last_heartbeat_at, health_json, heartbeat_seq)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
			ON CONFLICT(id) DO UPDATE SET
				network_id = excluded.network_id,
				name = excluded.name,
				role = excluded.role,
				desired_revision = MAX(agents.desired_revision, excluded.desired_revision),
				installed_revision = MAX(agents.installed_revision, excluded.installed_revision),
				acked_revision = MAX(agents.acked_revision, excluded.acked_revision),
				last_heartbeat_at = excluded.last_heartbeat_at,
				health_json = excluded.health_json,
				heartbeat_seq = agents.heartbeat_seq + 1
		`, a.ID, a.NetworkID, a.Name, a.Role, a.DesiredRevision, a.InstalledRevision, a.AckedRevision, store.FormatTime(a.LastHeartbeatAt), a.HealthJSON)
		return err
	})
}

func (s *Store) ListAgents(ctx context.Context, networkIDs []string) ([]store.AgentRecord, error) {
	if len(networkIDs) == 0 {
		return []store.AgentRecord{}, nil
	}
	ph, args := inClause(networkIDs)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, network_id, name, role, desired_revision, installed_revision, acked_revision, last_heartbeat_at, health_json,
			lost_at, lost_last_heartbeat_at, heartbeat_seq, lost_heartbeat_seq
		FROM agents WHERE network_id IN (`+ph+`) ORDER BY id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.AgentRecord, 0)
	for rows.Next() {
		var r store.AgentRecord
		var ts string
		var lostAt, lostHB sql.NullString
		var lostSeq sql.NullInt64
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.Name, &r.Role, &r.DesiredRevision, &r.InstalledRevision, &r.AckedRevision, &ts, &r.HealthJSON, &lostAt, &lostHB, &r.HeartbeatSeq, &lostSeq); err != nil {
			return nil, err
		}
		if lostSeq.Valid {
			v := lostSeq.Int64
			r.LostHeartbeatSeq = &v
		}
		r.LastHeartbeatAt = store.ParseTime(ts)
		if lostAt.Valid && lostAt.String != "" {
			t := store.ParseTime(lostAt.String)
			r.LostAt = &t
		}
		if lostHB.Valid && lostHB.String != "" {
			t := store.ParseTime(lostHB.String)
			r.LostLastHeartbeatAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) MarkAgentLost(ctx context.Context, agentID string, silentBefore, lostAt time.Time) (bool, error) {
	var changed bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE agents SET lost_at = ?, lost_last_heartbeat_at = last_heartbeat_at, lost_heartbeat_seq = heartbeat_seq
			WHERE id = ? AND lost_at IS NULL AND last_heartbeat_at < ?`,
			store.FormatTime(lostAt), agentID, store.FormatTime(silentBefore))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
		return nil
	})
	return changed, err
}

func (s *Store) ClearAgentLost(ctx context.Context, agentID string, force bool) (bool, error) {
	var changed bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE agents SET lost_at = NULL, lost_last_heartbeat_at = NULL, lost_heartbeat_seq = NULL
			WHERE id = ? AND lost_at IS NOT NULL
			  AND (? OR lost_heartbeat_seq IS NULL OR heartbeat_seq <> lost_heartbeat_seq)`,
			agentID, force)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
		return nil
	})
	return changed, err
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
	prot := 0
	if h.Protected {
		prot = 1
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO network_state (network_id, state_version) VALUES (?, 0) ON CONFLICT(network_id) DO NOTHING`, h.NetworkID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO hosts (id, network_id, display_name, role, mode, protected, agent_autonomy, notes, created_at, updated_at, context_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(network_id, id) DO UPDATE SET
				context_json = CASE WHEN hosts.context_version > 0 THEN hosts.context_json ELSE excluded.context_json END,
				display_name = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' THEN hosts.display_name ELSE excluded.display_name END,
				role = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' THEN hosts.role ELSE excluded.role END,
				mode = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' THEN hosts.mode ELSE excluded.mode END,
				protected = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' THEN hosts.protected ELSE excluded.protected END,
				agent_autonomy = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' THEN hosts.agent_autonomy ELSE excluded.agent_autonomy END,
				notes = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' OR hosts.context_version > 0 THEN hosts.notes ELSE excluded.notes END,
				updated_at = CASE WHEN hosts.mode_locked = 1 OR hosts.name_source = 'operator' THEN hosts.updated_at ELSE excluded.updated_at END
		`, h.ID, h.NetworkID, h.DisplayName, h.Role, h.Mode, prot, h.AgentAutonomy, h.Notes, store.FormatTime(h.CreatedAt), store.FormatTime(h.UpdatedAt), store.HostContextText(h.Context))
		return err
	})
}

func (s *Store) GetHost(ctx context.Context, networkID, hostID string) (*store.HostRecord, error) {
	h, err := scanSQLiteHost(s.readExec(ctx).QueryRowContext(ctx, `SELECT `+sqliteHostCols+` FROM hosts WHERE network_id = ? AND id = ?`, networkID, hostID))
	if errors.Is(err, sql.ErrNoRows) {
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
	ph, args := inClause(networkIDs)
	args = append(args, limit)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT h.id, h.network_id, h.display_name, h.role, h.mode, h.protected, h.agent_autonomy, h.notes, h.name_source, h.created_at, h.updated_at, h.context_version, h.l7_inspect,
		       (SELECT COUNT(*) FROM egress_baselines b WHERE b.network_id = h.network_id AND b.host_id = h.id) AS baseline_cnt,
		       (SELECT COUNT(*) FROM review_items r WHERE r.network_id = h.network_id AND r.host_id = h.id AND r.status IN ('new','enriching','agent_triaged','needs_human')) AS pending_cnt
		FROM hosts h
		WHERE h.network_id IN (`+ph+`)
		ORDER BY pending_cnt DESC, h.id ASC
		LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.HostSummary, 0)
	for rows.Next() {
		var hs store.HostSummary
		var prot int
		var cAt, uAt string
		if err := rows.Scan(&hs.ID, &hs.NetworkID, &hs.DisplayName, &hs.Role, &hs.Mode, &prot, &hs.AgentAutonomy, &hs.Notes, &hs.NameSource, &cAt, &uAt, &hs.ContextVersion, &hs.L7Inspect, &hs.BaselineCount, &hs.PendingReviews); err != nil {
			return nil, err
		}
		hs.Protected = prot == 1
		hs.CreatedAt = store.ParseTime(cAt)
		hs.UpdatedAt = store.ParseTime(uAt)
		out = append(out, hs)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		ipRows, err := s.readExec(ctx).QueryContext(ctx, `
			SELECT ip FROM host_address_bindings
			WHERE network_id = ? AND host_id = ? AND valid_to IS NULL
			ORDER BY ip ASC`, out[i].NetworkID, out[i].ID)
		if err != nil {
			return nil, err
		}
		for ipRows.Next() {
			var ip string
			if err := ipRows.Scan(&ip); err == nil {
				out[i].ActiveIPs = append(out[i].ActiveIPs, ip)
			}
		}
		_ = ipRows.Close()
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
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		// A savepoint makes the whole binding atomic even inside an outer ingest
		// batch transaction that swallows ErrOverlapBinding: a rejected binding
		// never leaves provisional history deleted or intervals truncated.
		if _, err := tx.ExecContext(ctx, `SAVEPOINT bind_addr`); err != nil {
			return err
		}
		if err := bindAddressTx(ctx, tx, b); err != nil {
			_, _ = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT bind_addr`)
			_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT bind_addr`)
			return err
		}
		_, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT bind_addr`)
		return err
	})
}

func bindAddressTx(ctx context.Context, tx *sql.Tx, b store.AddressBinding) error {
	hostID, err := resolveWriteHost(ctx, tx, b.NetworkID, b.HostID)
	if err != nil {
		return err
	}
	b.HostID = hostID
	newFrom := store.FormatTime(b.ValidFrom)
	var newTo any
	if b.ValidTo != nil {
		newTo = store.FormatTime(*b.ValidTo)
	}

	var sameID, sameFrom, sameSource, sameMAC string
	err = tx.QueryRowContext(ctx, `
		SELECT id, valid_from, source, COALESCE(mac, '') FROM host_address_bindings
		WHERE network_id = ? AND ip = ? AND host_id = ? AND valid_to IS NULL`,
		b.NetworkID, b.IP, b.HostID).Scan(&sameID, &sameFrom, &sameSource, &sameMAC)
	if err == nil && b.ValidTo == nil {
		if store.CanExtendOpenBackward(b, sameSource, sameMAC, store.ParseTime(sameFrom)) {
			return extendOpenBindingTx(ctx, tx, b, sameID, sameFrom, newFrom)
		}
		return nil
	}

	// Provenance preflight (before any mutation): never displace or overlap an
	// open binding owned by a higher-provenance host.
	inRank, err := sqliteHostRank(ctx, tx, b.NetworkID, b.HostID, b.Source)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT x.host_id, x.source, COALESCE(h.protected, 0), COALESCE(h.mode_locked, 0), COALESCE(h.name_source, 'config')
		FROM host_address_bindings x
		LEFT JOIN hosts h ON h.network_id = x.network_id AND h.id = x.host_id
		WHERE x.network_id = ? AND x.ip = ? AND x.host_id <> ? AND x.valid_to IS NULL`,
		b.NetworkID, b.IP, b.HostID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var hid, src, ns string
		var prot, locked int
		if err := rows.Scan(&hid, &src, &prot, &locked, &ns); err != nil {
			rows.Close()
			return err
		}
		if store.BindingRank(hid, src, prot == 1, locked == 1, ns) > inRank {
			rows.Close()
			return store.ErrBindingPrecedence
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}

	if b.SupersedeProvisional && b.ValidTo == nil {
		// Provisional unknown-* bindings that start at/after the new binding
		// were only ever a guess for an interval the new binding fully
		// covers: drop them. Closed ones straddling newFrom are truncated.
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = ? AND ip = ? AND host_id <> ? AND host_id LIKE 'unknown-%' AND valid_from >= ?`,
			b.NetworkID, b.IP, b.HostID, newFrom); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE host_address_bindings SET valid_to = ?
			WHERE network_id = ? AND ip = ? AND host_id <> ? AND host_id LIKE 'unknown-%'
			  AND valid_from < ? AND valid_to IS NOT NULL AND valid_to > ?`,
			newFrom, b.NetworkID, b.IP, b.HostID, newFrom, newFrom); err != nil {
			return err
		}
	}
	if b.Source == store.SourceK8sPod && b.ValidTo == nil {
		// Pod IP recycling (the CNI handed workload A's address to workload
		// B): another host's k8s_pod binding starting at/after newFrom is
		// dropped and a closed one straddling newFrom is truncated, keeping
		// [valid_from, valid_to) intervals disjoint. Open ones starting
		// earlier are closed at newFrom below (rank preflight passed).
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = ? AND ip = ? AND host_id <> ? AND source = ? AND valid_from >= ?`,
			b.NetworkID, b.IP, b.HostID, store.SourceK8sPod, newFrom); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE host_address_bindings SET valid_to = ?
			WHERE network_id = ? AND ip = ? AND host_id <> ? AND source = ?
			  AND valid_from < ? AND valid_to IS NOT NULL AND valid_to > ?`,
			newFrom, b.NetworkID, b.IP, b.HostID, store.SourceK8sPod, newFrom, newFrom); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE host_address_bindings
		SET valid_to = ?
		WHERE network_id = ? AND ip = ? AND valid_to IS NULL AND valid_from < ?`,
		newFrom, b.NetworkID, b.IP, newFrom); err != nil {
		return err
	}

	var overlapCnt int
	if b.ValidTo == nil {
		err = tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM host_address_bindings
			WHERE network_id = ? AND ip = ?
			  AND (valid_to IS NULL OR valid_to > ?)`,
			b.NetworkID, b.IP, newFrom).Scan(&overlapCnt)
	} else {
		err = tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM host_address_bindings
			WHERE network_id = ? AND ip = ?
			  AND valid_from < ? AND (valid_to IS NULL OR valid_to > ?)`,
			b.NetworkID, b.IP, newTo, newFrom).Scan(&overlapCnt)
	}
	if err != nil {
		return err
	}
	if overlapCnt > 0 {
		return store.ErrOverlapBinding
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO host_address_bindings (id, network_id, ip, host_id, mac, source, valid_from, valid_to)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		b.ID, b.NetworkID, b.IP, b.HostID, b.MAC, b.Source, newFrom, newTo)
	return err
}

// extendOpenBindingTx moves the owner's open binding (sameID, starting at
// sameFrom) back to newFrom when no other non-provisional binding of the IP
// overlaps [newFrom, sameFrom); otherwise it is a no-op. Provisional
// unknown-* bindings in the gap are dropped / truncated when
// SupersedeProvisional is set (else they block the extension too).
func extendOpenBindingTx(ctx context.Context, tx *sql.Tx, b store.AddressBinding, sameID, sameFrom, newFrom string) error {
	provisional := ""
	if b.SupersedeProvisional {
		provisional = ` AND host_id NOT LIKE 'unknown-%'`
	}
	var blocking int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM host_address_bindings
		WHERE network_id = ? AND ip = ? AND id <> ?
		  AND valid_from < ? AND (valid_to IS NULL OR valid_to > ?)`+provisional,
		b.NetworkID, b.IP, sameID, sameFrom, newFrom).Scan(&blocking); err != nil {
		return err
	}
	if blocking > 0 {
		return nil
	}
	if b.SupersedeProvisional {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM host_address_bindings
			WHERE network_id = ? AND ip = ? AND id <> ? AND host_id LIKE 'unknown-%'
			  AND valid_from >= ? AND valid_from < ?`,
			b.NetworkID, b.IP, sameID, newFrom, sameFrom); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE host_address_bindings SET valid_to = ?
			WHERE network_id = ? AND ip = ? AND id <> ? AND host_id LIKE 'unknown-%'
			  AND valid_from < ? AND valid_to IS NOT NULL AND valid_to > ?`,
			newFrom, b.NetworkID, b.IP, sameID, newFrom, newFrom); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE host_address_bindings SET valid_from = ? WHERE id = ?`, newFrom, sameID)
	return err
}

func (s *Store) ResolveHostAt(ctx context.Context, networkID, ip string, at time.Time) (*store.HostRecord, error) {
	ts := store.FormatTime(at.UTC())
	var h store.HostRecord
	var prot int
	var cAt, uAt string
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT h.id, h.network_id, h.display_name, h.role, h.mode, h.protected, h.agent_autonomy, h.notes, h.created_at, h.updated_at
		FROM host_address_bindings b
		JOIN hosts h ON h.network_id = b.network_id AND h.id = b.host_id
		WHERE b.network_id = ? AND b.ip = ?
		  AND b.valid_from <= ? AND (b.valid_to IS NULL OR b.valid_to > ?)
		ORDER BY b.valid_from DESC
		LIMIT 1`, networkID, ip, ts, ts).
		Scan(&h.ID, &h.NetworkID, &h.DisplayName, &h.Role, &h.Mode, &prot, &h.AgentAutonomy, &h.Notes, &cAt, &uAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	h.Protected = prot == 1
	h.CreatedAt = store.ParseTime(cAt)
	h.UpdatedAt = store.ParseTime(uAt)
	return &h, nil
}

func (s *Store) BeginIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64, payloadSHA256 string, recordCount int) (bool, error) {
	var dup bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var prunedThrough int64
		wmErr := tx.QueryRowContext(ctx, `
			SELECT pruned_through_seq FROM ingest_batch_watermarks
			WHERE agent_id = ? AND boot_epoch = ?`,
			agentID, bootEpoch).Scan(&prunedThrough)
		if wmErr == nil && batchSeq <= prunedThrough {
			return store.ErrBatchPruned
		}
		if wmErr != nil && !errors.Is(wmErr, sql.ErrNoRows) {
			return wmErr
		}
		var existingHash, status string
		err := tx.QueryRowContext(ctx, `
			SELECT payload_sha256, status FROM ingest_batches
			WHERE agent_id = ? AND boot_epoch = ? AND batch_seq = ?`,
			agentID, bootEpoch, batchSeq).Scan(&existingHash, &status)
		if err == nil {
			if existingHash != payloadSHA256 {
				return store.ErrPayloadMismatch
			}
			if status == "committed" {
				dup = true
				return nil
			}
			return store.ErrBatchInProgress
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO ingest_batches (agent_id, boot_epoch, batch_seq, payload_sha256, record_count, status, received_at)
			VALUES (?, ?, ?, ?, ?, 'in_progress', ?)`,
			agentID, bootEpoch, batchSeq, payloadSHA256, recordCount, store.FormatTime(time.Now().UTC()))
		return err
	})
	return dup, err
}

func (s *Store) CommitIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE ingest_batches SET status = 'committed', committed_at = ?
			WHERE agent_id = ? AND boot_epoch = ? AND batch_seq = ?`,
			store.FormatTime(time.Now().UTC()), agentID, bootEpoch, batchSeq)
		return err
	})
}

func (s *Store) AbortIngestBatch(ctx context.Context, agentID, bootEpoch string, batchSeq int64) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			DELETE FROM ingest_batches
			WHERE agent_id = ? AND boot_epoch = ? AND batch_seq = ? AND status = 'in_progress'`,
			agentID, bootEpoch, batchSeq)
		return err
	})
}

func (s *Store) InsertDNSObservation(ctx context.Context, obs store.DNSObservationRecord) error {
	if obs.ID == "" {
		obs.ID = store.NewID()
	}
	if obs.CNAMEJSON == "" {
		obs.CNAMEJSON = "[]"
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var err error
		if obs.HostID, err = resolveWriteHost(ctx, tx, obs.NetworkID, obs.HostID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO dns_observations (id, agent_id, network_id, host_id, client_ip, resolver_ip, sensor_source, qname, rrtype, rcode, resolved_ip, cname_chain_json, dns_ttl_sec, observed_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			obs.ID, obs.AgentID, obs.NetworkID, obs.HostID, obs.ClientIP, obs.ResolverIP, obs.SensorSource,
			obs.QName, obs.RRType, obs.RCode, obs.ResolvedIP, obs.CNAMEJSON, obs.DNSTTLSec,
			store.FormatTime(obs.ObservedAt), store.FormatTime(obs.ExpiresAt))
		return err
	})
}

func (s *Store) LookupRecentDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]store.DNSObservationRecord, error) {
	// A 30s grace past expires_at absorbs short-TTL (e.g. TTL=0/1 cached
	// resolver answers) and client socket-open lag.
	return s.lookupDNS(ctx, networkID, hostID, resolvedIP, at, maxLookback, store.FormatTime(at.UTC().Add(-30*time.Second)))
}

func (s *Store) LookupStaleDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration) ([]store.DNSObservationRecord, error) {
	return s.lookupDNS(ctx, networkID, hostID, resolvedIP, at, maxLookback, "")
}

// lookupDNS returns the host's answers for resolvedIP observed within
// maxLookback before at (+5s clock skew for out-of-order EVE timestamps),
// newest first; expiryGrace, when not empty, also requires expires_at >= it.
func (s *Store) lookupDNS(ctx context.Context, networkID, hostID, resolvedIP string, at time.Time, maxLookback time.Duration, expiryGrace string) ([]store.DNSObservationRecord, error) {
	since := store.FormatTime(at.UTC().Add(-maxLookback))
	until := store.FormatTime(at.UTC().Add(5 * time.Second))
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, agent_id, network_id, host_id, client_ip, resolver_ip, sensor_source, qname, rrtype, rcode, resolved_ip, cname_chain_json, dns_ttl_sec, observed_at, expires_at
		FROM dns_observations
		WHERE network_id = ? AND host_id = ? AND resolved_ip = ?
		  AND observed_at >= ? AND observed_at <= ?
		  AND (? = '' OR expires_at >= ?)
		ORDER BY observed_at DESC, id DESC
		LIMIT 10`, networkID, hostID, resolvedIP, since, until, expiryGrace, expiryGrace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.DNSObservationRecord, 0)
	for rows.Next() {
		var r store.DNSObservationRecord
		var oAt, eAt string
		if err := rows.Scan(&r.ID, &r.AgentID, &r.NetworkID, &r.HostID, &r.ClientIP, &r.ResolverIP, &r.SensorSource,
			&r.QName, &r.RRType, &r.RCode, &r.ResolvedIP, &r.CNAMEJSON, &r.DNSTTLSec, &oAt, &eAt); err != nil {
			return nil, err
		}
		r.ObservedAt = store.ParseTime(oAt)
		r.ExpiresAt = store.ParseTime(eAt)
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
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var prevOut, prevIn int64
		var prevSNI, prevHost, prevMatched string
		var err error
		if f.HostID, err = resolveWriteHost(ctx, tx, f.NetworkID, f.HostID); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT bytes_out, bytes_in, sni, http_host, matched_domain, duration_sec
			FROM flow_summaries
			WHERE network_id = ? AND agent_id = ? AND sensor_instance_id = ? AND sensor_run_id = ? AND sensor_flow_id = ?`,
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
		} else if errors.Is(err, sql.ErrNoRows) {
			res.Inserted = true
			res.DeltaBytesOut = f.BytesOut
			res.DeltaBytesIn = f.BytesIn
		} else {
			return err
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO flow_summaries (id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, capture_point, network_id, host_id, src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, app_proto, bytes_out, bytes_in, duration_sec, started_at, ended_at, state)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(network_id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id) DO UPDATE SET
				sni = CASE WHEN excluded.sni != '' THEN excluded.sni ELSE flow_summaries.sni END,
				http_host = CASE WHEN excluded.http_host != '' THEN excluded.http_host ELSE flow_summaries.http_host END,
				matched_domain = CASE WHEN excluded.matched_domain != '' THEN excluded.matched_domain ELSE flow_summaries.matched_domain END,
				app_proto = CASE WHEN excluded.app_proto != '' THEN excluded.app_proto ELSE flow_summaries.app_proto END,
				bytes_out = MAX(flow_summaries.bytes_out, excluded.bytes_out),
				bytes_in = MAX(flow_summaries.bytes_in, excluded.bytes_in),
				duration_sec = MAX(flow_summaries.duration_sec, excluded.duration_sec),
				ended_at = MAX(flow_summaries.ended_at, excluded.ended_at),
				state = CASE WHEN excluded.state = 'closed' THEN 'closed' ELSE flow_summaries.state END
		`, f.ID, f.AgentID, f.SensorInstanceID, f.SensorRunID, f.SensorFlowID, f.CapturePoint, f.NetworkID, f.HostID,
			f.SrcIP, f.SrcPort, f.DstIP, f.L4Proto, f.DstPort, f.SNI, f.HTTPHost, f.MatchedDomain, f.AppProto,
			f.BytesOut, f.BytesIn, f.DurationSec, store.FormatTime(f.StartedAt), store.FormatTime(f.EndedAt), f.State)
		return err
	})
	return res, err
}

func (s *Store) UpdateFlowMatchedDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID, matchedDomain string) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE flow_summaries SET matched_domain = ?
			WHERE network_id = ? AND agent_id = ? AND sensor_instance_id = ? AND sensor_run_id = ? AND sensor_flow_id = ?
			  AND matched_domain = ''`,
			matchedDomain, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID)
		return err
	})
}

func (s *Store) LookupFlowDomain(ctx context.Context, networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID string) (string, error) {
	if sensorFlowID == "" {
		return "", nil
	}
	var matched, sni, httpHost string
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT matched_domain, sni, http_host
		FROM flow_summaries
		WHERE network_id = ? AND agent_id = ? AND sensor_instance_id = ? AND sensor_run_id = ? AND sensor_flow_id = ?`,
		networkID, agentID, sensorInstanceID, sensorRunID, sensorFlowID).
		Scan(&matched, &sni, &httpHost)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return store.PickFlowDomain(sni, httpHost, matched), nil
}

func (s *Store) LookupPeerFlows(ctx context.Context, q store.PeerFlowQuery) (out []store.FlowSummaryRecord, err error) {
	start := time.Now()
	defer func() { store.LogSlowQuery("lookup_peer_flows", "sqlite", time.Since(start), false, len(out), err) }()
	limit := store.NormalizeLimit(q.Limit, 32, 64)
	// idx_flows_dst (network_id, dst_ip, started_at) bounds the scan.
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, capture_point, network_id, host_id, src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, app_proto, bytes_out, bytes_in, duration_sec, started_at, ended_at, state
		FROM flow_summaries
		WHERE network_id = ? AND dst_ip = ? AND started_at >= ? AND started_at <= ?
		  AND src_ip = ? AND src_port = ? AND dst_port = ? AND l4_proto = ?
		ORDER BY started_at, id
		LIMIT ?`,
		q.NetworkID, q.DstIP, store.FormatTime(q.From), store.FormatTime(q.To), q.SrcIP, q.SrcPort, q.DstPort, q.L4Proto, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out = make([]store.FlowSummaryRecord, 0)
	for rows.Next() {
		var r store.FlowSummaryRecord
		var sAt, eAt string
		if err := rows.Scan(&r.ID, &r.AgentID, &r.SensorInstanceID, &r.SensorRunID, &r.SensorFlowID, &r.CapturePoint, &r.NetworkID, &r.HostID,
			&r.SrcIP, &r.SrcPort, &r.DstIP, &r.L4Proto, &r.DstPort, &r.SNI, &r.HTTPHost, &r.MatchedDomain, &r.AppProto,
			&r.BytesOut, &r.BytesIn, &r.DurationSec, &sAt, &eAt, &r.State); err != nil {
			return nil, err
		}
		r.StartedAt = store.ParseTime(sAt)
		r.EndedAt = store.ParseTime(eAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// flowTimelineSQL builds the flow timeline query for q (len(q.NetworkIDs) > 0).
func flowTimelineSQL(q store.FlowTimelineQuery) (string, []any) {
	limit := store.NormalizeLimit(q.Limit, 50, 200)
	ph, args := inClause(q.NetworkIDs)
	where := []string{"network_id IN (" + ph + ")"}
	if q.HostID != "" {
		where = append(where, "host_id = ?")
		args = append(args, q.HostID)
	}
	if q.Since != nil {
		where = append(where, "started_at >= ?")
		args = append(args, store.FormatTime(*q.Since))
	}
	if q.Until != nil {
		where = append(where, "started_at <= ?")
		args = append(args, store.FormatTime(*q.Until))
	}
	const cols = `id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id, capture_point, network_id, host_id, src_ip, src_port, dst_ip, l4_proto, dst_port, sni, http_host, matched_domain, app_proto, bytes_out, bytes_in, duration_sec, started_at, ended_at, state`
	var query string
	var qargs []any
	if q.Target == "" {
		query = `SELECT ` + cols + ` FROM flow_summaries WHERE ` + strings.Join(where, " AND ") + ` ORDER BY started_at DESC LIMIT ? OFFSET ?`
		qargs = append(args, limit, q.Offset)
	} else if targetCols, target := store.FlowTimelineTarget(q.Target); len(targetCols) == 1 {
		// IP literal: a single (network_id, dst_ip, started_at DESC) walk.
		query = `SELECT ` + cols + ` FROM flow_summaries WHERE ` + strings.Join(where, " AND ") + ` AND ` + targetCols[0] + ` = ? ORDER BY started_at DESC LIMIT ? OFFSET ?`
		qargs = append(args, target, limit, q.Offset)
	} else {
		// Domain: one bounded index walk per target column, newest first;
		// the union of each column's newest limit+offset rows contains the
		// page. A single OR predicate would make SQLite scan every flow of
		// the network.
		var branches []string
		for _, col := range targetCols {
			branches = append(branches, `SELECT id FROM (SELECT id FROM flow_summaries WHERE `+strings.Join(where, " AND ")+` AND `+col+` = ? ORDER BY started_at DESC LIMIT ?)`)
			qargs = append(qargs, args...)
			qargs = append(qargs, target, limit+q.Offset)
		}
		query = `SELECT ` + cols + ` FROM flow_summaries WHERE id IN (` + strings.Join(branches, " UNION ") + `) ORDER BY started_at DESC LIMIT ? OFFSET ?`
		qargs = append(qargs, limit, q.Offset)
	}
	return query, qargs
}

func (s *Store) ListFlowTimeline(ctx context.Context, q store.FlowTimelineQuery) (out []store.FlowSummaryRecord, err error) {
	if len(q.NetworkIDs) == 0 {
		return []store.FlowSummaryRecord{}, nil
	}
	start := time.Now()
	defer func() {
		store.LogSlowQuery("list_flow_timeline", "sqlite", time.Since(start), q.Target != "", len(out), err)
	}()
	query, qargs := flowTimelineSQL(q)
	rows, err := s.readExec(ctx).QueryContext(ctx, query, qargs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out = make([]store.FlowSummaryRecord, 0)
	for rows.Next() {
		var r store.FlowSummaryRecord
		var sAt, eAt string
		if err := rows.Scan(&r.ID, &r.AgentID, &r.SensorInstanceID, &r.SensorRunID, &r.SensorFlowID, &r.CapturePoint, &r.NetworkID, &r.HostID,
			&r.SrcIP, &r.SrcPort, &r.DstIP, &r.L4Proto, &r.DstPort, &r.SNI, &r.HTTPHost, &r.MatchedDomain, &r.AppProto,
			&r.BytesOut, &r.BytesIn, &r.DurationSec, &sAt, &eAt, &r.State); err != nil {
			return nil, err
		}
		r.StartedAt = store.ParseTime(sAt)
		r.EndedAt = store.ParseTime(eAt)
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
	var inserted bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var err error
		if sig.HostID, err = resolveWriteHost(ctx, tx, sig.NetworkID, sig.HostID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO external_signals (id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at, suppressed_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(network_id, agent_id, sensor_instance_id, sensor_run_id, source_event_id) DO NOTHING`,
			sig.ID, sig.AgentID, sig.SensorInstanceID, sig.SensorRunID, sig.SourceEventID, sig.NetworkID, sig.HostID,
			sig.Source, sig.SignalType, sig.SensorFlowID, sig.Indicator, sig.Domain, sig.DomainSource, sig.Severity, sig.SignatureOrScenario,
			sig.RawSummaryJSON, store.FormatTime(sig.ObservedAt), sig.SuppressedBy)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		inserted = n > 0
		return nil
	})
	return inserted, err
}

func (s *Store) ListExternalSignalsForHost(ctx context.Context, networkID, hostID string, limit int, includeSuppressed bool) ([]store.ExternalSignalRecord, error) {
	limit = store.NormalizeLimit(limit, 20, 100)
	suppressedFilter := " AND suppressed_by = ''"
	if includeSuppressed {
		suppressedFilter = ""
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, agent_id, sensor_instance_id, sensor_run_id, source_event_id, network_id, host_id, source, signal_type, sensor_flow_id, indicator, domain, domain_source, severity, signature_or_scenario, raw_summary_json, observed_at, suppressed_by
		FROM external_signals
		WHERE network_id = ? AND host_id = ?`+suppressedFilter+`
		ORDER BY observed_at DESC
		LIMIT ?`, networkID, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.ExternalSignalRecord, 0)
	for rows.Next() {
		var r store.ExternalSignalRecord
		var oAt string
		if err := rows.Scan(&r.ID, &r.AgentID, &r.SensorInstanceID, &r.SensorRunID, &r.SourceEventID, &r.NetworkID, &r.HostID,
			&r.Source, &r.SignalType, &r.SensorFlowID, &r.Indicator, &r.Domain, &r.DomainSource, &r.Severity, &r.SignatureOrScenario,
			&r.RawSummaryJSON, &oAt, &r.SuppressedBy); err != nil {
			return nil, err
		}
		r.ObservedAt = store.ParseTime(oAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) BaselineExists(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (bool, error) {
	var id string
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT id FROM egress_baselines
		WHERE network_id = ? AND host_id = ? AND target_type = ? AND target = ? AND l4_proto = ? AND dst_port = ?`,
		networkID, hostID, targetType, target, l4Proto, dstPort).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) BaselineFirstSeen(ctx context.Context, networkID, hostID, targetType, target, l4Proto string, dstPort int) (time.Time, bool, error) {
	var fs string
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT first_seen FROM egress_baselines
		WHERE network_id = ? AND host_id = ? AND target_type = ? AND target = ? AND l4_proto = ? AND dst_port = ?`,
		networkID, hostID, targetType, target, l4Proto, dstPort).Scan(&fs)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return store.ParseTime(fs), true, nil
}

func (s *Store) UpsertBaseline(ctx context.Context, b store.BaselineRecord) (bool, error) {
	if b.ID == "" {
		b.ID = store.NewID()
	}
	var isNew bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var existingID, existingSources string
		var existingExempt bool
		var err error
		if b.HostID, err = resolveWriteHost(ctx, tx, b.NetworkID, b.HostID); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT id, signal_sources, exempt_only FROM egress_baselines
			WHERE network_id = ? AND host_id = ? AND target_type = ? AND target = ? AND l4_proto = ? AND dst_port = ?`,
			b.NetworkID, b.HostID, b.TargetType, b.Target, b.L4Proto, b.DstPort).Scan(&existingID, &existingSources, &existingExempt)
		if errors.Is(err, sql.ErrNoRows) {
			isNew = true
			if b.HitCount <= 0 {
				b.HitCount = 1
			}
			_, err = tx.ExecContext(ctx, `
				INSERT INTO egress_baselines (id, network_id, host_id, target_type, target, etld_plus_one, l4_proto, dst_port, signal_sources, first_seen, last_seen, hit_count, bytes_out_total, bytes_in_total, max_flow_duration_sec, beacon_score, exempt_only)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				b.ID, b.NetworkID, b.HostID, b.TargetType, b.Target, b.ETLDPlusOne, b.L4Proto, b.DstPort,
				store.MergeCSV("", b.SignalSources), store.FormatTime(b.FirstSeen), store.FormatTime(b.LastSeen),
				b.HitCount, b.BytesOutTotal, b.BytesInTotal, b.MaxFlowDurationSec, b.BeaconScore, b.ExemptOnly)
			return err
		}
		if err != nil {
			return err
		}
		// The first eligible sighting of an exempt-only key is its first
		// reviewable sighting: report it as new.
		isNew = existingExempt && !b.ExemptOnly
		inc := b.HitCount
		if inc <= 0 {
			inc = 1
		}
		merged := store.MergeCSV(existingSources, b.SignalSources)
		_, err = tx.ExecContext(ctx, `
			UPDATE egress_baselines SET
				signal_sources = ?,
				last_seen = MAX(last_seen, ?),
				hit_count = hit_count + ?,
				bytes_out_total = bytes_out_total + ?,
				bytes_in_total = bytes_in_total + ?,
				max_flow_duration_sec = MAX(max_flow_duration_sec, ?),
				beacon_score = MAX(beacon_score, ?),
				exempt_only = exempt_only AND ?
			WHERE id = ?`,
			merged, store.FormatTime(b.LastSeen), inc, b.BytesOutTotal, b.BytesInTotal,
			b.MaxFlowDurationSec, b.BeaconScore, b.ExemptOnly, existingID)
		return err
	})
	return isNew, err
}

func (s *Store) CountNewBaselinesSince(ctx context.Context, networkID, hostID string, since time.Time) (int, error) {
	var cnt int
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT COUNT(*) FROM egress_baselines
		WHERE network_id = ? AND host_id = ? AND first_seen >= ?`,
		networkID, hostID, store.FormatTime(since)).Scan(&cnt)
	return cnt, err
}

func (s *Store) ListBaselines(ctx context.Context, q store.BaselineQuery) ([]store.BaselineRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.BaselineRecord{}, nil
	}
	limit := store.NormalizeLimit(q.Limit, 50, 200)
	ph, args := inClause(q.NetworkIDs)
	where := []string{"network_id IN (" + ph + ")"}
	if q.HostID != "" {
		where = append(where, "host_id = ?")
		args = append(args, q.HostID)
	}
	if q.TargetType != "" {
		where = append(where, "target_type = ?")
		args = append(args, q.TargetType)
	}
	if q.Search != "" {
		where = append(where, "(target LIKE ? OR etld_plus_one LIKE ?)")
		pat := "%" + q.Search + "%"
		args = append(args, pat, pat)
	}
	if q.ExactTarget != "" {
		where = append(where, "target = ?")
		args = append(args, q.ExactTarget)
	}
	if q.FanoutOnly {
		where = append(where, "signal_sources <> 'dns' AND exempt_only = 0")
	}
	order, offset := "last_seen DESC", q.Offset
	if q.ByID {
		order, offset = "id ASC", 0
		if q.AfterID != "" {
			where = append(where, "id > ?")
			args = append(args, q.AfterID)
		}
	}
	args = append(args, limit, offset)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, network_id, host_id, target_type, target, etld_plus_one, l4_proto, dst_port, signal_sources, first_seen, last_seen, hit_count, bytes_out_total, bytes_in_total, max_flow_duration_sec, beacon_score, exempt_only
		FROM egress_baselines
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY `+order+`
		LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.BaselineRecord, 0)
	for rows.Next() {
		var r store.BaselineRecord
		var fAt, lAt string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.ETLDPlusOne,
			&r.L4Proto, &r.DstPort, &r.SignalSources, &fAt, &lAt, &r.HitCount,
			&r.BytesOutTotal, &r.BytesInTotal, &r.MaxFlowDurationSec, &r.BeaconScore, &r.ExemptOnly); err != nil {
			return nil, err
		}
		r.FirstSeen = store.ParseTime(fAt)
		r.LastSeen = store.ParseTime(lAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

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
	var created bool
	var out store.ReviewItemRecord
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var existingID, existingReasons, existingUpdated, existingCreated string
		var existingLastOcc sql.NullString
		var existingRisk int
		var existingVer, existingOcc int64
		var err error
		if r.HostID, err = resolveWriteHost(ctx, tx, r.NetworkID, r.HostID); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `
			SELECT id, trigger_reasons_json, risk_score, version, occurrence_count, updated_at, last_occurrence_at, created_at
			FROM review_items
			WHERE network_id = ? AND host_id = ? AND target_type = ? AND target = ? AND l4_proto = ? AND dst_port = ?
			  AND status IN ('new', 'enriching', 'agent_triaged', 'needs_human')`,
			r.NetworkID, r.HostID, r.TargetType, r.Target, r.L4Proto, r.DstPort).
			Scan(&existingID, &existingReasons, &existingRisk, &existingVer, &existingOcc, &existingUpdated, &existingLastOcc, &existingCreated)
		if errors.Is(err, sql.ErrNoRows) {
			created = true
			reasonsJSON := store.MarshalStringSlice(r.TriggerReasons)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO review_items (id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at, last_occurrence_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 1, ?, ?, ?)`,
				r.ID, r.NetworkID, r.HostID, r.TargetType, r.Target, r.L4Proto, r.DstPort,
				reasonsJSON, r.Status, r.RiskScore, r.EvidenceDigest, r.EvidenceJSON,
				store.FormatTime(r.CreatedAt), store.FormatTime(r.UpdatedAt), store.FormatTime(r.UpdatedAt)); err != nil {
				return err
			}
			out = r
			lo := store.ParseTime(store.FormatTime(r.UpdatedAt))
			out.LastOccurrenceAt = &lo
			out.Version = 1
			out.OccurrenceCount = 1
			out.TriggerReasons = store.MergeStringSlices(r.TriggerReasons, nil)
			return nil
		}
		if err != nil {
			return err
		}
		mergedReasons := store.MergeStringSlices(store.UnmarshalStringSlice(existingReasons), r.TriggerReasons)
		// Event-time semantics (same as PostgreSQL): the supplied activity
		// time, never moving backwards for out-of-order observations.
		newUpdated := store.ParseTime(existingUpdated)
		if r.UpdatedAt.After(newUpdated) {
			newUpdated = r.UpdatedAt
		}
		// Every upsert is a real sighting (occurrence_count + 1), so
		// last_occurrence_at advances with the same never-backwards rule.
		newLastOcc := r.UpdatedAt
		if prev := parseNullTime(existingLastOcc); prev != nil && prev.After(newLastOcc) {
			newLastOcc = *prev
		}
		newRisk := existingRisk
		replaceEvidence := false
		if r.RiskScore >= existingRisk {
			newRisk = r.RiskScore
			replaceEvidence = r.EvidenceDigest != "" && r.EvidenceJSON != "{}"
		}
		if replaceEvidence {
			_, err = tx.ExecContext(ctx, `
				UPDATE review_items SET
					trigger_reasons_json = ?,
					risk_score = ?,
					version = version + 1,
					evidence_digest = ?,
					evidence_json = ?,
					occurrence_count = occurrence_count + 1,
					updated_at = ?,
					last_occurrence_at = ?
				WHERE id = ?`,
				store.MarshalStringSlice(mergedReasons), newRisk, r.EvidenceDigest, r.EvidenceJSON, store.FormatTime(newUpdated), store.FormatTime(newLastOcc), existingID)
		} else {
			_, err = tx.ExecContext(ctx, `
				UPDATE review_items SET
					trigger_reasons_json = ?,
					version = version + 1,
					occurrence_count = occurrence_count + 1,
					updated_at = ?,
					last_occurrence_at = ?
				WHERE id = ?`,
				store.MarshalStringSlice(mergedReasons), store.FormatTime(newUpdated), store.FormatTime(newLastOcc), existingID)
		}
		if err != nil {
			return err
		}
		out = r
		out.ID = existingID
		out.CreatedAt = store.ParseTime(existingCreated) // the stored row's, not this sighting's
		out.TriggerReasons = mergedReasons
		out.RiskScore = newRisk
		out.Version = existingVer + 1
		out.OccurrenceCount = existingOcc + 1
		out.UpdatedAt = store.ParseTime(store.FormatTime(newUpdated))
		lo := store.ParseTime(store.FormatTime(newLastOcc))
		out.LastOccurrenceAt = &lo
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	return created, &out, nil
}

func (s *Store) CountActiveReviews(ctx context.Context, networkID, hostID string) (int, error) {
	var cnt int
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT COUNT(*) FROM review_items
		WHERE network_id = ? AND host_id = ? AND status IN ('new','enriching','agent_triaged','needs_human')`,
		networkID, hostID).Scan(&cnt)
	return cnt, err
}

// reviewWhere renders q's filters (excluding pagination).
func reviewWhere(q store.ReviewQuery) ([]string, []any) {
	ph, args := inClause(q.NetworkIDs)
	where := []string{"network_id IN (" + ph + ")"}
	if q.HostID != "" {
		where = append(where, "host_id = ?")
		args = append(args, q.HostID)
	}
	if q.Status != "" {
		where = append(where, "status = ?")
		args = append(args, q.Status)
	}
	if len(q.Statuses) > 0 {
		sph, sargs := inClause(q.Statuses)
		where = append(where, "status IN ("+sph+")")
		args = append(args, sargs...)
	}
	if q.Target != "" {
		where = append(where, "target = ?")
		args = append(args, q.Target)
	}
	if q.TargetType != "" {
		where = append(where, "target_type = ?")
		args = append(args, q.TargetType)
	}
	if q.L4Proto != nil {
		where = append(where, "l4_proto = ?")
		args = append(args, *q.L4Proto)
	}
	if q.DstPort != nil {
		where = append(where, "dst_port = ?")
		args = append(args, *q.DstPort)
	}
	if q.MinRisk > 0 {
		where = append(where, "risk_score >= ?")
		args = append(args, q.MinRisk)
	}
	for _, reason := range q.AllTriggerReasons() {
		where = append(where, "EXISTS (SELECT 1 FROM json_each(review_items.trigger_reasons_json) WHERE value = ?)")
		args = append(args, reason)
	}
	if q.ActiveOnly {
		where = append(where, "status IN ('new', 'enriching', 'agent_triaged', 'needs_human')")
	}
	if q.Role != "" {
		where = append(where, store.ReviewHostRoleSQL+" = ?")
		args = append(args, q.Role)
	}
	// SQL supersets of the Go-side post filters (ReviewMatchesPost).
	if q.IDSSID != nil {
		where = append(where, "EXISTS (SELECT 1 FROM json_each(review_items.trigger_reasons_json) WHERE value = 'ids_alert')")
	}
	for _, d := range q.Domains {
		where = append(where, store.ReviewDomainPrefilterSQL(d))
	}
	return where, args
}

func (s *Store) CountReviewItems(ctx context.Context, q store.ReviewQuery) (int, error) {
	if len(q.NetworkIDs) == 0 {
		return 0, nil
	}
	where, args := reviewWhere(q)
	if q.NeedsPostFilter() {
		n := 0
		err := s.streamReviews(ctx, where, args, "id ASC", "evidence_json", "", func(r store.ReviewItemRecord, name, _ string) bool {
			if store.ReviewMatchesPost(q, r, name) {
				n++
			}
			return true
		})
		return n, err
	}
	var n int
	err := s.readExec(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM review_items WHERE `+strings.Join(where, " AND "), args...).Scan(&n)
	return n, err
}

func (s *Store) ListReviewItems(ctx context.Context, q store.ReviewQuery) ([]store.ReviewItemRecord, error) {
	if len(q.NetworkIDs) == 0 {
		return []store.ReviewItemRecord{}, nil
	}
	limit := store.NormalizeLimit(q.Limit, 50, 200)
	where, args := reviewWhere(q)
	order, offset := "risk_score DESC, updated_at DESC", q.Offset
	switch {
	case q.ByID:
		order, offset = "id ASC", 0
		if q.AfterID != "" {
			where = append(where, "id > ?")
			args = append(args, q.AfterID)
		}
	case q.Order == store.ReviewOrderNewest:
		order = "created_at DESC, id DESC"
		if q.After != nil {
			offset = 0
			c := store.FormatTime(q.After.CreatedAt)
			where = append(where, "(created_at < ? OR (created_at = ? AND id < ?))")
			args = append(args, c, c, q.After.ID)
		}
	default:
		order = "risk_score DESC, updated_at DESC, id DESC"
		if q.After != nil {
			offset = 0
			u := store.FormatTime(q.After.UpdatedAt)
			where = append(where, "(risk_score < ? OR (risk_score = ? AND (updated_at < ? OR (updated_at = ? AND id < ?))))")
			args = append(args, q.After.RiskScore, q.After.RiskScore, u, u, q.After.ID)
		}
	}
	out := make([]store.ReviewItemRecord, 0)
	if q.NeedsPostFilter() {
		// Go-side filters: stream candidates in order, paginate after matching.
		skipped := 0
		err := s.streamReviews(ctx, where, args, order, "evidence_json", "", func(r store.ReviewItemRecord, name, _ string) bool {
			if !store.ReviewMatchesPost(q, r, name) {
				return true
			}
			if skipped < offset {
				skipped++
				return true
			}
			out = append(out, r)
			return len(out) < limit
		})
		return out, err
	}
	err := s.streamReviews(ctx, where, append(args, limit, offset), order, "evidence_json", "LIMIT ? OFFSET ?", func(r store.ReviewItemRecord, _, _ string) bool {
		out = append(out, r)
		return true
	})
	return out, err
}

// streamReviews runs one review_items query (with each row's host display
// name and role bucket) and calls fn per row until it returns false.
// evidenceCol is the SQL expression read into EvidenceJSON.
func (s *Store) streamReviews(ctx context.Context, where []string, args []any, order, evidenceCol, tail string, fn func(r store.ReviewItemRecord, name, role string) bool) error {
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, `+evidenceCol+`, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at,
		       `+store.ReviewHostNameSQL+`, `+store.ReviewHostRoleSQL+`
		FROM review_items
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY `+order+" "+tail, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r store.ReviewItemRecord
		var reasonsRaw, cAt, uAt, name, role string
		var resAt, lastOcc sql.NullString
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &cAt, &uAt, &resAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &lastOcc, &name, &role); err != nil {
			return err
		}
		r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
		r.CreatedAt = store.ParseTime(cAt)
		r.UpdatedAt = store.ParseTime(uAt)
		if resAt.Valid {
			t := store.ParseTime(resAt.String)
			r.ResolvedAt = &t
		}
		r.LastOccurrenceAt = parseNullTime(lastOcc)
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
	where, args := reviewWhere(rq)
	evidence := "''"
	if q.ReadsIDSEvidence() {
		evidence = "CASE WHEN EXISTS (SELECT 1 FROM json_each(review_items.trigger_reasons_json) WHERE value = 'ids_alert') THEN evidence_json ELSE '' END"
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
	ph, args := inClause(networkIDs)
	args = append([]any{reviewID}, args...)
	var r store.ReviewItemRecord
	var reasonsRaw, cAt, uAt string
	var resAt, lastOcc sql.NullString
	err := s.readExec(ctx).QueryRowContext(ctx, `
		SELECT id, network_id, host_id, target_type, target, l4_proto, dst_port, trigger_reasons_json, status, risk_score, version, evidence_digest, evidence_json, occurrence_count, created_at, updated_at, resolved_at, resolved_by, resolution, resolution_note, last_occurrence_at
		FROM review_items WHERE id = ? AND network_id IN (`+ph+`)`, args...).
		Scan(&r.ID, &r.NetworkID, &r.HostID, &r.TargetType, &r.Target, &r.L4Proto, &r.DstPort,
			&reasonsRaw, &r.Status, &r.RiskScore, &r.Version, &r.EvidenceDigest, &r.EvidenceJSON,
			&r.OccurrenceCount, &cAt, &uAt, &resAt, &r.ResolvedBy, &r.Resolution, &r.ResolutionNote, &lastOcc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.TriggerReasons = store.UnmarshalStringSlice(reasonsRaw)
	r.CreatedAt = store.ParseTime(cAt)
	r.UpdatedAt = store.ParseTime(uAt)
	if resAt.Valid {
		t := store.ParseTime(resAt.String)
		r.ResolvedAt = &t
	}
	r.LastOccurrenceAt = parseNullTime(lastOcc)

	host, _ := s.GetHost(ctx, r.NetworkID, r.HostID)
	signals, match, err := s.correlatedSignals(ctx, r, store.ReviewSignalLimit)
	if err != nil {
		return nil, err
	}

	aRows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, review_item_id, actor_type, actor_id, provider, model_name, prompt_version, evidence_digest, recommended_action, risk_score, confidence, reasoning, evidence_refs_json, created_at
		FROM agent_assessments WHERE review_item_id = ? ORDER BY created_at DESC LIMIT 20`, reviewID)
	if err != nil {
		return nil, err
	}
	defer aRows.Close()
	assessments := make([]store.AssessmentRecord, 0)
	for aRows.Next() {
		var a store.AssessmentRecord
		var ts string
		if err := aRows.Scan(&a.ID, &a.ReviewItemID, &a.ActorType, &a.ActorID, &a.Provider, &a.ModelName,
			&a.PromptVersion, &a.EvidenceDigest, &a.RecommendedAction, &a.RiskScore, &a.Confidence,
			&a.Reasoning, &a.EvidenceRefsJSON, &ts); err != nil {
			return nil, err
		}
		a.CreatedAt = store.ParseTime(ts)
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

// reverseDNSSQL: args network_id, resolved_ip, observed_at lower bound,
// scan row cap, distinct domain cap.
const reverseDNSSQL = `
		SELECT qname, MAX(observed_at) AS last_seen FROM (
			SELECT qname, observed_at FROM dns_observations
			WHERE network_id = ? AND resolved_ip = ? AND observed_at >= ?
			ORDER BY observed_at DESC LIMIT ?
		) WHERE qname != '' GROUP BY qname ORDER BY last_seen DESC, qname ASC LIMIT ?`

// reverseResolvedDomains lists the distinct qnames any host of r's network
// resolved to r's raw_ip target within store.ReverseDNSWindow (newest first).
// The inner query is one bounded idx_dns_net_resolved_ip_observed range walk.
func (s *Store) reverseResolvedDomains(ctx context.Context, r store.ReviewItemRecord, now time.Time) ([]string, error) {
	ip, ok := store.ReverseDNSTarget(r)
	if !ok {
		return nil, nil
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, reverseDNSSQL,
		r.NetworkID, ip, store.FormatTime(now.Add(-store.ReverseDNSWindow)), store.ReverseDNSScanRows, store.ReverseDNSMaxDomains)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var q, last string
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
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO agent_assessments (id, review_item_id, actor_type, actor_id, provider, model_name, prompt_version, evidence_digest, recommended_action, risk_score, confidence, reasoning, evidence_refs_json, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.ReviewItemID, a.ActorType, a.ActorID, a.Provider, a.ModelName, a.PromptVersion,
			a.EvidenceDigest, a.RecommendedAction, a.RiskScore, a.Confidence, a.Reasoning,
			a.EvidenceRefsJSON, store.FormatTime(a.CreatedAt))
		return err
	})
}

func (s *Store) ListPolicyRules(ctx context.Context, networkIDs []string, scopeType, scopeID string) ([]store.PolicyRuleRecord, error) {
	if len(networkIDs) == 0 {
		return []store.PolicyRuleRecord{}, nil
	}
	ph, args := inClause(networkIDs)
	where := []string{"network_id IN (" + ph + ")"}
	if scopeType != "" {
		where = append(where, "scope_type = ?")
		args = append(args, scopeType)
	}
	if scopeID != "" {
		where = append(where, "scope_id = ?")
		args = append(args, scopeID)
	}
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteRuleCols+`
		FROM policy_rules WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSQLiteRules(rows)
}

func (s *Store) ListActivePolicyRules(ctx context.Context, networkID string, now time.Time) ([]store.PolicyRuleRecord, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT `+sqliteRuleCols+`
		FROM policy_rules
		WHERE network_id = ? AND enabled = 1 AND revoked_at IS NULL AND expired_at IS NULL
		  AND (expires_at IS NULL OR expires_at > ?)
		ORDER BY created_at DESC`, networkID, store.FormatTime(now.UTC()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSQLiteRules(rows)
}

const sqliteRuleCols = "id, network_id, scope_type, scope_id, action, match_type, pattern, l4_proto, dst_port, expires_at, created_by, reason, enabled, created_at, revoked_at, kind, expired_at, review_item_id"

func scanSQLiteRules(rows *sql.Rows) ([]store.PolicyRuleRecord, error) {
	out := make([]store.PolicyRuleRecord, 0)
	for rows.Next() {
		var r store.PolicyRuleRecord
		var expAt, revAt, expiredAt sql.NullString
		var en int
		var cAt string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.ScopeType, &r.ScopeID, &r.Action, &r.MatchType, &r.Pattern,
			&r.L4Proto, &r.DstPort, &expAt, &r.CreatedBy, &r.Reason, &en, &cAt, &revAt, &r.Kind, &expiredAt, &r.ReviewItemID); err != nil {
			return nil, err
		}
		if expiredAt.Valid {
			t := store.ParseTime(expiredAt.String)
			r.ExpiredAt = &t
		}
		r.Enabled = en == 1
		r.CreatedAt = store.ParseTime(cAt)
		if expAt.Valid {
			t := store.ParseTime(expAt.String)
			r.ExpiresAt = &t
		}
		if revAt.Valid {
			t := store.ParseTime(revAt.String)
			r.RevokedAt = &t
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
	ph, args := inClause(networkIDs)
	args = append(args, limit)
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT id, network_id, revision, actor_type, actor_id, token_id, request_id, idempotency_key, action, target_ref, old_value_json, new_value_json, reason, created_at, assessment_id, proposal_hash
		FROM policy_audit_log WHERE network_id IN (`+ph+`) ORDER BY created_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.PolicyAuditRecord, 0)
	for rows.Next() {
		var r store.PolicyAuditRecord
		var cAt string
		if err := rows.Scan(&r.ID, &r.NetworkID, &r.Revision, &r.ActorType, &r.ActorID, &r.TokenID,
			&r.RequestID, &r.IdempotencyKey, &r.Action, &r.TargetRef, &r.OldValueJSON, &r.NewValueJSON,
			&r.Reason, &cAt, &r.AssessmentID, &r.ProposalHash); err != nil {
			return nil, err
		}
		r.CreatedAt = store.ParseTime(cAt)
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
	var enqueued bool
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO alert_outbox (id, network_id, review_item_id, dedup_key, severity, title, body, status, attempts, last_error, next_attempt, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?)
			ON CONFLICT(dedup_key) DO NOTHING`,
			a.ID, a.NetworkID, a.ReviewItemID, a.DedupKey, a.Severity, a.Title, a.Body, store.EnqueueStatus(a.Status),
			store.FormatTime(a.NextAttempt), store.FormatTime(a.CreatedAt))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		enqueued = n > 0
		return nil
	})
	return enqueued, err
}

func (s *Store) ClaimPendingAlerts(ctx context.Context, limit int, now time.Time, lease time.Duration) ([]store.AlertOutboxRecord, error) {
	limit = store.NormalizeLimit(limit, 20, 100)
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	nowStr := store.FormatTime(now.UTC())
	leaseUntil := store.FormatTime(now.UTC().Add(lease))
	out := make([]store.AlertOutboxRecord, 0)

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, network_id, review_item_id, dedup_key, severity, title, body, status, attempts, last_error, next_attempt, created_at
			FROM alert_outbox
			WHERE status = 'pending' AND next_attempt <= ?
			ORDER BY created_at ASC
			LIMIT ?`, nowStr, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		var ids []string
		for rows.Next() {
			var r store.AlertOutboxRecord
			var nAt, cAt string
			if err := rows.Scan(&r.ID, &r.NetworkID, &r.ReviewItemID, &r.DedupKey, &r.Severity,
				&r.Title, &r.Body, &r.Status, &r.Attempts, &r.LastError, &nAt, &cAt); err != nil {
				return err
			}
			r.NextAttempt = store.ParseTime(nAt)
			r.CreatedAt = store.ParseTime(cAt)
			out = append(out, r)
			ids = append(ids, r.ID)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET next_attempt = ? WHERE id = ?`, leaseUntil, id); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

func (s *Store) MarkAlertResult(ctx context.Context, id string, sent bool, errMsg string, nextRetry *time.Time) error {
	now := time.Now().UTC()
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if sent {
			_, err := tx.ExecContext(ctx, `
				UPDATE alert_outbox SET status = 'sent', attempts = attempts + 1, last_error = '', sent_at = ?
				WHERE id = ? AND (status = 'pending' OR (status = 'failed' AND last_error LIKE 'superseded:%'))`, store.FormatTime(now), id)
			return err
		}
		if nextRetry != nil {
			_, err := tx.ExecContext(ctx, `
				UPDATE alert_outbox SET status = 'pending', attempts = attempts + 1, last_error = ?, next_attempt = ?
				WHERE id = ? AND status = 'pending'`, errMsg, store.FormatTime(*nextRetry), id)
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE alert_outbox SET status = 'failed', attempts = attempts + 1, last_error = ?, next_attempt = ?
			WHERE id = ? AND status = 'pending'`, errMsg, store.FormatTime(now), id)
		return err
	})
}

func (s *Store) SupersedeAlert(ctx context.Context, dedupKey, reason string) (bool, time.Time, error) {
	var found bool
	var next time.Time
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var nAt string
		err := tx.QueryRowContext(ctx, `
			UPDATE alert_outbox SET status = 'failed', last_error = ?
			WHERE dedup_key = ? AND status = 'pending'
			RETURNING next_attempt`, "superseded: "+reason, dedupKey).Scan(&nAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found, next = true, store.ParseTime(nAt)
		return nil
	})
	return found, next, err
}

func (s *Store) OlderPendingAlert(ctx context.Context, prefixes []string, a store.AlertOutboxRecord) (bool, time.Time, error) {
	if len(prefixes) == 0 {
		return false, time.Time{}, nil
	}
	conds := make([]string, 0, len(prefixes))
	args := []any{store.FormatTime(a.CreatedAt.UTC()), store.FormatTime(a.CreatedAt.UTC()), a.ID, a.ID}
	for _, p := range prefixes {
		conds = append(conds, "substr(dedup_key, 1, ?) = ?")
		args = append(args, len(p), p)
	}
	var nAt sql.NullString
	err := s.reader.QueryRowContext(ctx, `
		SELECT MIN(next_attempt) FROM alert_outbox
		WHERE status = 'pending' AND (created_at < ? OR (created_at = ? AND id < ?)) AND id <> ?
		AND (`+strings.Join(conds, " OR ")+`)`, args...).Scan(&nAt)
	if err != nil {
		return false, time.Time{}, err
	}
	if !nAt.Valid {
		return false, time.Time{}, nil
	}
	return true, store.ParseTime(nAt.String), nil
}

func (s *Store) DeferAlert(ctx context.Context, id string, next time.Time) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET next_attempt = ? WHERE id = ? AND status = 'pending'`,
			store.FormatTime(next.UTC()), id)
		return err
	})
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

	const (
		chunkSize      = 5000
		batchChunkSize = 2000
		maxChunks      = 20
	)
	delChunked := func(table, where string, args ...any) (int64, error) {
		var total int64
		q := fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s WHERE %s LIMIT %d)`, table, table, where, chunkSize)
		for chunk := 0; chunk < maxChunks; chunk++ {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			var n int64
			err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, q, args...)
				if err != nil {
					return err
				}
				n, _ = res.RowsAffected()
				return nil
			})
			if err != nil {
				return total, err
			}
			total += n
			if n < chunkSize {
				return total, nil
			}
		}
		return total, nil
	}

	var err error
	if stats.DNSDeleted, err = delChunked("dns_observations", `observed_at < ?`, store.FormatTime(dnsCutoff)); err != nil {
		return stats, err
	}
	closedFlows, err := delChunked("flow_summaries", `state = 'closed' AND ended_at < ?`, store.FormatTime(nowUTC.AddDate(0, 0, -flowDays)))
	if err != nil {
		return stats, err
	}
	staleActiveFlows, err := delChunked("flow_summaries", `state = 'active' AND ended_at < ?`, store.FormatTime(nowUTC.AddDate(0, 0, -staleActiveFlowDays)))
	if err != nil {
		return stats, err
	}
	stats.FlowsDeleted = closedFlows + staleActiveFlows
	if stats.ExternalSignalsDeleted, err = delChunked("external_signals", `observed_at < ?`, store.FormatTime(nowUTC.AddDate(0, 0, -sigDays))); err != nil {
		return stats, err
	}
	if stats.ResolvedReviewsDeleted, err = delChunked("review_items", `status IN ('approved','denied','suppressed') AND resolved_at IS NOT NULL AND resolved_at < ?`, store.FormatTime(nowUTC.AddDate(0, 0, -revDays))); err != nil {
		return stats, err
	}

	// Prune old committed ingest_batches per (agent_id, boot_epoch) using an indexed
	// primary-key prefix scan (ORDER BY batch_seq ASC LIMIT batchChunkSize). Stopping
	// at the first non-committed or recent row guarantees bounded O(K) lock duration
	// and never advances the watermark past an active or recent sequence. Any never-seen
	// gaps below the committed prefix are rejected by the watermark by design.
	batchCutoff := store.FormatTime(nowUTC.AddDate(0, 0, -batchDays))
	nowStr := store.FormatTime(nowUTC)
	type epochKey struct {
		agentID   string
		bootEpoch string
	}
	// Select only epochs whose earliest extant sequence (MIN(batch_seq)) is actually
	// eligible for pruning so blocked epochs never starve unrelated epochs.
	var epochs []epochKey
	epRows, err := s.reader.QueryContext(ctx, `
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
		WHERE b.status = 'committed' AND b.received_at < ?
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
			var deleted int64
			var scannedFullSafe bool
			err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
				rows, err := tx.QueryContext(ctx, `
					SELECT batch_seq, status, received_at
					FROM ingest_batches
					WHERE agent_id = ? AND boot_epoch = ?
					ORDER BY batch_seq ASC
					LIMIT ?`, ek.agentID, ek.bootEpoch, batchChunkSize)
				if err != nil {
					return err
				}
				var lastSafeSeq int64
				var safeCount int
				for rows.Next() {
					var seq int64
					var status, recvAt string
					if err := rows.Scan(&seq, &status, &recvAt); err != nil {
						rows.Close()
						return err
					}
					if status != "committed" || recvAt >= batchCutoff {
						break
					}
					lastSafeSeq = seq
					safeCount++
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					return err
				}
				rows.Close()
				if safeCount == 0 {
					return nil
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO ingest_batch_watermarks (agent_id, boot_epoch, pruned_through_seq, updated_at)
					VALUES (?, ?, ?, ?)
					ON CONFLICT (agent_id, boot_epoch) DO UPDATE SET
						pruned_through_seq = CASE WHEN excluded.pruned_through_seq > ingest_batch_watermarks.pruned_through_seq THEN excluded.pruned_through_seq ELSE ingest_batch_watermarks.pruned_through_seq END,
						updated_at = excluded.updated_at`,
					ek.agentID, ek.bootEpoch, lastSafeSeq, nowStr); err != nil {
					return err
				}
				res, err := tx.ExecContext(ctx, `
					DELETE FROM ingest_batches
					WHERE agent_id = ? AND boot_epoch = ? AND batch_seq <= ?`,
					ek.agentID, ek.bootEpoch, lastSafeSeq)
				if err != nil {
					return err
				}
				deleted, _ = res.RowsAffected()
				scannedFullSafe = safeCount == batchChunkSize
				return nil
			})
			if err != nil {
				return stats, err
			}
			chunksUsed++
			stats.IngestBatchesDeleted += deleted
			if !scannedFullSafe {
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
	orphanCutoff := nowUTC.AddDate(0, 0, -max(flowDays, 7))
	if stats.OrphanHostsDeleted, err = s.pruneOrphanHosts(ctx, orphanCutoff); err != nil {
		return stats, err
	}

	alertCutoff := store.FormatTime(nowUTC.Add(-alertRetention))
	sentDeleted, err := delChunked("alert_outbox", `status = 'sent' AND sent_at IS NOT NULL AND sent_at < ?`, alertCutoff)
	if err != nil {
		return stats, err
	}
	failedDeleted, err := delChunked("alert_outbox", `status = 'failed' AND next_attempt < ?`, alertCutoff)
	if err != nil {
		return stats, err
	}
	// Alerts recorded as undelivered without a send attempt (no channel,
	// excluded category, too old) are kept only as long as a dedup key can
	// still recur, so a server without channels does not pile them up.
	undeliveredCutoff := nowUTC.Add(-max(24*time.Hour, 2*alertDedupWindow))
	undeliveredDeleted, err := delChunked("alert_outbox", `status = 'failed' AND last_error LIKE 'undelivered:%' AND next_attempt < ?`, store.FormatTime(undeliveredCutoff))
	if err != nil {
		return stats, err
	}
	// Alerts included in a sent digest age out like sent ones. Held alerts
	// are kept until a digest takes them.
	digestedDeleted, err := delChunked("alert_outbox", `status = 'digested' AND sent_at IS NOT NULL AND sent_at < ?`, alertCutoff)
	if err != nil {
		return stats, err
	}
	// Finished digest periods age out too, except the latest one, which
	// anchors the next period's start.
	if _, err := delChunked("alert_digests", `status <> 'pending' AND created_at < ? AND period_end < (SELECT MAX(period_end) FROM alert_digests)`, alertCutoff); err != nil {
		return stats, err
	}
	stats.AlertsDeleted = sentDeleted + failedDeleted + undeliveredDeleted + digestedDeleted
	if stats.NoncesDeleted, err = delChunked("confirmation_nonces", `expires_at < ?`, store.FormatTime(nowUTC.Add(-24*time.Hour))); err != nil {
		return stats, err
	}
	// External TI decisions are inert once expired (matching already filters
	// expires_at > now); keep a 24h forensic tail, then prune in bounded chunks.
	if stats.ExternalDecisionsDeleted, err = delChunked("external_decisions", `expires_at < ?`, store.FormatTime(nowUTC.Add(-24*time.Hour))); err != nil {
		return stats, err
	}
	// Note: idempotency_ledger is intentionally NOT pruned so policy write
	// replay and digest-mismatch guarantees remain durable across time.
	if stats.TotalDeleted() > 0 && s.writer != nil {
		// PASSIVE checkpoints frames without blocking readers or writers.
		_, _ = s.writer.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
		_, _ = s.writer.ExecContext(ctx, `PRAGMA optimize`)
	}
	return stats, nil
}

func inClause(vals []string) (string, []any) {
	ph := make([]string, len(vals))
	args := make([]any, len(vals))
	for i, v := range vals {
		ph[i] = "?"
		args[i] = v
	}
	return strings.Join(ph, ","), args
}

// ---- Daily alert digest ----

func (s *Store) HoldAlert(ctx context.Context, id string) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET status = 'held', last_error = '' WHERE id = ? AND status = 'pending'`, id)
		return err
	})
}

const digestCols = `id, period_key, period_start, period_end, status, item_count, attempts, last_error, next_attempt, lease_until, merged_into, created_at, sent_at`

func scanDigest(sc interface{ Scan(...any) error }) (*store.AlertDigestRecord, error) {
	var d store.AlertDigestRecord
	var ps, pe, na, lu, ca string
	var sa sql.NullString
	if err := sc.Scan(&d.ID, &d.PeriodKey, &ps, &pe, &d.Status, &d.ItemCount, &d.Attempts, &d.LastError, &na, &lu, &d.MergedInto, &ca, &sa); err != nil {
		return nil, err
	}
	d.PeriodStart, d.PeriodEnd = store.ParseTime(ps), store.ParseTime(pe)
	d.NextAttempt, d.LeaseUntil, d.CreatedAt = store.ParseTime(na), store.ParseTime(lu), store.ParseTime(ca)
	if sa.Valid {
		t := store.ParseTime(sa.String)
		d.SentAt = &t
	}
	return &d, nil
}

func (s *Store) OpenAlertDigest(ctx context.Context, p store.DigestPeriod) (*store.AlertDigestRecord, error) {
	var out *store.AlertDigestRecord
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		out = nil
		now := store.FormatTime(p.Now.UTC())
		end := store.FormatTime(p.End.UTC())
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_digests WHERE period_key = ?`, p.Key).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		var total, future int
		var lastEnd sql.NullString
		cut := store.FormatTime(p.Now.UTC().Add(store.DigestFutureTolerance))
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), MAX(CASE WHEN period_end <= ? THEN period_end END), COALESCE(SUM(CASE WHEN period_end > ? THEN 1 ELSE 0 END), 0) FROM alert_digests`, cut, cut).Scan(&total, &lastEnd, &future); err != nil {
			return err
		}
		rec := store.AlertDigestRecord{
			ID: store.NewID(), PeriodKey: p.Key, PeriodEnd: p.End.UTC(), NextAttempt: p.Now.UTC(),
			LeaseUntil: time.Unix(0, 0).UTC(), CreatedAt: p.Now.UTC(), IgnoredFuture: future,
		}
		if total == 0 {
			rec.Status, rec.PeriodStart, rec.LastError = "skipped", p.End.UTC(), "anchor: digest enabled; held alerts go into the next digest"
		} else {
			if lastEnd.Valid && store.ParseTime(lastEnd.String).Compare(p.End.UTC()) >= 0 {
				return nil
			}
			var leased int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_digests WHERE status = 'pending' AND lease_until > ? AND lease_until <= ?`, now, cut).Scan(&leased); err != nil {
				return err
			}
			if leased > 0 {
				return nil
			}
			if lastEnd.Valid {
				rec.PeriodStart = store.ParseTime(lastEnd.String)
			} else {
				rec.PeriodStart = p.End.UTC().Add(-24 * time.Hour) // every earlier row is a clock error
			}
			var minStart sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT MIN(period_start) FROM alert_digests WHERE status = 'pending' AND period_start <= ?`, cut).Scan(&minStart); err != nil {
				return err
			}
			if minStart.Valid {
				rec.PeriodStart = store.ParseTime(minStart.String)
			}
			rec.Status = "pending"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_digests (`+digestCols+`) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?, '', ?, NULL)`,
			rec.ID, rec.PeriodKey, store.FormatTime(rec.PeriodStart), end, rec.Status, rec.LastError,
			now, store.FormatTime(rec.LeaseUntil), now); err != nil {
			return err
		}
		if rec.Status == "pending" {
			if _, err := tx.ExecContext(ctx, `UPDATE alert_digests SET status = 'merged', merged_into = ?, lease_until = ? WHERE status = 'pending' AND id <> ?`,
				rec.ID, store.FormatTime(rec.LeaseUntil), rec.ID); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET digest_id = ? WHERE status = 'held' AND (created_at < ? OR created_at > ?)`, rec.ID, end, cut)
			if err != nil {
				return err
			}
			cnt, _ := res.RowsAffected()
			rec.ItemCount = int(cnt)
			if rec.ItemCount == 0 {
				rec.Status, rec.LastError = "skipped", "nothing to report"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE alert_digests SET item_count = ?, status = ?, last_error = ? WHERE id = ?`,
				rec.ItemCount, rec.Status, rec.LastError, rec.ID); err != nil {
				return err
			}
		}
		out = &rec
		return nil
	})
	return out, err
}

func (s *Store) ClaimAlertDigest(ctx context.Context, now time.Time, lease time.Duration) (*store.AlertDigestRecord, error) {
	var out *store.AlertDigestRecord
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		out = nil
		nowStr := store.FormatTime(now.UTC())
		d, err := scanDigest(tx.QueryRowContext(ctx, `SELECT `+digestCols+` FROM alert_digests
			WHERE status = 'pending' AND next_attempt <= ? AND lease_until <= ?
			ORDER BY period_end ASC LIMIT 1`, nowStr, nowStr))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		d.LeaseUntil = now.UTC().Add(lease)
		if _, err := tx.ExecContext(ctx, `UPDATE alert_digests SET lease_until = ? WHERE id = ?`, store.FormatTime(d.LeaseUntil), d.ID); err != nil {
			return err
		}
		out = d
		return nil
	})
	return out, err
}

const digestItemSelect = `
	SELECT a.id, a.network_id, a.review_item_id, a.severity, a.title, a.created_at,
		COALESCE(r.host_id, ''), COALESCE(h.display_name, ''), COALESCE(h.role, ''), COALESCE(h.protected, 0),
		COALESCE(r.target_type, ''), COALESCE(r.target, ''), COALESCE(r.l4_proto, ''), COALESCE(r.dst_port, 0),
		COALESCE(r.trigger_reasons_json, '[]'), COALESCE(r.evidence_json, '{}'), COALESCE(r.risk_score, 0),
		COALESCE(r.status, ''), COALESCE(r.occurrence_count, 0), COALESCE(r.created_at, a.created_at)
	FROM alert_outbox a
	LEFT JOIN review_items r ON r.id = a.review_item_id
	LEFT JOIN hosts h ON h.network_id = r.network_id AND h.id = r.host_id`

func (s *Store) ListAlertDigestItems(ctx context.Context, digestID string) ([]store.DigestItem, error) {
	rows, err := s.reader.QueryContext(ctx, digestItemSelect+`
	WHERE a.digest_id = ?
	ORDER BY a.created_at ASC, a.id ASC`, digestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.DigestItem
	for rows.Next() {
		var it store.DigestItem
		var ca, rca string
		var prot int
		if err := rows.Scan(&it.AlertID, &it.NetworkID, &it.ReviewItemID, &it.Severity, &it.Title, &ca,
			&it.HostID, &it.HostName, &it.HostRole, &prot, &it.TargetType, &it.Target, &it.Proto, &it.Port,
			&it.ReasonsJSON, &it.EvidenceJSON, &it.Risk, &it.ReviewStatus, &it.Occurrences, &rca); err != nil {
			return nil, err
		}
		it.CreatedAt, it.ReviewCreatedAt, it.HostProtected = store.ParseTime(ca), store.ParseTime(rca), prot != 0
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *Store) AlertDigestStats(ctx context.Context, start, end time.Time, severities []string) (store.DigestStats, error) {
	var st store.DigestStats
	act := store.ActiveReviewStatuses
	args := make([]any, 0, len(act))
	for _, v := range act {
		args = append(args, v)
	}
	if err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM review_items WHERE status IN (`+placeholders(len(act))+`)`, args...).Scan(&st.OpenReviews); err != nil {
		return st, err
	}
	coArgs := append(append([]any{}, args...), store.FormatTime(start.UTC()), store.FormatTime(end.UTC()))
	if err := s.reader.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM review_items
		WHERE status IN (`+placeholders(len(act))+`)
		  AND COALESCE(last_occurrence_at, updated_at) >= ? AND COALESCE(last_occurrence_at, updated_at) < ?
		  AND id NOT IN (SELECT review_item_id FROM alert_outbox WHERE review_item_id <> '')`, coArgs...).Scan(&st.ConsoleOnly); err != nil {
		return st, err
	}
	if len(severities) == 0 {
		return st, nil
	}
	args = []any{store.FormatTime(start.UTC()), store.FormatTime(end.UTC())}
	for _, v := range severities {
		args = append(args, v)
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, network_id, review_item_id, dedup_key, severity, title, status, created_at, sent_at
		FROM alert_outbox
		WHERE status = 'sent' AND review_item_id <> '' AND sent_at >= ? AND sent_at < ? AND severity IN (`+placeholders(len(severities))+`)
		ORDER BY sent_at ASC, id ASC`, args...)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var a store.AlertOutboxRecord
		var ca string
		var sa sql.NullString
		if err := rows.Scan(&a.ID, &a.NetworkID, &a.ReviewItemID, &a.DedupKey, &a.Severity, &a.Title, &a.Status, &ca, &sa); err != nil {
			return st, err
		}
		a.CreatedAt = store.ParseTime(ca)
		if sa.Valid {
			t := store.ParseTime(sa.String)
			a.SentAt = &t
		}
		st.Immediate = append(st.Immediate, a)
	}
	return st, rows.Err()
}

func (s *Store) MarkAlertDigestResult(ctx context.Context, id string, sent bool, errMsg string, next time.Time) error {
	now := time.Now().UTC()
	epoch := store.FormatTime(time.Unix(0, 0).UTC())
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if sent {
			if _, err := tx.ExecContext(ctx, `UPDATE alert_digests SET status = 'sent', attempts = attempts + 1, last_error = ?, sent_at = ?, lease_until = ? WHERE id = ?`,
				errMsg, store.FormatTime(now), epoch, id); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE alert_outbox SET status = 'digested', sent_at = ? WHERE digest_id = ? AND status = 'held'`, store.FormatTime(now), id)
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE alert_digests SET attempts = attempts + 1, last_error = ?, next_attempt = ?, lease_until = ? WHERE id = ? AND status = 'pending'`,
			errMsg, store.FormatTime(next.UTC()), epoch, id)
		return err
	})
}

func (s *Store) RecentFlowNames(ctx context.Context, networkID, hostID, dstIP, proto string, dstPort int, since, until time.Time) ([]string, error) {
	rows, err := s.readExec(ctx).QueryContext(ctx, `
		SELECT sni, http_host, matched_domain
		FROM flow_summaries
		WHERE network_id = ? AND dst_ip = ? AND host_id = ? AND l4_proto = ? AND dst_port = ?
		  AND started_at >= ? AND started_at <= ?
		  AND (sni <> '' OR http_host <> '' OR matched_domain <> '')
		GROUP BY sni, http_host, matched_domain
		ORDER BY MAX(started_at) DESC
		LIMIT 50`, networkID, dstIP, hostID, proto, dstPort, store.FormatTime(since.UTC()), store.FormatTime(until.UTC()))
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
