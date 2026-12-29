-- Exitward control-plane signal suppressions (SQLite dialect): additive only.
-- Suppressions silence review/notification creation for matching IDS/TI
-- signals; they never create or alter egress policy_rules or revisions.

CREATE TABLE IF NOT EXISTS signal_suppressions (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    source TEXT NOT NULL,
    match_kind TEXT NOT NULL CHECK (match_kind IN ('sid', 'scenario_exact')),
    match_value TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('host', 'role', 'network')),
    scope_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('domain_exact', 'domain_suffix', 'ip', 'any')),
    target_value TEXT NOT NULL DEFAULT '',
    l4_proto TEXT NOT NULL DEFAULT '',
    dst_port INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NULL,
    revoked_at TEXT NULL,
    revoked_by TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_sigsup_match ON signal_suppressions (network_id, source, match_kind, match_value);
CREATE INDEX IF NOT EXISTS idx_sigsup_expiry ON signal_suppressions (expires_at);

ALTER TABLE external_signals ADD COLUMN suppressed_by TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_extsig_suppressed ON external_signals (network_id, suppressed_by);
