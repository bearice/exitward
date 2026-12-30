-- Exitward triage P1 (SQLite dialect): additive only.
--
-- 1. flow_summaries target lookups (get_flow_timeline / GET /api/v1/flows
--    ?target=). An IP literal target matches dst_ip only and walks
--    idx_flows_dst (0001); a domain target is one bounded index walk per
--    column (matched_domain via idx_flows_domain from 0001, sni and
--    http_host via the indexes below) merged with UNION. The former single
--    OR across unindexed sni / http_host scanned every flow of the network.
CREATE INDEX IF NOT EXISTS idx_flow_summaries_net_sni_started ON flow_summaries (network_id, sni, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_flow_summaries_net_http_host_started ON flow_summaries (network_id, http_host, started_at DESC);

-- 2. signal_suppressions.match_kind also admits 'signature_prefix'
--    (case-insensitive prefix match on signature_or_scenario for
--    rotating-SID families). SQLite cannot ALTER a CHECK constraint, so
--    signal_suppressions is rebuilt with the standard CREATE/INSERT
--    SELECT/DROP/RENAME procedure, preserving every row and column from 0005
--    and both stock indexes. Operator-added triggers / indexes on
--    signal_suppressions (which DROP TABLE would silently remove) are
--    captured by the Go migration runner (tableRebuildMigrations) and
--    recreated verbatim in the same transaction. No table references
--    signal_suppressions with a foreign key (external_signals.suppressed_by
--    is a plain text column).
CREATE TABLE signal_suppressions_new (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    source TEXT NOT NULL,
    match_kind TEXT NOT NULL CHECK (match_kind IN ('sid', 'scenario_exact', 'signature_prefix')),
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

INSERT INTO signal_suppressions_new (id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, l4_proto, dst_port, reason, created_by, created_at, expires_at, revoked_at, revoked_by, hit_count, last_hit_at)
SELECT id, network_id, source, match_kind, match_value, scope_type, scope_id, target_type, target_value, l4_proto, dst_port, reason, created_by, created_at, expires_at, revoked_at, revoked_by, hit_count, last_hit_at
FROM signal_suppressions;

DROP TABLE signal_suppressions;
ALTER TABLE signal_suppressions_new RENAME TO signal_suppressions;

CREATE INDEX IF NOT EXISTS idx_sigsup_match ON signal_suppressions (network_id, source, match_kind, match_value);
CREATE INDEX IF NOT EXISTS idx_sigsup_expiry ON signal_suppressions (expires_at);
