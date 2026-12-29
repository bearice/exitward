-- Exitward host role "mobile" (SQLite dialect).
-- SQLite cannot ALTER a CHECK constraint, so hosts is rebuilt with the
-- standard CREATE/INSERT SELECT/DROP/RENAME procedure, preserving every column
-- from 0001_init, 0002_phase2 (mode_locked), 0004_inventory (name_source) and
-- 0008_host_context (context_*), plus every index. host_address_bindings and
-- host_mac_aliases reference hosts ON DELETE CASCADE: Store.Migrate disables
-- foreign_keys on the writer connection before this transaction (so DROP TABLE
-- does not cascade), runs PRAGMA foreign_key_check before commit, and restores
-- foreign_keys = ON afterwards.
CREATE TABLE hosts_new (
    id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('server', 'workstation', 'mobile', 'infra', 'iot', 'container', 'vpn_client', 'unknown')),
    mode TEXT NOT NULL CHECK (mode IN ('observe', 'warn', 'enforce_whitelist')),
    protected INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
    agent_autonomy TEXT NOT NULL CHECK (agent_autonomy IN ('none', 'suggest_only', 'auto_low_risk')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    mode_locked INTEGER NOT NULL DEFAULT 0 CHECK (mode_locked IN (0, 1)),
    name_source TEXT NOT NULL DEFAULT 'config' CHECK (name_source IN ('config', 'auto', 'dhcp', 'operator')),
    context_json TEXT NOT NULL DEFAULT '{}',
    context_version INTEGER NOT NULL DEFAULT 0 CHECK (context_version >= 0),
    context_updated_at TEXT NULL,
    context_updated_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (network_id, id)
);

INSERT INTO hosts_new (
    id, network_id, display_name, role, mode, protected, agent_autonomy, notes,
    created_at, updated_at, mode_locked, name_source,
    context_json, context_version, context_updated_at, context_updated_by
)
SELECT
    id, network_id, display_name, role, mode, protected, agent_autonomy, notes,
    created_at, updated_at, mode_locked, name_source,
    context_json, context_version, context_updated_at, context_updated_by
FROM hosts;

DROP TABLE hosts;
ALTER TABLE hosts_new RENAME TO hosts;

CREATE INDEX IF NOT EXISTS idx_hosts_unknown_gc ON hosts (updated_at, network_id, id) WHERE id LIKE 'unknown-%';
