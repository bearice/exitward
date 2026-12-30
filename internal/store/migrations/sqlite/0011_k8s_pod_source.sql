-- Exitward host_address_bindings source "k8s_pod" (SQLite dialect).
-- Kubernetes Pod workload identity adapter (internal/adapters/k8s) bindings.
-- SQLite cannot ALTER a CHECK constraint, so host_address_bindings is rebuilt
-- with the standard CREATE/INSERT SELECT/DROP/RENAME procedure, preserving
-- every row and column from 0001_init, the (network_id, host_id) -> hosts
-- ON DELETE CASCADE foreign key, the valid_to > valid_from CHECK and both
-- indexes. Operator-added triggers / indexes on host_address_bindings (which
-- DROP TABLE would silently remove) are captured by the Go migration runner
-- (tableRebuildMigrations) and recreated verbatim in the same transaction.
-- No table references host_address_bindings. Store.Migrate disables
-- foreign_keys on the writer connection before this transaction, runs
-- PRAGMA foreign_key_check before commit and restores foreign_keys = ON.
CREATE TABLE host_address_bindings_new (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    host_id TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('static_inventory', 'cidr_map', 'observed', 'k8s_pod')),
    valid_from TEXT NOT NULL,
    valid_to TEXT NULL,
    FOREIGN KEY (network_id, host_id) REFERENCES hosts (network_id, id) ON DELETE CASCADE,
    CHECK (valid_to IS NULL OR valid_to > valid_from)
);

INSERT INTO host_address_bindings_new (id, network_id, ip, host_id, mac, source, valid_from, valid_to)
SELECT id, network_id, ip, host_id, mac, source, valid_from, valid_to
FROM host_address_bindings;

DROP TABLE host_address_bindings;
ALTER TABLE host_address_bindings_new RENAME TO host_address_bindings;

CREATE INDEX IF NOT EXISTS idx_hab_lookup ON host_address_bindings (network_id, ip, valid_from DESC);
CREATE INDEX IF NOT EXISTS idx_hab_host ON host_address_bindings (network_id, host_id, valid_to);
