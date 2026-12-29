-- Exitward inventory aggregation (PostgreSQL dialect): additive only.
-- name_source records who owns hosts.display_name so DHCP lease hostnames can
-- refresh auto-created mac-* hosts without ever overwriting operator- or
-- config-assigned names: 'config' | 'auto' | 'dhcp' | 'operator'.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS name_source TEXT NOT NULL DEFAULT 'config' CHECK (name_source IN ('config', 'auto', 'dhcp', 'operator'));

-- Host-scoped lookups used by host merge and orphan unknown-* host GC.
CREATE INDEX IF NOT EXISTS idx_review_items_host ON review_items (network_id, host_id);
CREATE INDEX IF NOT EXISTS idx_policy_rules_host_scope ON policy_rules (network_id, scope_id) WHERE scope_type = 'host';
CREATE INDEX IF NOT EXISTS idx_hosts_unknown_gc ON hosts (updated_at, network_id, id) WHERE id LIKE 'unknown-%';

-- MACs of merged mac-* hosts keep resolving to the merge target so a re-observed
-- device never resurrects the deleted host or reclaims the target's addresses.
CREATE TABLE IF NOT EXISTS host_mac_aliases (
    network_id TEXT NOT NULL,
    mac TEXT NOT NULL,
    host_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (network_id, mac),
    FOREIGN KEY (network_id, host_id) REFERENCES hosts (network_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_host_mac_aliases_host ON host_mac_aliases (network_id, host_id);

-- Merge tombstones: writers holding a stale source host id (buffered flows,
-- in-flight ingest) are redirected to the merge target.
CREATE TABLE IF NOT EXISTS host_merges (
    network_id TEXT NOT NULL,
    source_host_id TEXT NOT NULL,
    target_host_id TEXT NOT NULL,
    merged_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (network_id, source_host_id)
);
CREATE INDEX IF NOT EXISTS idx_host_merges_target ON host_merges (network_id, target_host_id);
