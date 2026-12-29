-- Exitward inventory aggregation (PostgreSQL dialect): additive only.
-- name_source records who owns hosts.display_name so DHCP lease hostnames can
-- refresh auto-created mac-* hosts without ever overwriting operator- or
-- config-assigned names: 'config' | 'auto' | 'dhcp' | 'operator'.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS name_source TEXT NOT NULL DEFAULT 'config' CHECK (name_source IN ('config', 'auto', 'dhcp', 'operator'));

-- Host-scoped lookups used by host merge and orphan unknown-* host GC.
CREATE INDEX IF NOT EXISTS idx_review_items_host ON review_items (network_id, host_id);
CREATE INDEX IF NOT EXISTS idx_policy_rules_host_scope ON policy_rules (network_id, scope_id) WHERE scope_type = 'host';
CREATE INDEX IF NOT EXISTS idx_hosts_unknown_gc ON hosts (updated_at) WHERE id LIKE 'unknown-%';
