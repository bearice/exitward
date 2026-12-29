-- Exitward dynamic host inventory (PostgreSQL dialect): additive only.
-- static_hosts in server.yaml become an optional bootstrap seed; the database
-- is the source of truth for hosts and their IP / MAC / CIDR bindings.
--
-- host_cidr_bindings: CIDR-mapped logical hosts (pod networks, VPN pools).
-- cidr is the canonical masked prefix (netip.Prefix.Masked().String()).
-- Every address inside it is attributed to host_id (longest prefix wins)
-- after exact address bindings and before provisional unknown-* hosts.
CREATE TABLE IF NOT EXISTS host_cidr_bindings (
    network_id TEXT NOT NULL,
    cidr TEXT NOT NULL,
    host_id TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'operator' CHECK (source IN ('static_inventory', 'operator')),
    created_at TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (network_id, cidr),
    FOREIGN KEY (network_id, host_id) REFERENCES hosts (network_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_host_cidr_bindings_host ON host_cidr_bindings (network_id, host_id);

-- host_mac_aliases now also records durable MAC ownership seeded from
-- static_hosts or assigned by operators (set_host_bindings / create_host);
-- pre-existing rows are merge aliases.
ALTER TABLE host_mac_aliases ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'merge' CHECK (source IN ('merge', 'static_inventory', 'operator'));
