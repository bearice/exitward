-- Exitward dynamic triage (PostgreSQL dialect): additive only.
-- Operational triage state moves from static YAML into the control-plane DB.
-- None of these tables touch policy_rules, network_state.state_version, or
-- signed policy revisions: they only shape review/alert creation (flow
-- exemptions, per-network triage settings) and L2 agent-side IDS alert
-- filtering (agent_alert_filters). Static YAML stays a read-only fallback.

CREATE TABLE IF NOT EXISTS flow_exemptions (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('host', 'role', 'network')),
    scope_id TEXT NOT NULL,
    proto TEXT NOT NULL DEFAULT 'any' CHECK (proto IN ('any', 'tcp', 'udp', 'icmp', 'icmpv6')),
    src_ports_json TEXT NOT NULL DEFAULT '[]',
    dst_ports_json TEXT NOT NULL DEFAULT '[]',
    src_port_ranges_json TEXT NOT NULL DEFAULT '[]',
    dst_port_ranges_json TEXT NOT NULL DEFAULT '[]',
    skip_baseline BOOLEAN NOT NULL DEFAULT TRUE,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoked_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_flow_exemptions_active ON flow_exemptions (network_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_flow_exemptions_host_scope ON flow_exemptions (network_id, scope_id) WHERE scope_type = 'host';

CREATE TABLE IF NOT EXISTS network_triage_settings (
    network_id TEXT PRIMARY KEY,
    settings_json TEXT NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS agent_alert_filters (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL CHECK (action IN ('drop', 'coalesce')),
    sid BIGINT NOT NULL DEFAULT 0,
    signature_exact TEXT NOT NULL DEFAULT '',
    domain_exact TEXT NOT NULL DEFAULT '',
    domain_suffix TEXT NOT NULL DEFAULT '',
    src_cidrs_json TEXT NOT NULL DEFAULT '[]',
    dst_ports_json TEXT NOT NULL DEFAULT '[]',
    l4_proto TEXT NOT NULL DEFAULT '',
    window_sec INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoked_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_alert_filters_active ON agent_alert_filters (network_id, revoked_at);

-- Baseline-only flow exemptions: a key whose every sighting matched an
-- exemption is exempt_only; any eligible (non-exempt) sighting clears it.
-- Asynchronous enrichment fan-out only escalates eligible baselines, so
-- source-port-scoped exemptions are honoured even though the aggregate
-- baseline does not record source ports. Pre-existing rows stay eligible.
ALTER TABLE egress_baselines ADD COLUMN IF NOT EXISTS exempt_only BOOLEAN NOT NULL DEFAULT FALSE;
-- Exact-target lookups for enrichment fan-out (keyset by immutable id).
CREATE INDEX IF NOT EXISTS idx_baselines_target ON egress_baselines (target, target_type, id);
CREATE INDEX IF NOT EXISTS idx_review_items_target_id ON review_items (target, id);
