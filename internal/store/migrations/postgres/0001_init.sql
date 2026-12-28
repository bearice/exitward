-- Exitward initial schema (PostgreSQL dialect)

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ingest_only', 'enforcer')),
    desired_revision BIGINT NOT NULL DEFAULT 0,
    installed_revision BIGINT NOT NULL DEFAULT 0,
    acked_revision BIGINT NOT NULL DEFAULT 0,
    last_heartbeat_at TIMESTAMPTZ NOT NULL,
    health_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS network_state (
    network_id TEXT PRIMARY KEY,
    state_version BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hosts (
    id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('server', 'workstation', 'infra', 'iot', 'container', 'vpn_client', 'unknown')),
    mode TEXT NOT NULL CHECK (mode IN ('observe', 'warn', 'enforce_whitelist')),
    protected BOOLEAN NOT NULL DEFAULT FALSE,
    agent_autonomy TEXT NOT NULL CHECK (agent_autonomy IN ('none', 'suggest_only', 'auto_low_risk')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (network_id, id)
);

CREATE TABLE IF NOT EXISTS host_address_bindings (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    host_id TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL CHECK (source IN ('static_inventory', 'cidr_map', 'observed')),
    valid_from TIMESTAMPTZ NOT NULL,
    valid_to TIMESTAMPTZ NULL,
    FOREIGN KEY (network_id, host_id) REFERENCES hosts (network_id, id) ON DELETE CASCADE,
    CHECK (valid_to IS NULL OR valid_to > valid_from)
);
CREATE INDEX IF NOT EXISTS idx_hab_lookup ON host_address_bindings (network_id, ip, valid_from DESC);
CREATE INDEX IF NOT EXISTS idx_hab_host ON host_address_bindings (network_id, host_id, valid_to);

CREATE TABLE IF NOT EXISTS ingest_batches (
    agent_id TEXT NOT NULL,
    boot_epoch TEXT NOT NULL,
    batch_seq BIGINT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'committed')),
    received_at TIMESTAMPTZ NOT NULL,
    committed_at TIMESTAMPTZ NULL,
    PRIMARY KEY (agent_id, boot_epoch, batch_seq)
);

CREATE TABLE IF NOT EXISTS dns_observations (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    resolver_ip TEXT NOT NULL DEFAULT '',
    sensor_source TEXT NOT NULL,
    qname TEXT NOT NULL,
    rrtype TEXT NOT NULL DEFAULT '',
    rcode TEXT NOT NULL DEFAULT '',
    resolved_ip TEXT NOT NULL DEFAULT '',
    cname_chain_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    dns_ttl_sec INTEGER NOT NULL DEFAULT 0,
    observed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dns_ip_lookup ON dns_observations (network_id, host_id, resolved_ip, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_dns_qname ON dns_observations (network_id, qname, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_dns_retention ON dns_observations (observed_at);

CREATE TABLE IF NOT EXISTS flow_summaries (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    sensor_instance_id TEXT NOT NULL,
    sensor_run_id TEXT NOT NULL DEFAULT '',
    sensor_flow_id TEXT NOT NULL,
    capture_point TEXT NOT NULL DEFAULT '',
    network_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_ip TEXT NOT NULL,
    l4_proto TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 0,
    sni TEXT NOT NULL DEFAULT '',
    http_host TEXT NOT NULL DEFAULT '',
    matched_domain TEXT NOT NULL DEFAULT '',
    app_proto TEXT NOT NULL DEFAULT '',
    bytes_out BIGINT NOT NULL DEFAULT 0,
    bytes_in BIGINT NOT NULL DEFAULT 0,
    duration_sec INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'closed')),
    UNIQUE (network_id, agent_id, sensor_instance_id, sensor_run_id, sensor_flow_id)
);
CREATE INDEX IF NOT EXISTS idx_flows_host_time ON flow_summaries (network_id, host_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_flows_dst ON flow_summaries (network_id, dst_ip, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_flows_domain ON flow_summaries (network_id, matched_domain, started_at DESC);

CREATE TABLE IF NOT EXISTS external_signals (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    sensor_instance_id TEXT NOT NULL,
    sensor_run_id TEXT NOT NULL DEFAULT '',
    source_event_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    host_id TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    signal_type TEXT NOT NULL,
    sensor_flow_id TEXT NOT NULL DEFAULT '',
    indicator TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('info', 'medium', 'high', 'critical')),
    signature_or_scenario TEXT NOT NULL,
    raw_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at TIMESTAMPTZ NOT NULL,
    UNIQUE (network_id, agent_id, sensor_instance_id, sensor_run_id, source_event_id)
);
CREATE INDEX IF NOT EXISTS idx_extsig_host_time ON external_signals (network_id, host_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_extsig_flow ON external_signals (network_id, sensor_flow_id);

CREATE TABLE IF NOT EXISTS egress_baselines (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'raw_ip')),
    target TEXT NOT NULL,
    etld_plus_one TEXT NOT NULL DEFAULT '',
    l4_proto TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 0,
    signal_sources TEXT NOT NULL DEFAULT '',
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    hit_count BIGINT NOT NULL DEFAULT 1,
    bytes_out_total BIGINT NOT NULL DEFAULT 0,
    bytes_in_total BIGINT NOT NULL DEFAULT 0,
    max_flow_duration_sec INTEGER NOT NULL DEFAULT 0,
    beacon_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    UNIQUE (network_id, host_id, target_type, target, l4_proto, dst_port)
);
CREATE INDEX IF NOT EXISTS idx_baselines_host_last ON egress_baselines (network_id, host_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_baselines_host_first ON egress_baselines (network_id, host_id, first_seen DESC);

CREATE TABLE IF NOT EXISTS review_items (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'raw_ip')),
    target TEXT NOT NULL,
    l4_proto TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 0,
    trigger_reasons_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL CHECK (status IN ('new', 'enriching', 'agent_triaged', 'needs_human', 'approved', 'denied', 'suppressed')),
    risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
    version BIGINT NOT NULL DEFAULT 1,
    evidence_digest TEXT NOT NULL DEFAULT '',
    evidence_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurrence_count BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ NULL,
    resolved_by TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_review_items_active_unique
    ON review_items (network_id, host_id, target_type, target, l4_proto, dst_port)
    WHERE status IN ('new', 'enriching', 'agent_triaged', 'needs_human');
CREATE INDEX IF NOT EXISTS idx_review_items_inbox
    ON review_items (network_id, status, risk_score DESC, updated_at DESC);

CREATE TABLE IF NOT EXISTS agent_assessments (
    id TEXT PRIMARY KEY,
    review_item_id TEXT NOT NULL REFERENCES review_items (id) ON DELETE CASCADE,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    model_name TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    evidence_digest TEXT NOT NULL,
    recommended_action TEXT NOT NULL CHECK (recommended_action IN ('approve', 'approve_temp', 'deny', 'block', 'escalate')),
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    reasoning TEXT NOT NULL,
    evidence_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assessments_review ON agent_assessments (review_item_id, created_at DESC);

CREATE TABLE IF NOT EXISTS policy_rules (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'role', 'host')),
    scope_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'override_allow', 'log_only')),
    match_type TEXT NOT NULL CHECK (match_type IN ('exact_domain', 'suffix_domain', 'ip_cidr')),
    pattern TEXT NOT NULL,
    l4_proto TEXT NOT NULL DEFAULT 'any',
    dst_port INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NULL,
    created_by TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_policy_rules_eval ON policy_rules (network_id, enabled, scope_type, scope_id);

CREATE TABLE IF NOT EXISTS policy_audit_log (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    token_id TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    old_value_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    new_value_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_policy_audit_net ON policy_audit_log (network_id, created_at DESC);

CREATE TABLE IF NOT EXISTS alert_outbox (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    review_item_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_attempt TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    sent_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_outbox_pending ON alert_outbox (status, next_attempt);
