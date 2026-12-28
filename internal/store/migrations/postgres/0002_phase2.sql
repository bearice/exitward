-- Exitward Phase 2 schema (PostgreSQL dialect): additive only.

-- Operator-set host posture survives static inventory re-seeding.
ALTER TABLE hosts ADD COLUMN mode_locked BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE policy_rules ADD COLUMN kind TEXT NOT NULL DEFAULT 'permanent' CHECK (kind IN ('permanent', 'temp_grant'));
ALTER TABLE policy_rules ADD COLUMN expired_at TIMESTAMPTZ NULL;
ALTER TABLE policy_rules ADD COLUMN review_item_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_policy_rules_expiry ON policy_rules (network_id, expires_at) WHERE expires_at IS NOT NULL AND expired_at IS NULL AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_policy_rules_grant_key ON policy_rules (network_id, scope_id, pattern, l4_proto, dst_port) WHERE kind = 'temp_grant';

ALTER TABLE policy_audit_log ADD COLUMN assessment_id TEXT NOT NULL DEFAULT '';
ALTER TABLE policy_audit_log ADD COLUMN proposal_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE review_items ADD COLUMN resolution TEXT NOT NULL DEFAULT '';
ALTER TABLE review_items ADD COLUMN resolution_note TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_review_items_target ON review_items (network_id, target, status);

ALTER TABLE egress_baselines ADD COLUMN beacon_last_start TIMESTAMPTZ NULL;
ALTER TABLE egress_baselines ADD COLUMN beacon_samples BIGINT NOT NULL DEFAULT 0;
ALTER TABLE egress_baselines ADD COLUMN beacon_mean_sec DOUBLE PRECISION NOT NULL DEFAULT 0.0;
ALTER TABLE egress_baselines ADD COLUMN beacon_m2 DOUBLE PRECISION NOT NULL DEFAULT 0.0;

CREATE TABLE IF NOT EXISTS idempotency_ledger (
    principal TEXT NOT NULL,
    network_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    response_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (principal, network_id, operation, idempotency_key)
);

CREATE TABLE IF NOT EXISTS confirmation_nonces (
    nonce TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    network_id TEXT NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_revisions (
    network_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    state_version BIGINT NOT NULL,
    content_sha256 TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    signature_ed25519 TEXT NOT NULL,
    key_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (network_id, revision)
);

CREATE TABLE IF NOT EXISTS policy_outbox (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'published')),
    created_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NULL,
    UNIQUE (network_id, revision)
);

CREATE TABLE IF NOT EXISTS enrichment_cache (
    target_type TEXT NOT NULL CHECK (target_type IN ('domain', 'raw_ip')),
    target TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'fresh', 'stale', 'unavailable')),
    rdap_server TEXT NOT NULL DEFAULT '',
    registered_at TIMESTAMPTZ NULL,
    domain_age_days INTEGER NULL,
    registrar TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    org TEXT NOT NULL DEFAULT '',
    ti_matches_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_error TEXT NOT NULL DEFAULT '',
    fetched_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (target_type, target)
);

CREATE TABLE IF NOT EXISTS llm_budget (
    day TEXT PRIMARY KEY,
    used BIGINT NOT NULL DEFAULT 0
);

-- Immutable append-only audit trail and signed revision history.
CREATE OR REPLACE FUNCTION exitward_reject_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_policy_audit_append_only BEFORE UPDATE OR DELETE ON policy_audit_log
    FOR EACH ROW EXECUTE FUNCTION exitward_reject_mutation();
CREATE TRIGGER trg_policy_revisions_append_only BEFORE UPDATE OR DELETE ON policy_revisions
    FOR EACH ROW EXECUTE FUNCTION exitward_reject_mutation();
