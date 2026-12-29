-- Exitward read-only external threat-intel decisions (PostgreSQL dialect): additive only.
-- Mirrors CrowdSec LAPI decisions (ban/captcha on ip, range, domain) so the
-- correlator can raise ti_hit reviews. Never creates or alters egress
-- policy_rules or revisions, and never locks or rewrites existing tables.

CREATE TABLE IF NOT EXISTS external_decisions (
    source_instance TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL,
    value TEXT NOT NULL,
    decision_type TEXT NOT NULL DEFAULT 'ban',
    scenario TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    sync_generation BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (source_instance, decision_id)
);
CREATE INDEX IF NOT EXISTS idx_extdec_match ON external_decisions (network_id, scope, value, expires_at);
CREATE INDEX IF NOT EXISTS idx_extdec_expiry ON external_decisions (expires_at);
