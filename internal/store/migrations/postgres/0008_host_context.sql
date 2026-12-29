-- Exitward structured host context (PostgreSQL dialect): additive only.
-- Persistent, operator-curated ADVISORY host context (summary, os, owner,
-- tags, services, expected_egress, triage_guidance) stored as bounded
-- canonical JSON text. Editing it never touches policy_rules,
-- network_state.state_version, or signed policy revisions. context_version
-- is the optimistic-concurrency counter (0 = never edited at runtime, so
-- static_hosts YAML seeding still owns the context and notes).
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS context_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS context_version BIGINT NOT NULL DEFAULT 0 CHECK (context_version >= 0);
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS context_updated_at TIMESTAMPTZ NULL;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS context_updated_by TEXT NOT NULL DEFAULT '';

-- Stable keyset pagination for list_review_items (risk order and newest order).
CREATE INDEX IF NOT EXISTS idx_review_items_keyset_risk ON review_items (network_id, risk_score DESC, updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_review_items_keyset_created ON review_items (network_id, created_at DESC, id DESC);
