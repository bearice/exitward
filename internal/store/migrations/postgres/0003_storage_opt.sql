-- Exitward storage optimization (PostgreSQL dialect): additive only.
-- 1. Add ingest_batch_watermarks to enforce a durable replay boundary when old
--    committed ingest_batches are pruned.
-- 2. Add retention indexes for fast chunked/indexed pruning.

CREATE TABLE IF NOT EXISTS ingest_batch_watermarks (
    agent_id TEXT NOT NULL,
    boot_epoch TEXT NOT NULL,
    pruned_through_seq BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, boot_epoch)
);

CREATE INDEX IF NOT EXISTS idx_flows_retention_state
    ON flow_summaries (state, ended_at);

CREATE INDEX IF NOT EXISTS idx_extsig_retention
    ON external_signals (observed_at);

CREATE INDEX IF NOT EXISTS idx_review_items_resolved
    ON review_items (status, resolved_at)
    WHERE resolved_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_ingest_batches_received
    ON ingest_batches (status, received_at);

CREATE INDEX IF NOT EXISTS idx_alert_outbox_sent
    ON alert_outbox (status, sent_at);

CREATE INDEX IF NOT EXISTS idx_alert_outbox_failed
    ON alert_outbox (status, next_attempt);

CREATE INDEX IF NOT EXISTS idx_nonces_expires
    ON confirmation_nonces (expires_at);
