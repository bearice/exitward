-- Exitward daily alert digest (SQLite dialect).
-- alert_outbox gains two statuses and a digest reference:
--   held     - a review alert kept for the daily digest (never sent alone)
--   digested - included in a digest that was sent (sent_at = digest send time)
-- SQLite cannot ALTER a CHECK constraint, so alert_outbox is rebuilt with the
-- standard CREATE/INSERT SELECT/DROP/RENAME procedure, keeping every column
-- and index. No table references alert_outbox.
CREATE TABLE alert_outbox_new (
    id TEXT PRIMARY KEY,
    network_id TEXT NOT NULL,
    review_item_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed', 'held', 'digested')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_attempt TEXT NOT NULL,
    created_at TEXT NOT NULL,
    sent_at TEXT NULL,
    digest_id TEXT NULL
);

INSERT INTO alert_outbox_new (id, network_id, review_item_id, dedup_key, severity, title, body, status, attempts, last_error, next_attempt, created_at, sent_at)
SELECT id, network_id, review_item_id, dedup_key, severity, title, body, status, attempts, last_error, next_attempt, created_at, sent_at
FROM alert_outbox;

DROP TABLE alert_outbox;
ALTER TABLE alert_outbox_new RENAME TO alert_outbox;

CREATE INDEX IF NOT EXISTS idx_alert_outbox_pending ON alert_outbox (status, next_attempt);
CREATE INDEX IF NOT EXISTS idx_alert_outbox_sent ON alert_outbox (status, sent_at);
CREATE INDEX IF NOT EXISTS idx_alert_outbox_failed ON alert_outbox (status, next_attempt);
CREATE INDEX IF NOT EXISTS idx_alert_outbox_digest ON alert_outbox (digest_id) WHERE digest_id IS NOT NULL;

-- One row per digest period (period_key = local date of the scheduled send).
-- status: pending (to send / retrying), sent, merged (unsent, folded into a
-- later digest: merged_into), skipped (nothing to report, or the anchor row
-- written when the digest is first enabled). lease_until is the claim lease
-- of a send in progress.
CREATE TABLE IF NOT EXISTS alert_digests (
    id TEXT PRIMARY KEY,
    period_key TEXT NOT NULL UNIQUE,
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'merged', 'skipped')),
    item_count INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_attempt TEXT NOT NULL,
    lease_until TEXT NOT NULL,
    merged_into TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    sent_at TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_digests_status ON alert_digests (status, next_attempt);
CREATE INDEX IF NOT EXISTS idx_alert_digests_end ON alert_digests (period_end);
