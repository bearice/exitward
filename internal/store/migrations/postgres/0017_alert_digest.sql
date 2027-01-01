-- Exitward daily alert digest (PostgreSQL dialect).
-- alert_outbox gains two statuses and a digest reference:
--   held     - a review alert kept for the daily digest (never sent alone)
--   digested - included in a digest that was sent (sent_at = digest send time)
-- 0001_init declared the status CHECK inline (normally alert_outbox_status_check);
-- every CHECK constraint covering exactly the status column is dropped before
-- the canonical one is added. No rows are rewritten.
DO $$
DECLARE
    c RECORD;
BEGIN
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        JOIN pg_attribute att
          ON att.attrelid = con.conrelid
         AND att.attname = 'status'
        WHERE con.conrelid = 'alert_outbox'::regclass
          AND con.contype = 'c'
          AND con.conkey = ARRAY[att.attnum]
    LOOP
        EXECUTE format('ALTER TABLE alert_outbox DROP CONSTRAINT %I', c.conname);
    END LOOP;
END
$$;

ALTER TABLE alert_outbox ADD CONSTRAINT alert_outbox_status_check
    CHECK (status IN ('pending', 'sent', 'failed', 'held', 'digested'));
ALTER TABLE alert_outbox ADD COLUMN IF NOT EXISTS digest_id TEXT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_outbox_digest ON alert_outbox (digest_id) WHERE digest_id IS NOT NULL;

-- One row per digest period (period_key = local date of the scheduled send).
-- status: pending (to send / retrying), sent, merged (unsent, folded into a
-- later digest: merged_into), skipped (nothing to report, or the anchor row
-- written when the digest is first enabled). lease_until is the claim lease
-- of a send in progress.
CREATE TABLE IF NOT EXISTS alert_digests (
    id TEXT PRIMARY KEY,
    period_key TEXT NOT NULL UNIQUE,
    period_start TIMESTAMPTZ NOT NULL,
    period_end TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'merged', 'skipped')),
    item_count INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_attempt TIMESTAMPTZ NOT NULL,
    lease_until TIMESTAMPTZ NOT NULL,
    merged_into TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    sent_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_digests_status ON alert_digests (status, next_attempt);
CREATE INDEX IF NOT EXISTS idx_alert_digests_end ON alert_digests (period_end);
