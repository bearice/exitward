-- Exitward signal domain attribution schema (PostgreSQL dialect): additive only.

ALTER TABLE external_signals ADD COLUMN domain TEXT NOT NULL DEFAULT '';
ALTER TABLE external_signals ADD COLUMN domain_source TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_extsig_domain ON external_signals (network_id, domain);
