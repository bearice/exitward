-- Exitward triage P2 (PostgreSQL dialect): additive only.
--
-- 1. flow_exemptions.dst_cidrs_json: optional destination IP prefixes (JSON
--    array of canonical masked CIDRs). '[]' = any destination IP, so every
--    existing exemption keeps its current meaning.
ALTER TABLE flow_exemptions ADD COLUMN IF NOT EXISTS dst_cidrs_json TEXT NOT NULL DEFAULT '[]';

-- 2. review_items.last_occurrence_at: event time of the newest real sighting
--    (set on creation, advanced only when occurrence_count increments).
--    Existing rows are backfilled from updated_at, the best available
--    approximation (it may also reflect enrichment / triage activity).
ALTER TABLE review_items ADD COLUMN IF NOT EXISTS last_occurrence_at TIMESTAMPTZ NULL;
UPDATE review_items SET last_occurrence_at = updated_at WHERE last_occurrence_at IS NULL;

-- 3. Network-wide reverse DNS for get_review_detail resolved_domains: one
--    bounded index range per (network_id, resolved_ip) newest first. The 0001
--    idx_dns_ip_lookup leads with host_id and cannot serve a cross-host
--    lookup without scanning every host of the network.
CREATE INDEX IF NOT EXISTS idx_dns_net_resolved_ip_observed ON dns_observations (network_id, resolved_ip, observed_at DESC);
