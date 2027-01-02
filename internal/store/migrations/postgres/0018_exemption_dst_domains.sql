-- Exitward flow exemption destination names (PostgreSQL dialect): additive only.
--
-- flow_exemptions.dst_domains_json: optional destination names (JSON array of
-- normalized names; "*.example.com" = subdomains of example.com only). '[]'
-- = no name narrowing, so every existing exemption keeps its meaning. A rule
-- with names applies only to raw-IP flows whose destination the same host
-- reached by one of those names (SNI, HTTP Host or in-TTL DNS) recently.
ALTER TABLE flow_exemptions ADD COLUMN IF NOT EXISTS dst_domains_json TEXT NOT NULL DEFAULT '[]';
