-- Exitward Phase 4 (issue #31): per-host optional TPROXY L7 inspection.
--
-- hosts.l7_inspect: '' (inherit the gateway nft-helper proxy.default_inspect),
-- 'none' (Layer 1 DNS-resolved allow sets only, never TPROXY-redirected) or
-- 'tls_sni' (Layer 1 + Layer 2 TPROXY TLS-SNI inspection). Additive only:
-- every existing host keeps '' and therefore its current behaviour.
ALTER TABLE hosts ADD COLUMN l7_inspect TEXT NOT NULL DEFAULT '';
