-- Exitward: ML-DSA-65 second signature on policy revisions.
--
-- signature_mldsa65 is a base64 ML-DSA-65 signature (FIPS 204, context
-- "exitward/policy-revision/v1") over exactly the same payload_json bytes as
-- signature_ed25519; mldsa65_key_id is hex(sha256(raw public key)[:8]).
-- Additive only: rows written before this migration, or by a rolled-back
-- v0.14.0 binary (which names its INSERT columns explicitly), keep the empty
-- default and stay valid Ed25519-only revisions. payload_json is unchanged.
ALTER TABLE policy_revisions ADD COLUMN signature_mldsa65 TEXT NOT NULL DEFAULT '';
ALTER TABLE policy_revisions ADD COLUMN mldsa65_key_id TEXT NOT NULL DEFAULT '';
