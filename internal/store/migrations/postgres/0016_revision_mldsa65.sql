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

-- policy_signing_keys records every policy signing key the server has used,
-- per algorithm. On startup the server refuses to silently generate or load a
-- different key than the active one recorded here (a lost key file would
-- otherwise lock out gateways that pinned the old key); a deliberate rotation
-- retires the old row. Additive: v0.14.0 ignores the table.
CREATE TABLE IF NOT EXISTS policy_signing_keys (
    algorithm TEXT NOT NULL,
    key_id TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    first_used_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ NULL,
    PRIMARY KEY (algorithm, key_id)
);
