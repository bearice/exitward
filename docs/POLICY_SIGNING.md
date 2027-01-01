# Policy signing: Ed25519 + ML-DSA-65

Exitward signs every policy object it hands out twice: with the existing
Ed25519 key and with an ML-DSA-65 key (FIPS 204). Verifiers can require
Ed25519 only (the default, v0.14.0 behaviour) or both signatures.

Why: NIST deprecates Ed25519 for new signatures after 2027-12-31. A dual
signature stays acceptable as long as one component is approved, and ML-DSA-65
is NIST's default parameter set. Both schemes come from the Go 1.27 standard
library (`crypto/ed25519`, `crypto/mldsa`). There is no third-party crypto.

## What is signed

| Object | Where | Ed25519 | ML-DSA-65 |
|---|---|---|---|
| Agent policy bundle (`exitward.agent_policy.v1`) | `GET /api/v1/agent/policy` envelope | `signature_ed25519` | `signature_mldsa65` + `mldsa65_key_id`, context `exitward/agent-policy/v1` |
| Policy revision (`exitward.policy.v1`) | `policy_revisions` row, `/api/v1/revisions/latest`, MCP `get_latest_revision` | `signature_ed25519` | `signature_mldsa65` + `mldsa65_key_id`, context `exitward/policy-revision/v1` |

- Both signatures cover exactly the same bytes: the canonical `payload_json`.
- The ML-DSA-65 signature uses a FIPS 204 context string. A revision signature
  can therefore never verify as an agent bundle signature, and the other way
  round. The Ed25519 signature has no context, because v0.14.0 verifiers
  define its format.
- `payload_json` is unchanged. v0.14.0 verifiers re-encode the payload and
  require identical bytes, so no field could be added to it. The payload
  `key_id` is still the Ed25519 key id. The ML-DSA fields sit next to
  `payload_json` in the envelope and are left out (`omitempty`) when empty, so
  an envelope without them is byte-for-byte a v0.14.0 envelope.

## Key ids

- Ed25519: `key_id` = hex of the first 8 bytes of SHA-256 over the raw 32-byte
  public key. This is unchanged.
- ML-DSA-65: `mldsa65_key_id` = hex of the first 8 bytes of SHA-256 over the
  raw 1952-byte public key. It is built the same way over a different key.
- The Ed25519 `key_id` is inside the signed payload and chooses the pinned
  Ed25519 key. The `mldsa65_key_id` is an unsigned hint in the envelope that
  chooses the pinned ML-DSA-65 key. Changing the hint can only make
  verification fail.

## Server keys

The ML-DSA-65 key is loaded exactly like the Ed25519 key:

1. `policy.mldsa65_signing_key_env`: an env var holding the 32-byte seed as
   base64 or hex.
2. `policy.mldsa65_signing_key_path`: a PKCS#8 PEM file. If it is missing it
   is generated with mode 0600 and `O_EXCL`.
3. Otherwise `<policy.data_dir>/policy_signing_mldsa65.pem` is used, and
   generated on first start.

An upgrade leaves `policy_signing_ed25519.pem` untouched. The Ed25519 key id
and the protected-host confirmation-token key, which is still derived from the
Ed25519 seed, stay the same.

At startup the server logs both keys:

```
policy signer ready key_id=… public_key_b64=…
policy ML-DSA-65 signer ready algorithm=ml-dsa-65 mldsa65_key_id=… mldsa65_public_key_b64=…
```

`GET /api/v1/revisions/latest` and MCP `get_latest_revision` return these
fields. All of them are additive; `algorithm`, `key_id` and `public_key_b64`
still describe the Ed25519 key.

- `algorithms`: `["ed25519","ml-dsa-65"]`
- `mldsa65_key_id`
- `mldsa65_public_key_b64`: the raw key, base64
- `signing_keys`: one object per key with `algorithm`, `key_id`,
  `public_key_b64` and `public_key_pem`

The Console Policies page shows both key ids.

### Creating a new key (rotation)

```sh
exitward-cli policy-keygen --alg ml-dsa-65 --out /var/lib/exitward/policy_signing_mldsa65.next.pem \
  --pub-out /tmp/mldsa65.next.pub.pem
exitward-cli policy-keygen --alg ed25519   --out /var/lib/exitward/policy_signing_ed25519.next.pem
```

The command writes the private key only to `--out` (PKCS#8 PEM, mode 0600). It
refuses to overwrite an existing file. It prints only public material: the
algorithm, the key id, the raw base64 public key and the PKIX PEM. Run it as
the server's user, or `chown` the file to that user afterwards.

OpenSSL 3.5 can also create keys, but it writes ML-DSA private keys in the
"seed + expanded" form, and Go rejects that form. Convert such a key with
`openssl pkey -in k.pem -provparam ml-dsa.output_formats=seed-only -out k-seed.pem`.
OpenSSL public key PEMs (`openssl pkey -pubout`) can be used as they are.

## Verifiers

The agent `policy_sync` block and `exitward-nft-helper` take the same keys.
The privileged helper decides from its own config and never from anything the
agent sends.

```yaml
public_key: "<Ed25519, base64 or hex>"            # as before (or public_key_file)
additional_public_keys: ["<Ed25519>"]             # optional, for rotation
additional_public_key_files: ["/etc/…/ed.pem"]    # optional, PKIX PEM or raw text
mldsa65_public_keys: ["<raw 1952-byte key, base64 or hex>"]
mldsa65_public_key_files: ["/etc/…/mldsa65.pem"]  # PKIX "PUBLIC KEY" PEM or raw text
signature_mode: ed25519                           # or ed25519+mldsa65
```

All of these are optional. Without them the behaviour is exactly v0.14.0's.

- **`ed25519`** (default): a valid Ed25519 signature from a pinned key is
  required. If ML-DSA-65 keys are pinned, the ML-DSA-65 signature is still
  checked and reported in health, but a missing or bad one never causes a
  rejection. Use this state to confirm the pin before you switch.
- **`ed25519+mldsa65`**: both signatures are required, each from a pinned key.
  A missing, empty, stripped, malformed, truncated, wrong-context or wrong
  ML-DSA-65 signature, or an unknown ML-DSA-65 key id, is rejected. This
  happens at every verifier: the agent syncer (on fetch and on cache load), the
  nft-helper (on stage, on commit and on state load), the TPROXY proxy, the
  flow evictor, and the DNS RPZ and Suricata dataset exporters. All of them use
  one function, `protocol.PolicyTrust.VerifyAgentPolicyEnvelope`, so removing a
  field cannot downgrade the check.

**Key pairing.** Any pinned Ed25519 key together with any pinned ML-DSA-65 key
is accepted. Pairing specific keys would add nothing. Every pinned key is
already fully trusted by the operator. An attacker would still need to forge
both signatures, each under some trusted key. Pairing would also make rotation
harder: each algorithm's key could no longer be rotated on its own schedule.

**Health.** The agent's `policy_sync` adapter reports these counters:

- `signature_requires_mldsa65`: 0 or 1
- `signature_mldsa65_verified`: 1 when the current bundle carried a valid
  ML-DSA-65 signature from a pinned key
- `trusted_ed25519_keys`: number of pinned Ed25519 keys
- `trusted_mldsa65_keys`: number of pinned ML-DSA-65 keys

The counters appear in the gateway `health_summary` (REST `GET /api/v1/gateways`, MCP `get_gateway_health`). The `nft_helper` adapter reports `signature_requires_mldsa65` from the helper’s
own configured mode (`signature_mode` in the helper's `/v1/status`).

## Rollback protection across changes

The rollback high-water mark (HWM) is kept in signed envelopes: the agent's
`<cache_path>.hwm` sidecar and cache, and the helper's `hwm_path`. When a
stored envelope is loaded:

- To restore the **rollback floor**, only a valid Ed25519 signature from a
  pinned key is required. A sidecar written before the switch, or by an old
  server, therefore keeps its floor when you move to `ed25519+mldsa65`. A
  floor can only cause older policy to be refused. It never allows anything.
- To **enforce** a stored envelope, it must pass the configured mode. A legacy
  envelope in dual mode is not enforced. The agent asks the server for a fresh
  bundle, and the helper loads its strict bootstrap ruleset until the agent
  stages one. Nothing needs a manual reset.
- A dual-signed copy of the same bundle has the same payload and the same
  SHA-256, so it passes the HWM check. A newer bundle passes as well. An older
  one is refused as a rollback.
- Key rotation does not affect the HWM. It does not depend on the key. One
  limit: the signed sidecar must still verify under a pinned Ed25519 key.
  **Remove an old Ed25519 key only after both sidecars hold a bundle signed by
  the new key** (see the check in step 3 below). If you remove it too early,
  the agent and helper fail closed with "manual reset required" instead of
  silently dropping the floor.

## Compatibility with v0.14.0

| Combination | Result |
|---|---|
| Old agent + new server | Works. The old agent ignores the extra envelope fields. The payload and the Ed25519 signature are unchanged. |
| New agent + old server | Works in `ed25519` mode. `ed25519+mldsa65` rejects it ("ml-dsa-65 signature missing"), so switch only after the server is upgraded. |
| New agent + old helper (for example the agent restarts first during a switch) | The old helper rejects the ML-DSA fields as unknown (HTTP 400). The agent retries once with the v0.14.0 envelope: same payload, same Ed25519 signature. A new helper never triggers this retry, and in dual mode it rejects the legacy envelope under its own config. |
| Old agent + new helper | Works in `ed25519` mode. In dual mode it is rejected, because the old agent drops the ML-DSA fields. |
| Helper or agent state written by a new binary, then rolled back | The old binaries read it with lenient JSON decoding and verify the Ed25519 signature as before. |
| Database | Migration `0016_revision_mldsa65` adds two `TEXT NOT NULL DEFAULT ''` columns. The old binary names its INSERT columns explicitly and ignores migrations it does not know, so it keeps working after 0016. Revisions it writes have empty ML-DSA fields, which the new server relays as Ed25519-only revisions. |

## Staged rollout

### Step 1: deploy and sign with both (server and gateway binaries)

1. Deploy the new version to the server and the gateways. Leave the config
   unchanged.
2. Check:
   - The server log shows `policy ML-DSA-65 signer ready`, and
     `<data_dir>/policy_signing_mldsa65.pem` exists with mode 0600.
   - The Ed25519 `key_id` is unchanged.
   - `GET /api/v1/revisions/latest` lists two `signing_keys`.
   - The agent `policy_sync` and `nft_helper` adapters are `ok`, and the
     applied revision is advancing.
   - `jq 'has("signature_mldsa65")'` on the agent's `<cache_path>.hwm` and
     on the helper's `hwm_path` prints `true` once a new bundle has been
     fetched.
3. Rollback: deploy the previous version. Keep
   `policy_signing_mldsa65.pem`, because it is reused when you roll forward.
   Migration 0016 can stay in place.

### Step 2: pin the ML-DSA-65 key and require both

1. On the gateway, set `mldsa65_public_keys` (or `mldsa65_public_key_files`)
   for both the agent `policy_sync` block and the nft-helper. Leave
   `signature_mode: ed25519` for one deploy.
2. Check that the `policy_sync` counters show `trusted_mldsa65_keys=1` and
   `signature_mldsa65_verified=1`. If verified is 0, the pin is wrong. Fix it
   before continuing.
3. Set `signature_mode: ed25519+mldsa65` in both configs and deploy.
4. Check:
   - `signature_requires_mldsa65=1` on both the `policy_sync` and `nft_helper`
     adapters.
   - Helper status `mode=active`, `signature_mode=ed25519+mldsa65`, and an
     empty `last_error`.
   - Policy changes still reach the gateway.
5. Rollback: set `signature_mode: ed25519` (or remove it) and deploy. The HWM
   carries over unchanged in both directions.

### Rotating a key (either algorithm, no outage)

1. Create the new key on the server with `exitward-cli policy-keygen` (see
   above) and note its key id.
2. On the gateway, add the new public key to `additional_public_keys` or
   `mldsa65_public_keys`, in the agent and in the helper, and deploy. Both the
   old and the new key are now trusted.
3. On the server, point `policy.signing_key_path` or
   `policy.mldsa65_signing_key_path` at the new file and restart. Agents
   receive a bundle signed with the new key at their next sync (30 s by
   default).
4. Check that `jq -r '.payload_json.key_id' <cache_path>.hwm` and
   `jq -r '.payload_json.key_id' <hwm_path>` show the new Ed25519 key id. For
   ML-DSA, use `jq -r .mldsa65_key_id`.
5. Remove the old public key from the gateway configs and deploy.
6. Rotating the Ed25519 key invalidates protected-host confirmation tokens
   that are still outstanding (TTL 300 s by default), because their key is
   derived from the Ed25519 seed. Stored revisions signed by an old Ed25519
   key are still relayed after a digest check, as before.
