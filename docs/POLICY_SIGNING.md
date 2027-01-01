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
   base64 or hex. If the option is set but the variable is unset or empty,
   startup fails (it never falls back to another key).
2. `policy.mldsa65_signing_key_path`: a PKCS#8 PEM file.
3. Otherwise `<policy.data_dir>/policy_signing_mldsa65.pem`.

A missing key file is generated (mode 0600, `O_EXCL`) **only if no key of that
algorithm has ever been used** (see the key registry below): on a fresh
install, and for ML-DSA-65 on the first start after the upgrade. The server
logs `generated a NEW policy signing key; back it up` when it does.

For Ed25519 an empty `signing_key_env` still falls back to the key file with a
warning, as in v0.14.0, because existing installs may rely on it. The registry
check below still applies to whichever key that loads.

### Key registry: no silent key replacement

The server records every signing key it uses in the `policy_signing_keys`
table (migration 0016): algorithm, key id, public key, first use and, once
rotated away, retirement time. At startup, for each algorithm:

- If a key is active in the registry and the configured key (env, file or
  generated) has a different key id, or its file is missing, startup fails
  with an error that names the active key id and says how to restore it or
  rotate on purpose. No file is created. Gateways that pin the active key are
  therefore never locked out by a lost file or an unset env var.
- If the registry has no entry yet for that algorithm (the first start of
  this version) but stored policy revisions were signed by some key id, a
  missing key file is also an error rather than a new key. A present key file
  that differs from the revision key id only logs a warning, because a
  v0.14.0 install may have swapped the key by hand.
- Otherwise the key is recorded as active.

Restoring from backup is always the fix for an unplanned loss. To replace a
key on purpose, see "Rotating a key" below; the server accepts a different key
only when `policy.rotate_from_key_id` (Ed25519) or
`policy.mldsa65_rotate_from_key_id` (ML-DSA-65) names the currently active key
id, and then retires that key. A value that no longer names the active key
(for example left over from an earlier rotation) allows nothing. A rotation
never generates a key: if `rotate_from_*` is set and the configured key file
is missing or unreadable (for example a typo in the path), startup fails and
the registry is left unchanged.

New key files are fsynced together with their directory before the key is
registered, so a power loss cannot leave a registered key without its file.

**Back up both key files** (`policy_signing_ed25519.pem` and
`policy_signing_mldsa65.pem` in `data_dir`) before any gateway requires them,
**in the same backup set as the database**. The database records only public
keys. Restoring one without the other either refuses to start (good) or, in
one double-failure case, creates a new key: if the database is restored to a
state from before this version (no registry rows and no ML-DSA-signed
revisions) **and** the ML-DSA-65 key file is lost, the server cannot tell
this from a first upgrade and generates a new ML-DSA-65 key, with only the
`generated a NEW policy signing key` warning. Gateways in `ed25519+mldsa65`
mode then reject policy until the old key is restored or the new public key
is pinned. Watch for that warning after any restore.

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

**Duplicate keys.** Pinning the same key twice (in either list, or once
inline and once as a file) is a config error at startup, not silently merged.
It usually means a rotation step was pasted twice or the wrong key was copied.

**Health.** The agent's `policy_sync` adapter reports these counters:

- `signature_requires_mldsa65`: 0 or 1
- `signature_mldsa65_verified`: 1 when the current bundle carried a valid
  ML-DSA-65 signature from a pinned key
- `trusted_ed25519_keys`: number of pinned Ed25519 keys
- `trusted_mldsa65_keys`: number of pinned ML-DSA-65 keys

The counters appear in the gateway `health_summary` (REST `GET /api/v1/gateways`,
MCP `get_gateway_health`). The `nft_helper` adapter relays from the helper's
`/v1/status`:

- `signature_requires_mldsa65`: the helper's own configured mode
- `signature_mldsa65_verified`: whether the helper's applied bundle verified
  against the **helper's own** pinned ML-DSA-65 keys. The helper computes this
  in both modes, so a wrong helper pin is visible while it still runs
  `ed25519`.

These counters are reported by the agent, which is not the trust anchor. For
the privileged helper, confirm on the gateway itself through its socket:

```sh
curl -s --unix-socket /run/exitward-nft-helper/nft-helper.sock http://helper/v1/status | jq
```

The helper status has `signature_mode`, `mldsa65_verified`,
`mldsa65_key_id`, `mldsa65_error` (why it did not verify, for example
`ml-dsa-65 key_id "…" is not pinned`), `trusted_mldsa65_key_ids`,
`last_rejection`, `mldsa65_floor_revision` (the revision of its dual-signed
rollback floor, see below), `mldsa65_floor_ignored` (informational, see
below), and `blocked` / `blocked_reason`.
`mldsa65_verified` is absent while the helper runs its bootstrap ruleset.

- `blocked: true` means the helper refuses **every** stage and commit because
  one of its own stored marks (`hwm_path` or `hwm_path.mldsa65`) could not be
  loaded. `blocked_reason` names the file, the problem and how to recover
  (see "Recovering from a blocked high-water mark" below). The helper sets it
  at start from its own files; nothing on the socket can change or clear it.
  The reason is also copied into `last_error`, so agents older than this
  field still report `nft_helper` as degraded. The policy the helper already
  applied stays enforced.
- `last_rejection` is **informational only**: the latest refused stage or
  commit, with its reason and time. It stays set after later successes, but
  the agent can overwrite it with any request the helper refuses (for example
  a commit with an unknown `stage_id`), so a compromised agent can hide an
  earlier signature or rollback rejection there. Do not rely on it for
  security decisions; use `blocked` / `blocked_reason` and the helper journal
  (every rejection is logged as `policy stage rejected` or `policy commit
  rejected`).

## Rollback protection across changes

The rollback high-water mark (HWM) is kept in signed envelopes: the agent's
`<cache_path>.hwm` sidecar and cache, and the helper's `hwm_path`. Next to
each there is a **dual-signed floor**: `<cache_path>.hwm.mldsa65` and
`<hwm_path>.mldsa65`, holding the newest accepted bundle whose ML-DSA-65
signature verified against a pinned key (written only once an ML-DSA-65 key
is pinned, in either mode).

- In `ed25519` mode a valid Ed25519 signature from a pinned key is enough for
  the normal mark, as before.
- **Ratchet.** A bundle without a valid ML-DSA-65 signature is accepted only
  if it is strictly newer than the dual-signed floor. A copy of the current
  bundle with the ML-DSA-65 signature stripped (which an attacker running as
  the agent, or on the network path, could produce) is refused with
  `409 … would replace a dual-signed high-water mark …`. A genuinely newer
  Ed25519-only bundle, for example from a server rolled back to an older
  version, is still accepted in `ed25519` mode, so policy never gets stuck;
  the dual-signed floor stays where it was.
- In `ed25519+mldsa65` mode a stored envelope counts as the normal mark, and
  may be enforced, only if it passes **both** signatures. A stored envelope
  that verifies only under Ed25519 is **ignored**, and the dual-signed floor
  is used instead (if there is none, there is no floor). No manual reset is
  needed: the agent fetches a fresh bundle and the helper loads its strict
  bootstrap ruleset until the agent stages one.
- A stored envelope (either file) that cannot be read or fails Ed25519 too
  (corrupt, foreign, or signed by an Ed25519 key that is no longer pinned)
  fails closed: every update is refused ("manual reset required") until the
  operator fixes it, and the file is never overwritten. The helper status
  shows `blocked: true` and `blocked_reason`; the agent's `policy_sync` or
  `nft_helper` adapter is `error` with the same reason, and so is the
  gateway `health_summary`. See "Recovering from a blocked high-water mark".
  A dual-signed floor whose ML-DSA-65 key is no longer pinned is ignored
  with a warning (every bundle signed with the new key is newer than it);
  the helper status shows this as information in `mldsa65_floor_ignored`
  (not `blocked`) until the next bundle with a valid ML-DSA-65 signature
  re-seeds the floor.

Why Ed25519-only marks are ignored in dual mode: if the Ed25519 key was ever
compromised, an attacker could have written a mark with a huge revision
number before the switch. Trusting it afterwards would lock out real policy
for good, which is exactly what requiring ML-DSA-65 is meant to prevent.

Remaining window: after the switch the floor is the newest bundle that was
dual-signed when it was applied. If Ed25519-only bundles were applied after it
(a rolled-back server, or an agent that stripped the signature from newer
bundles it relayed), the dual-signed floor bundle itself, or a dual-signed
bundle between it and them, could be applied once more while still valid
(`revision_validity_sec`, 24 h by default). An attacker running as the agent
could equally have frozen the helper at that bundle by not relaying newer
ones, so this adds no new capability, but the switch check below makes sure
the window is empty: before switching, the helper's
`mldsa65_floor_revision` must equal its `applied_revision` and
`mldsa65_verified` must be `true`.

Other notes:

- A dual-signed copy of the same bundle has the same payload and the same
  SHA-256, so it passes the HWM check. A newer bundle passes as well. An older
  one is refused as a rollback.
- Key rotation does not affect the HWM. It does not depend on the key. One
  limit: every stored mark, including the dual-signed floors, must still
  verify under pinned keys. **Remove an old key only after all four files
  (`<cache_path>.hwm`, `<cache_path>.hwm.mldsa65`, `hwm_path`,
  `hwm_path.mldsa65`) hold a bundle signed by the new key** (see the check in
  the rotation steps). If you remove an old Ed25519 key too early, the agent
  and helper fail closed and report `blocked` as above; if you remove an old
  ML-DSA-65 key too early, the stored mark is ignored as above.

### Recovering from a blocked high-water mark

What the operator sees:

- Helper socket status: `blocked: true`; `blocked_reason` like `helper
  dual-signed high-water mark /var/lib/exitward-nft-helper/policy.hwm.mldsa65
  cannot be loaded (…); every policy update is refused until it is fixed
  (manual reset required). To recover, …`; the same text at the start of
  `last_error`. `mode` stays `active` if the normal mark was restored (that
  policy is still enforced) or `bootstrap` if the normal mark itself is bad.
- Agent health: `nft_helper` is `error` with `nft helper refuses policy
  updates: <blocked_reason>`; for the agent's own files, `policy_sync` is
  `error` with the reason in `reason`. The gateway `health_summary` (REST
  `GET /api/v1/gateways`, MCP `get_gateway_health`) lists the same text under
  `reasons`.
- Helper journal: `helper high-water mark unusable; refusing policy updates`
  with the path.

How to recover depends on the problem in the reason:

1. **`ed25519 key_id "…" is not pinned`**: the file was signed by a key you
   removed too early. Pin that key again as an additional key (next to the
   current one) in the helper and/or agent config and deploy. Both start
   unblocked. Wait until a bundle signed with the current key has been
   applied and, for the floor, one carrying a valid ML-DSA-65 signature
   (`mldsa65_floor_revision == applied_revision` in the helper status), then
   remove the old key again. If the server cannot sign with ML-DSA-65 right
   now (rolled back), keep the old key pinned until it can.
2. **Anything else** (corrupt JSON, unreadable, foreign signature), or if you
   cannot re-pin the key: stop the service, move the named file aside (keep
   it for inspection) and start it again. For a `.mldsa65` floor file the
   helper re-seeds it from `hwm_path` if that is dual-signed, otherwise from
   the next dual-signed bundle; for `hwm_path` the helper starts like a fresh
   install (bootstrap until the agent stages a bundle). Moving a floor file
   aside gives up the ratchet it held (see "Remaining window" above): do it
   only in `ed25519` mode, or make sure the agent then relays the current
   server revision.

**If you suspect the Ed25519 key was compromised before the switch** (in
`ed25519` mode a forged mark can block real policy with "rollback rejected"):
rotate the Ed25519 key, then switch the gateway to `ed25519+mldsa65`; the
forged mark is ignored and the next real dual-signed bundle is accepted. If
you must stay in `ed25519` mode, stop the agent and helper, move the agent's
`<cache_path>` and `<cache_path>.hwm` and the helper's `hwm_path` aside, and
start them again; they start like a fresh install (helper in bootstrap until
the agent stages a bundle).

## Compatibility with v0.14.0

| Combination | Result |
|---|---|
| Old agent + new server | Works. The old agent ignores the extra envelope fields. The payload and the Ed25519 signature are unchanged. |
| New agent + old server | Works in `ed25519` mode. `ed25519+mldsa65` rejects it ("ml-dsa-65 signature missing"), so switch only after the server is upgraded. |
| New agent + old helper (for example the agent restarts first during a switch) | The old helper rejects the ML-DSA fields as unknown (HTTP 400). The agent retries once with the v0.14.0 envelope: same payload, same Ed25519 signature. A new helper never triggers this retry, and in dual mode it rejects the legacy envelope under its own config. |
| Old agent + new helper | Works in `ed25519` mode. In dual mode it is rejected, because the old agent drops the ML-DSA fields. |
| Helper or agent state written by a new binary, then rolled back | The old binaries read it with lenient JSON decoding and verify the Ed25519 signature as before. |
| New helper **config** on an old helper binary | Refused at startup: v0.14.0 rejects unknown config keys (`mldsa65_public_keys`, `mldsa65_public_key_files`, `additional_public_keys`, `additional_public_key_files`, `signature_mode`). A rollback of the helper binary must remove them in the same switch. |
| Old server binary after this version ran | Works, but it ignores `policy_signing_keys` and would again generate a key if a file is missing. |
| Database | Migration `0016_revision_mldsa65` adds two `TEXT NOT NULL DEFAULT ''` columns. The old binary names its INSERT columns explicitly and ignores migrations it does not know, so it keeps working after 0016. Revisions it writes have empty ML-DSA fields, which the new server relays as Ed25519-only revisions. |

## Staged rollout

Commands below use the paths of the reference deployment (server on saber,
gateway on lynx); adjust to yours. The server's API listens on the LAN over
plain HTTP, so **read public keys on the server host itself**, never from
another machine over the LAN, and cross-check the key id.

### Step 1: deploy and sign with both (server and gateway binaries)

1. Deploy the new version to the server and the gateways. Leave the config
   unchanged.
2. Check on the server:
   - The log shows `generated a NEW policy signing key; back it up
     algorithm=ml-dsa-65` once, then `policy ML-DSA-65 signer ready`, and
     `<data_dir>/policy_signing_mldsa65.pem` exists with mode 0600.
   - The Ed25519 `key_id` is unchanged, and there is no
     "generated a NEW … ed25519" line.
   - `GET /api/v1/revisions/latest` lists two `signing_keys`.
3. **Back up** `/var/lib/exitward/policy_signing_mldsa65.pem` (and
   `policy_signing_ed25519.pem` if it is not backed up yet) the same way as
   other secrets, before step 2. Losing it after gateways require it means a
   planned rotation; the server refuses to start rather than silently
   replacing it.
4. Check on the gateway:
   - The agent `policy_sync` and `nft_helper` adapters are `ok`, and the
     applied revision is advancing.
   - `jq 'has("signature_mldsa65")'` on the agent's `<cache_path>.hwm` and on
     the helper's `hwm_path` prints `true` once a new bundle has been fetched.
     (This is informational; the helper's dual-signed floor is only written
     once its ML-DSA-65 key is pinned in step 2.)
5. Rollback: deploy the previous version. Keep
   `policy_signing_mldsa65.pem`, because it is reused when you roll forward.
   Migration 0016 can stay in place. When rolling forward again, follow
   step 2 from the start (pin in `ed25519` mode first).

### Step 2: pin the ML-DSA-65 key and require both

1. Read the ML-DSA-65 public key **on the server host**:

   ```sh
   journalctl -u exitward-server -b | grep 'ML-DSA-65 signer ready'
   # → mldsa65_key_id=<16 hex> mldsa65_public_key_b64=<base64>
   ```

   Cross-check the key id from the copied value before pinning it (key id =
   first 8 bytes of SHA-256 over the raw 1952-byte key):

   ```sh
   echo '<base64>' | base64 -d | sha256sum | cut -c1-16
   ```

   The same fields are in `GET /api/v1/revisions/latest` (needs a token; run
   it on the server host against its own listen address).
2. On the gateway, set `mldsa65_public_keys` (or `mldsa65_public_key_files`)
   for both the agent `policy_sync` block and the nft-helper. Leave
   `signature_mode: ed25519` for one deploy.
3. Check the pin while still in `ed25519` mode:
   - Agent: `policy_sync` counters show `trusted_mldsa65_keys=1` and
     `signature_mldsa65_verified=1`.
   - Helper, through its socket on the gateway (not via agent health):

     ```sh
     curl -s --unix-socket /run/exitward-nft-helper/nft-helper.sock http://helper/v1/status \
       | jq '{mode, signature_mode, mldsa65_verified, mldsa65_key_id, mldsa65_error, trusted_mldsa65_key_ids, applied_revision, mldsa65_floor_revision, blocked, blocked_reason}'
     ```

     expect `mode=active`, `signature_mode=ed25519`, `mldsa65_verified=true`,
     `blocked` null, and `mldsa65_key_id` equal to the server's key id. If it is false,
     `mldsa65_error` says why; fix the pin before continuing.
   - The **helper's own** floor is current: in the same status,
     `mldsa65_floor_revision` equals `applied_revision`, or on the gateway
     `jq 'has("signature_mldsa65")' <hwm_path>` prints `true`. The agent's
     sidecar and the agent-relayed health counters are not the check here:
     the agent is not trusted by the helper.
4. Set `signature_mode: ed25519+mldsa65` in both configs and deploy. Under a
   strict threat model (agent possibly compromised): stop the agent, repeat
   the helper check of step 3, switch and restart the helper, then start the
   agent with its new config.
5. Check:
   - Helper socket status: `mode=active`, `signature_mode=ed25519+mldsa65`,
     `mldsa65_verified=true`, no `blocked`, empty `last_error`, and no new
     `last_rejection` (informational; see above).
   - `signature_requires_mldsa65=1` on both the `policy_sync` and
     `nft_helper` adapters.
   - Policy changes still reach the gateway.
6. Rollback:
   - Config only: set `signature_mode: ed25519` (or remove it) and deploy.
     The dual-signed floor carries over in both directions.
   - Binaries back to v0.14.0: the v0.14.0 helper **refuses to start** with
     the new config keys. Remove `signature_mode`, `mldsa65_public_keys`,
     `mldsa65_public_key_files`, `additional_public_keys` and
     `additional_public_key_files` from the helper (and agent) config **in the
     same switch** as the binary downgrade. The sidecars stay readable. The
     same applies to v0.15.0.
   - After any rollback (config or binaries), roll forward in `ed25519` mode
     first: wait until the helper status shows `mldsa65_verified=true` and
     `mldsa65_floor_revision` equal to `applied_revision`, then switch again
     as in step 4. An old binary leaves Ed25519-only marks and does not update
     the dual-signed floor, so switching straight into dual mode would fall
     back to an older floor.

### Rotating a key (either algorithm, no outage)

1. Create the new key on the server with `exitward-cli policy-keygen` (see
   above) at the path the server will use, note its key id, and back it up.
2. On the gateway, add the new public key to `additional_public_keys` or
   `mldsa65_public_keys`, in the agent and in the helper, and deploy. Both the
   old and the new key are now trusted. Confirm with the helper socket status
   (`trusted_mldsa65_key_ids` for ML-DSA).
3. Check that the new key file exists at the configured path and is owned by
   the server's user. A rotation never generates a key: a missing or
   unreadable file is a startup error and nothing changes. Then point
   `policy.signing_key_path` or `policy.mldsa65_signing_key_path` at the new
   file, **and** set
   `policy.rotate_from_key_id` or `policy.mldsa65_rotate_from_key_id` to the
   **old** (currently active) key id, then restart. Without it the server
   refuses to start with the mismatch error. It logs `policy signing key
   rotated deliberately` and retires the old key in the registry. Agents
   receive a bundle signed with the new key at their next sync (30 s by
   default). The `rotate_from_*` value can stay or be removed later; once the
   new key is active it allows nothing further. Right after the restart,
   compare the key id in the server log (`signer ready`) with the
   `policy-keygen` output.
4. Before removing the old key, check **all four** stored marks, not only
   the `.hwm` files:
   - `jq -r '.payload_json.key_id'` on `<cache_path>.hwm`,
     `<cache_path>.hwm.mldsa65`, `<hwm_path>` and `<hwm_path>.mldsa65` shows
     the new Ed25519 key id (for ML-DSA, `jq -r .mldsa65_key_id` on the same
     files). A `.mldsa65` file that does not exist yet (no ML-DSA key pinned)
     is fine.
   - In the helper socket status, `mldsa65_floor_revision` equals
     `applied_revision` (once an ML-DSA-65 key is pinned), `blocked` is
     absent, and `mldsa65_key_id` shows the new key for an ML-DSA rotation.

   The floor files only move forward on a bundle whose ML-DSA-65 signature
   verified. If the server ran an old binary for a while (it signs with
   Ed25519 only), the `.hwm` files can show the new Ed25519 key while the
   floors still hold an older bundle signed by the old one. **Example:** the
   ML-DSA key is pinned and the floor is at revision 15; the server is rolled
   back to an older version; the Ed25519 key is rotated under it, so
   revisions 16 and 17 arrive Ed25519-only from the new key and `.hwm` shows
   the new key id; the floor stays at 15 under the old key. Removing the old
   key now blocks the agent and the helper (`blocked_reason` says `ed25519
   key_id "<old id>" is not pinned`). Instead, roll the server forward first,
   wait until the floor check above passes (a dual-signed bundle from the new
   key has been applied), and only then remove the old key. If it already
   happened, follow "Recovering from a blocked high-water mark" step 1.
5. Remove the old public key from the gateway configs and deploy.
6. Rotating the Ed25519 key invalidates protected-host confirmation tokens
   that are still outstanding (TTL 300 s by default), because their key is
   derived from the Ed25519 seed. Stored revisions signed by an old Ed25519
   key are still relayed after a digest check, as before.
