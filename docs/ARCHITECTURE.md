# Exitward — Gateway Egress Observability, Domain Control & Agent-Assisted Approval System (v3 Final Spec)

> **Working Project Name:** `exitward` *(alternatives: `egressward`, `outward`)*  
> **Language:** Go (Go 1.24+, pure Go / `CGO_ENABLED=0` static binaries for `linux/amd64` & `linux/arm64`)  
> **Scope:** Reusable, deployment-agnostic gateway egress observability, policy enforcement, alerting, external security-stack integration, OpenAI-compatible recommendation triage, and MCP control-plane software.

---

## 1. Threat Model & Honest Security Boundaries

Exitward protects networks spanning servers, workstations, containers, pods, and BMC/IoT devices against stealthy user-space implants and reverse-tunnel C2 agents (e.g., user-level persistence outside immutable OS paths using browser-fingerprint mimicry, newly registered lookalike domains, or hardcoded public IPs such as `198.51.100.72`).

- **What Exitward provides:**
  - An endpoint-independent network trust boundary on a Linux gateway that compromised endpoints cannot modify.
  - High-signal observability across DNS, TLS SNI, QUIC SNI, HTTP `Host`, external IDS alerts, CrowdSec LAPI decisions, and L3/L4 flows (`observe` / `warn` modes).
  - Strict default-deny egress with explicit allowlisting for high-value or restricted hosts (`enforce_whitelist` mode) without TLS MITM or endpoint CA installation.
  - Audited approval workflows across Web UI, REST API, deterministic alerting, recommendation-only OpenAI-compatible LLM triage, and scoped MCP tools.
- **Explicit residual risks (never overstated):**
  - `observe` / `warn` modes provide **visibility and alerting, not containment**.
  - Metadata-only inspection cannot see TLS 1.3 / QUIC server certificates or encrypted HTTP paths; an implant tunneling over an *already allowlisted* shared CDN/SaaS/code-hosting domain cannot be separated by SNI alone.
  - Client TLS fingerprints (uTLS mimicry) are weak evidence on their own.
  - **ECH (RFC 9849)** hides the inner server name; an allowed outer SNI cannot verify the inner destination.
  - NRD age is sometimes unavailable and aged compromised domains remain dangerous; domain age is one signal among many.

---

## 2. System Architecture & Trust Boundaries

Exitward separates **Data Plane (`exitward-agent` + minimal `exitward-nft-helper`)** from **Control Plane (`exitward-server`)**, split explicitly along privilege and failure boundaries:

- **Control Plane (`exitward-server`):** Pure Go binary running on any host (gateway, hypervisor, VM, or container). Owns authentication/authorization (`internal/authz`), transactional persistence (SQLite WAL or PostgreSQL), correlation, SSRF-hardened enrichment, deterministic alerting, recommendation-only OpenAI-compatible triage, signed policy publication, embedded Web UI, and MCP Server.
- **Data Plane Unprivileged Agent (`exitward-agent`):** Parses external telemetry (Suricata EVE, `dnstap`/DNS logs, CrowdSec LAPI), manages durable bounded spooling and replay-safe ingest, verifies Ed25519-signed policy snapshots, and runs the unprivileged transparent L7 proxy (receiving pre-opened `IP_TRANSPARENT` sockets via FD passing / service-manager socket activation—zero `CAP_NET_ADMIN` in the parser/proxy process).
- **Minimal Privileged Enforcer (`exitward-nft-helper`):** Linux-only small binary holding minimal `CAP_NET_ADMIN` with **zero HTTP/LLM/SQL/sensor-parser dependencies**. Exposes a versioned, ACL + peer-credential-checked Unix socket accepting only `status`, `apply`, and `reconcile`. Independently verifies the Ed25519 snapshot signature, target agent ID, monotonic revision, and expiry before compiling a fixed local `nftables` template inside its owned table (`table inet exitward`).
- **Agent ↔ server transport:** plain HTTP by default (bearer token in cleartext on the LAN). Optional native TLS (`tls.*` on the server as a second listener next to `listen_addr`; `https://` `server_url` plus optional `server_tls.ca_file` / `server_name` on the agent) verifies the server, never falls back to HTTP, never follows redirects, and follows certificate and CA-bundle renewals on disk without restart (see [TLS.md](TLS.md)). TLS does not replace the Ed25519 policy signature, which stays the integrity control the privileged helper relies on.

```mermaid
flowchart LR
    subgraph EXT_DP["External Gateway Security Stack (Coexisting Peers)"]
        SUR["Suricata (Passive IDS or Optional Inline IPS)"]
        CS["CrowdSec (LAPI Decisions + Optional Acquisition)"]
        DNS["DNS Resolver (dnstap / Query Log / Optional RPZ)"]
    end

    subgraph DP["Data Plane (Linux Gateway)"]
        AGT["exitward-agent (Unprivileged: Adapters, Spool, Policy Verifier, TPROXY Proxy)"]
        HLP["exitward-nft-helper (Minimal CAP_NET_ADMIN: Signed Template Applier)"]
    end

    subgraph CP["Control Plane (Any Host)"]
        AUTH["Unified Authz Layer (Principal + Network + Capability + Proposal Hash)"]
        ING["Authenticated Replay-Safe Ingest & Signed Policy API"]
        COR["Correlation, Attribution & Anomaly Engine"]
        DB["Pluggable Store (SQLite WAL or PostgreSQL)"]
        ENR["SSRF-Hardened Enricher (RDAP / ASN / TI)"]
        TRI["OpenAI-Compatible Triage (Tool-less, Recommendation-Only in v1)"]
        ALT["Transactional Alert Outbox (SMTP / Webhooks)"]
        UI["Embedded Web UI"]
        MCP["MCP Server (Streamable HTTP 2025-11-25)"]
    end

    SUR -->|"EVE JSON (sensor_instance + flow_id)"| AGT
    DNS -->|"dnstap / logs"| AGT
    CS <-->|"LAPI /v1/decisions/stream (read-only state sync)"| AGT
    AGT -->|"Unix IPC (peer-cred + signed snapshot)"| HLP
    AGT <-->|"TLS + Bound Agent Creds + Signed Snapshots"| ING
    ING --> COR
    COR <--> DB
    COR --> ENR
    ENR --> TRI
    TRI --> DB
    DB --> ALT
    AUTH <--> DB
    UI <--> AUTH
    MCP <--> AUTH
```

---

## 3. Repository & Package Layout

```text
exitward/
├── cmd/
│   ├── exitward-server/        # Control plane daemon
│   ├── exitward-agent/         # Unprivileged gateway collector, spooler, policy client & L7 proxy
│   ├── exitward-nft-helper/    # Linux-only minimal CAP_NET_ADMIN netlink helper (isolated dep graph)
│   └── exitward-cli/           # Admin CLI + local MCP stdio bridge
├── internal/
│   ├── protocol/               # Versioned wire DTOs, Ed25519 snapshot signing/verification
│   ├── eval/                   # Pure deterministic policy evaluator shared by preview & enforcement
│   ├── authz/                  # Unified capability, network-scope, protected-host & proposal-hash guard
│   ├── app/                    # Transactional command handlers (idempotency, state_version CAS, outbox)
│   ├── store/                  # Narrow repository interfaces + real dual-engine test suite
│   │   ├── sqlite/             # modernc.org/sqlite (per-conn PRAGMAs, single writer, IMMEDIATE TX)
│   │   ├── postgres/           # pgx/v5 pool + advisory locks / row locking
│   │   └── migrations/         # Explicit sqlite/ and postgres/ checksummed migrations
│   ├── adapters/               # Pure observation emitters (no store/policy authority)
│   │   ├── suricata/           # EVE follower (rotation/copytruncate/gap aware)
│   │   ├── neigh/              # Linux NETLINK_ROUTE neighbor (IP -> MAC) stream
│   │   ├── leases/             # dnsmasq / Kea DHCP lease hostnames
│   │   ├── conntrack/          # Linux NETLINK_NETFILTER ctnetlink flow events + CT_DELETE encoder
│   │   ├── dns/                # dnstap receiver + optional query-log tailers
│   │   ├── crowdsec/           # LAPI decision state replicator (startup snapshot + delta sync)
│   │   └── generic/            # Restricted JSONL external sensor adapter
│   ├── spool/                  # Durable bounded spool + atomic cursor/batch checkpointing
│   ├── proxy/                  # Dual-stack TPROXY L7 TLS-SNI & HTTP/1.x origin-form proxy
│   ├── nft/                    # Linux-only fixed-template netlink compiler (no parsers/HTTP/SQL)
│   ├── correlator/             # Time-aware host attribution, multi-valued DNS history, anomaly engine
│   ├── dyntriage/              # DB-backed flow exemptions, per-network triage settings, agent alert filters
│   ├── enricher/               # SSRF-hardened RDAP, MMDB/ASN, TI feeds, single-flight + negative cache
│   ├── triage/                 # OpenAI-compatible client (capability profiles + strict JSON validator)
│   ├── notify/                 # Transactional alert worker (SMTP / Webhooks + dedup)
│   ├── api/                    # REST API + session/CSRF/token/Origin middleware
│   ├── mcp/                    # MCP 2025-11-25 Streamable HTTP server (bounded outputs + scoped auth)
│   └── web/                    # Embedded Web UI (embed.FS)
├── configs/                    # Synthetic RFC 5737 / RFC 2606 example configs only
├── packaging/                  # Optional systemd / socket-activation / Docker / Nix examples
├── flake.nix
└── go.mod
```

---

## 4. Enforcement, Packet Path & Failure Contracts (Phase 3 Gates)

### 4.1 Complete Per-Mode Protocol & Verdict Matrix (IPv4 & IPv6)

| Outbound Traffic Class | `observe` | `warn` | `enforce_whitelist` |
|---|---|---|---|
| **Approved Gateway DNS** (to configured local resolver) | Allow + log | Allow + log | Allow + log (requires explicit `INPUT` policy for redirected local DNS) |
| **Direct WAN DNS** (TCP/UDP 53) | Per-gateway policy | Redirect/log + alert | **Reject/Redirect** to approved resolver only |
| **DoT (TCP/UDP 853) & DoQ (UDP 853)** | Log / optional reject | Reject + alert | **Reject** (`tcp reset` / `icmp port-unreachable`) |
| **Public DoH IPs (TCP/UDP 443)** | Optional reject (speedbump only; cannot contain arbitrary DoH) | Optional reject + alert | **Default-denied** unless explicitly allowlisted *(Note: arbitrary encrypted DNS on an already allowlisted 443 host remains a documented residual risk)* |
| **TCP 80 (HTTP)** | Observe `Host` | Alert on anomaly | **TPROXY per-request HTTP/1.x origin-form check** (single valid `Host`, canonical reserialization; reject `CONNECT`/`Upgrade`/HTTP2 prior-knowledge/conflicting authorities) |
| **TCP 443 (TLS)** | Observe `SNI` | Alert on anomaly | **TPROXY ClientHello SNI check**; **deny** missing SNI, IP-literal SNI, parse error, or unapproved outer ECH SNI *(configurable: accept allowlisted outer SNI only, or reject ECH extension with documented GREASE cost)* |
| **UDP 443 (QUIC / HTTP3)** | Observe QUIC SNI | Alert on anomaly | **Always explicitly denied** regardless of any external QUIC dataset exporter *(client fallback to TCP is optional client behavior)* |
| **All Other TCP/UDP/Unknown L4** | Observe `flow` | Alert on anomaly | **Default deny** unless matched by explicit L3/L4 allow rule (`ip_cidr + proto + port`) |
| **Essential ICMP / ICMPv6 (PMTUD, ND)** | Allow | Allow | Minimal required types only |

### 4.2 TPROXY End-to-End Packet-Path Contract (No `FORWARD` Bypass!)
Because Linux `TPROXY` delivers intercepted client packets locally to **`INPUT`** and the proxy initiates a new upstream connection via **`OUTPUT`**, intercepted TCP traffic **never traverses `FORWARD`**. Therefore:

| Traffic Leg | Netfilter Path & Visibility | Mandatory Contract |
|---|---|---|
| **Client -> Transparent Proxy** | `prerouting` (`mangle`) -> `INPUT` (original src/dst tuple visible) | Classify trusted ingress segment; exclude gateway services, published ports, hairpin VIPs & foreign DNAT selectors before TPROXY; allow only marked transparent sockets narrowly in `INPUT`; deny direct non-transparent access to proxy listener ports; make missed interception fail closed in `FORWARD`. |
| **Proxy -> Upstream** | `OUTPUT` (gateway src identity, actual pinned dial dst) | **Proxy MUST re-evaluate mandatory destination denies (Exitward global/role/host denies + active TI/CrowdSec outbound deny sets + prohibited local/RFC1918/ULA/mapped-IPv4/internal-route ranges) on the final pinned IP immediately before dialing**, AND `table inet exitward` `OUTPUT` chain constrains the dedicated proxy UID/mark with equivalent mandatory destination blocks! |
| **Routed Non-Proxy Flows** | `FORWARD` | Apply directional, dual-stack rules per segment. **Disable / exclude managed flows from Linux `nf_flowtable` offload** (flowtable hits bypass classic hooks). |

- **Proxy Telemetry Linkage:** Every accepted or rejected proxy connection emits one `proxy_connection_id` linking `(client_src, orig_dst, validated_sni_or_host, proxy_egress_dst, policy_revision, verdict, dial_outcome)` so the control plane never loses attribution across the two TCP legs.
- **Destination IP Validation (`validate_original_dst` default vs opt-in `redial_validated`):**
  - Uses a dedicated DNS client (NOT Go's `net.LookupNetIP` which drops TTL/CNAME metadata) talking over an authenticated or trusted local resolver view with a **no-stale contract** (bounded CNAME walk, TCP retry on truncation, per-link remaining TTL, explicit zero-TTL handling).
  - Never falls back to dialing an unvalidated original destination IP.
  - Both modes check the selected literal IP against prohibited ranges, local public/service addresses, internal routes, and mandatory deny lists immediately before dialing (disabling ambient `HTTP_PROXY` and cross-policy connection reuse).
  - *Honest boundary:* Plaintext HTTP proxying remains **disabled by default** (`proxy.http_enabled: false`). Phase 3D implements the per-request HTTP/1.x origin-form framing, keep-alive re-authorization and fuzzing (`FuzzParseHTTP1Request`) gates; see "Phase 3D" below.

### 4.3 Rule Precedence (No Temporary-Grant Bypass of Denies!)
- **Canonical Normalization:** Lowercase, IDNA/Punycode ASCII, strip trailing dot, strict label-boundary suffix matching. Versioned PSL is used *only* for analytics grouping (`etld_plus_one`), never automatic grant expansion across shared multi-tenant suffixes (`github.io`, `pages.dev`).
- **Strict Precedence (Mandatory Denies Always Beat Discretionary Allows):**
  1. **Invariant / Mandatory Denies** (`global mandatory deny`, `role mandatory deny`, `host deny`, prohibited local/loopback/internal targets) — **cannot** be overridden by `grant_temp` or ordinary allows; exceptions require explicit `override_deny` / `policy_admin` capability and audited override rule.
  2. **Explicit Host Allow** (exact domain > longest suffix > CIDR)
  3. **Explicit Role Allow**
  4. **Explicit Global Allow**
  5. **Host Mode Default** (`allow` in `observe`/`warn`; `deny` in `enforce_whitelist`)

### 4.4 Bootstrap, Identity & Mixed-Generation Failure Contract
- **Complete Signed Policy Snapshot:** Signed with Ed25519 over `(agent_id, network_id, revision, compiler_version, local_contract_fingerprint, issued_at, valid_until, hosts[], address_bindings[], rules[], mandatory_denies[], sha256)`. Agent persists `(revision, sha256)` high-water mark, rejects same-revision different-digest payloads and stale restores, and safely handles idempotent re-delivery after a lost ACK.
- **Fail-Closed Strict Bootstrap:** Gateways serving `enforce_whitelist` segments MUST load a locally provisioned minimal strict-segment guard **before packet forwarding opens**. Unknown addresses (including rotated IPv6 privacy addresses or ambiguous leases), missing/corrupted cache, dead proxy, or expired policy stay **fail-closed** for strict segments. `observe_fallback` is permitted only on explicitly declared observation-only gateways.
- **No Mixed-Generation Window:** During revision transitions, `exitward-agent` stages a restrictive transition intersection or blocks newly strict hosts until **both** the proxy and `exitward-nft-helper` report the exact same applied digest. Temporary L3 `nftables` grants use kernel element `timeout` so they expire even if the agent process dies; reboots/clock rollbacks trigger explicit fail-closed re-sync for strict segments.

---

## 5. External Data-Plane Ecosystem Integrations (Suricata, CrowdSec, DNS & Generic Sensors)

Exitward is built to coexist cleanly with existing Linux gateway tools via narrow, strictly unidirectional or loop-proofed adapters and an explicit **Netfilter Ownership & Hook Contract**.

### 5.1 Netfilter Ownership & Coexistence Contract
- **Dedicated Table Only:** `exitward-nft-helper` owns only `table inet exitward` (configurable name). It NEVER runs `flush ruleset` or mutates foreign tables (`main`, `nat`, `crowdsec`, `docker`).
- **Masked Mark Ownership:** Uses explicit configurable `(fwmark_value, fwmark_mask)` bits via masked updates (`meta mark set meta mark & ~mask | val`), preserving foreign VPN/multi-WAN/MAP-E marks; routing marks and proxy-egress bypass marks are distinct.
- **Coexistence Verification:** On startup/reconcile, the gateway operator (or preflight checker) validates actual hook priorities, policy-routing table IDs, reverse-path filtering, `nf_flowtable` exclusions, and warns/fails on conflicting equal-priority hooks. An Exitward allow rule can NEVER override a drop in an independent firewall/bouncer table.

### 5.2 Suricata Integration (IDS, Multi-Sensor Correlation & Optional Inline IPS)
1. **Passive IDS Adapter (`adapters/suricata` — Phase 1):**
   - Tails `eve.json` with safe rotation/`copytruncate`/partial-line handling and reports `stats.capture.kernel_drops` and collector lag. Adapter health uses the windowed capture drop rate, not the cumulative counter (§5.7).
   - **Correct Flow Namespace:** Never keys flows by `agent_boot_epoch` alone. Uses `(sensor_instance_id, sensor_run_id, lossless_flow_id, network_id, capture_point)` plus 5-tuple, direction, and timestamps, preserving multiple HTTP transactions per flow separately and avoiding cumulative byte double-counting.
   - Correlates Suricata `alert` events (`signature_id`, `category`, `severity`) to `external_signals` with nullable flow linkage (preserving unmatched/ambiguous alerts rather than misattributing them) and surfaces `ids_alert` triggers in reviews, UI, and MCP.
   - **Optional L2 MAC binding (`eve-log.ethernet`, agent opt-in, no migration):** when Suricata logs `ether` (`eve-log: ethernet: yes`) and the agent sets `suricata.ethernet_mac_binding: true`, the follower emits a synthetic `host_binding` event (`state: suricata_ether`, `ip`, `mac`, `observed_at`, deterministic `event_id` = first 16 bytes of `sha256("ether:" + payload event_id)` in hex, same sensor instance / run / capture point) immediately **before** the payload event it was derived from. Direction-aware extraction: `tls` / `quic` / `http` → client `src_ip` + `ether.src_mac`; `flow` → `src_ip` + `src_macs[0]` only when exactly one source MAC was seen, backdated to `flow.start`; `dns` → whichever endpoint is the DNS client (`src_mac` for the query side, `dest_mac` when the client is the destination); `alert` → `src_mac` when `src_ip` is local, else `dest_mac` when `dest_ip` is local. A binding is emitted only when the IP is inside `suricata.ethernet_cidrs` (default: the agent's `local_cidrs`; enabling the feature with neither is a config error), the MAC is a valid unicast, non-zero MAC, and it is not in `suricata.ethernet_ignore_macs` (use it for the router / L3 gateway MAC, which is the source MAC of every routed packet). Deduplication is a bounded LRU (8192 `(ip, mac)` keys, 5 min TTL) that is **staged per read and committed only on `CommitCursor`**, so a batch that the server never acknowledged re-emits its bindings on retry, and an observation earlier than the cached one is re-emitted. The binding and its payload are budgeted **atomically** against `max_events` / `max_bytes` (the pair is either both in the batch or both deferred to the next one; a legacy single-slot reader never wedges). Server side, `host_binding` events from **any** source never bind an address that a `host_cidr_bindings` / YAML CIDR host already owns (a routed pod network cannot be captured by the node's MAC), a MAC whose host was deleted is ignored, and a `suricata_ether` binding for the same host may **extend its open binding backwards** to the earlier `observed_at` (so the flow that started before the first TLS record is attributed), never across another host's non-provisional binding, and **only** when that open binding is itself an `observed` sighting whose MAC is blank or equal to the new one. A `static_inventory` / operator assignment (including one made through `set_host_bindings`) or an observed binding of another MAC is never rewritten: its `source`, `valid_from` and any provisional history before it stay unchanged.
2. **Optional Inline Dataset Exporter (`export/suricata_dataset` — Phase 3+, Non-Strict Scope Only):**
   - **Rule:** Exports **only unconditional global denies** that apply uniformly to every client in the Suricata sensor's view (never leaking per-host exceptions or conflating global deny with per-host allowlist).
   - **Never lifts strict UDP/443 rejection** (see §4.1).
   - Uses versioned bundle staging + single manifest swap + supported reload + canary verification (never ad-hoc series of non-atomic `dataset-add` calls), pinned to tested Suricata versions and verified keyword buffers.

### 5.3 CrowdSec Integration (State Replication & Anti-Feedback-Loop Rules)
1. **CrowdSec LAPI Consumer (`adapters/crowdsec` — Phase 1 Read-Only / Phase 3 Outbound Enforcer):**
   - One logical consumer per credential/LAPI instance over authenticated TLS or protected local channel (key rotation + redaction).
   - **Proper State Replication:** Bootstraps via `GET /v1/decisions/stream?startup=true`, atomically replaces active state in `external_decisions` keyed by `(source_instance, decision_id)` (preserving overlapping CIDRs/decisions so deleting one decision never clears another active ban covering the same IP!), then applies incremental deltas transactionally. Any poll error or malformed envelope (the body must be an object whose `new` / `deleted` are arrays or `null`) forces the next poll to be a full `startup=true` resnapshot, and a periodic full resync (`resync_interval_sec`, default 3600) repairs any lost delta; active state is never cleared on transient errors and `last_error` clears only after a successful full sync.
   - **Strict Direction & Subject Filtering (Anti-False-Positive & Anti-Loop):**
     - **Enrichment/TI ingestion NEVER auto-publishes policy rules.**
     - Only decisions matching an explicit positive filter `(trusted_instance, origin, scenario_allowlist, direction == outbound_destination, non_local_subject)` can populate outbound `daddr` deny sets (and proxy `OUTPUT`/pre-dial checks). Inbound web-scanner bans or local-client quarantine subjects remain **evidence-only** unless separately mapped.
2. **Optional Exitward -> CrowdSec Event Export (`export/crowdsec_log` — Phase 2+):**
   - Writes structured outbound anomaly logs (`raw_ip`, `beacon_suspected`, `blocked_attempt`) with `event_id` and `parent_provenance`.
   - **Loop Prevention:** Any CrowdSec scenario triggered by Exitward-exported logs is **explicitly excluded from automatic re-import** into Exitward outbound policy, preventing self-amplifying feedback loops (`blocked_attempt` -> CrowdSec ban -> Exitward TI hit -> new rule).

### 5.4 DNS Resolver Integration (`dnstap`, Query Logs & Optional RPZ)
- **Primary Standard (`adapters/dns/dnstap`):** Local Unix/restricted-TCP `dnstap` receiver (Unbound, CoreDNS, BIND, Knot, PowerDNS) with frame size caps and producer backpressure isolation (so slow ingestion never stalls DNS resolution).
  - **Transport trust:** dnstap has no in-band producer authentication. The Unix socket (default) is protected by filesystem permissions (`socket_mode`, grant the resolver's group); an existing socket file is only replaced when it is a socket owned by the agent's effective UID and a dial proves it stale (a live listener, or a socket owned by another UID, is never unlinked; on platforms without ownership information it is never removed automatically). `tcp://` listeners are restricted to loopback addresses and loopback peers unless `dnstap.allow_remote_tcp: true` is set explicitly. After the Frame Streams handshake an idle stream may wait indefinitely, but once a frame's first byte arrives the whole frame must complete within 10 s.
  - **Admission & attribution:** only DNS responses (`QR=1`) with exactly one `IN` question are admitted (others are counted as `invalid_messages`). Answer A/AAAA records are kept only when their owner is the question name or a CNAME target reachable from it; unrelated/injected RRs are dropped. The server applies the same owner check against the reported CNAME chain. Sensor timestamps outside the RFC 3339 range (year 0–9999) fall back to receipt time and are counted as `invalid_time`.
- **Honest Attribution Semantics:** Recognizes optional `dnstap` fields, client cache hits, resolver views, shared forwarders, and truncated logs. Stores per-RR records `(qname, rrtype, rcode, resolved_ip, cname_chain, served_ttl, view, event_time, receipt_time, attribution_confidence)`. Missing DNS evidence is tracked as uncertainty/coverage gap, not absolute proof of raw-IP bypass when sensor coverage is degraded.
- **Optional RPZ Exporter (`export/dns_rpz` — Phase 3+):** Exports **only unconditional global denies** matching the resolver view, advancing SOA serials even on rollback and tracking separate desired/applied exporter digests (never part of the local atomic commit).

### 5.5 Linux Netfilter Conntrack (`adapters/conntrack`, optional)
- **Pure-Go ctnetlink:** `internal/adapters/conntrack` opens an `AF_NETLINK` / `NETLINK_NETFILTER` socket (no `conntrack(8)`, no `os/exec`, no external modules), subscribes to `NFNLGRP_CONNTRACK_NEW` + `NFNLGRP_CONNTRACK_DESTROY`, sizes the receive buffer with `SO_RCVBUFFORCE` (falling back to `SO_RCVBUF`), and uses a 500 ms `SO_RCVTIMEO` for prompt shutdown. The wire codec (`wire.go`: nlmsghdr/nfgenmsg, nested NLA tuples, IPv4/IPv6, `CTA_COUNTERS_*` 64-bit with 32-bit fallback, `CTA_PROTOINFO_TCP_STATE`, `CTA_ID`, `CTA_MARK`, `CTA_STATUS`, `CTA_TIMESTAMP`) is platform-independent and unit-tested on every OS; a `!linux` stub returns an unsupported error.
- **Flow summaries:** only egress flows are emitted — the pre-NAT source (original tuple source) inside `local_cidrs` and the post-NAT destination (reply tuple source) public and outside `local_cidrs`. Each `flow_summary` carries `sensor_flow_id = ct-<CTA_ID>-<start ns>` (kernel start timestamp, else the NEW observation time from a bounded cache) under a per-process `sensor_run_id`, `state` `closed` on DESTROY (default) or `active` on NEW (`conntrack.emit_new: true`), exact `bytes_out`/`bytes_in`, and optional `packets_out`/`packets_in`, `tcp_state` (Linux `TCP_CONNTRACK_*` name, e.g. `SYN_SENT` vs `ESTABLISHED`) and `nat_translated` (reply tuple ≠ inverse of original, or `IPS_SRC_NAT`/`IPS_DST_NAT`). These fields are `omitempty`, so existing flow encodings and `payload_sha256` are unchanged. **Upgrade order:** upgrade servers before enabling conntrack on agents; an older server re-encodes events without the new fields, fails the payload hash, and quarantines the batch.
- **Operational safety:** `conntrack.enabled` defaults to `false`; `receive_buffer_bytes` (default 4 MiB) and `max_queued_events` (default 4096) bound memory. A full queue drops the newest event (counted) so socket draining never stalls; kernel `ENOBUFS` overruns are counted and reading continues. Health reports adapter `conntrack_netlink` (`ok` / `degraded` while lost notifications rose within the last 10 minutes, with a `reason`; cumulative `drops` and `counters.kernel_drops` / `counters.queue_drops` stay visible / `error` on socket failure; see §5.7). Events share the collector's per-batch count + byte budget with the EVE follower, dnstap and host-binding sources through a fair scheduler: each batch grants rotating per-source reservations to sources with pending work, reclaims unused capacity in a second pass, charges every event its real encoded size, defers (never drops) events that do not fit the remaining byte budget, and isolates/counts unencodable events (`agent_collector` health) instead of wedging the spool.
- **Privileges & kernel settings:** joining ctnetlink multicast groups requires `CAP_NET_ADMIN` (e.g. `AmbientCapabilities=CAP_NET_ADMIN` on a dedicated agent unit); counters need `net.netfilter.nf_conntrack_acct=1` and accurate durations need `net.netfilter.nf_conntrack_timestamp=1`.
- **Phase 3 hook:** `BuildDeleteMessage(tuple, seq)` encodes `IPCTNL_MSG_CT_DELETE` (`NLM_F_REQUEST|NLM_F_ACK`, nested `CTA_TUPLE_ORIG`) and `ParseDeleteAck` decodes the kernel ACK (`ENOENT` → `ErrNotFound`); the `Deleter` interface (`DeleteFlow(ctx, tuple)`, Linux `NetlinkDeleter`) lets enforcement evict established TCP/UDP flows on grant expiry or deny activation using the same tested serializer. Phase 3D wires it into the agent behind `enforcement.evict_on_policy_change` (see "Phase 3D" below); `conntrack.Config.Observer` feeds the active egress tuple table.
- **Coexistence with Suricata:** conntrack and EVE `flow` records are independent `flow_summary` sources (distinct `sensor_run_id` / `sensor_flow_id`). Phase 3D correlates them server-side by 5-tuple and time: a conntrack flow inherits the SNI / HTTP Host of the same connection and the second source is coalesced instead of being counted twice (see "Phase 3D" below).

### 5.6 Kubernetes / K3s Pod Workload Identity (`adapters/k8s`, server-side, optional)
- **Purpose:** when the gateway sees un-NATted Pod source IPs (IPv4 and IPv6 dual-stack), attribute each to the Pod's **stable logical workload** instead of one coarse `cidr_map` host. `exitward-server` runs a read-only, dependency-free (`net/http`, `crypto/tls`, `crypto/x509`, `encoding/json`, `net/netip`) LIST + WATCH client; `kubernetes.enabled` defaults to `false`. It never writes to the Kubernetes API and never writes egress policy, `state_version` or signed revisions.
- **API access:** `api_url` must be `https://` (plain `http://` only to a loopback host, e.g. tests or a local `kubectl proxy`); TLS is verified against `ca_file` (PEM, validated at config load) or the system roots — verification can never be disabled. Redirects are refused (the bearer token must not leak to another origin) and environment proxies are ignored. The token comes from exactly one of `token_env` (preferred), `token_file` (re-read on every request so projected ServiceAccount tokens rotate) or `token`, and is never logged. RBAC: `pods` `get,list,watch`; `replicasets` `list` is optional (a 403/404 degrades gracefully).
- **Sync loop:** full `GET /api/v1/pods` LIST (body capped at `max_response_bytes`, read as limit+1), then a streaming `GET /api/v1/pods?watch=true&resourceVersion=<rv>&allowWatchBookmarks=true` (`ADDED` / `MODIFIED` / `DELETED` / `BOOKMARK` / `ERROR`, one line-delimited JSON event each, each event capped at `max_response_bytes`). HTTP `410 Gone` or a watch `ERROR` 410 re-LISTs from scratch; transient errors reconnect with exponential backoff (1 s → 60 s; five consecutive watch failures force a re-LIST). Every `resync_interval_sec` (default 300, min 30) the watch ends and a full LIST **reconciles** the network's open `k8s_pod` bindings: any whose `(ip, host)` is no longer backed by an eligible Pod is closed at `now` (missed `DELETED` events), missing ones are opened.
- **Hard safety filters:** Pods with `spec.hostNetwork: true` are always ignored (node IPs can never be hijacked); `Succeeded` / `Failed` Pods and Pods in `exclude_namespaces` are ignored; every address in `status.podIPs[]` + `status.podIP` is canonicalized/deduplicated and dropped unless inside the `pod_cidrs` allowlist (required, non-empty, no `/0`). A Pod that is `DELETED`, turns `Succeeded`/`Failed`, changes IP or leaves `pod_cidrs` has its old binding closed immediately (reference-counted per `(host, ip)` so a same-workload replacement Pod reusing the IP keeps it). The correlator additionally never fans `pod_cidrs` addresses out into L2/lease per-IP bindings of the forwarding node MAC (same rule as `cidr_map`).
- **Workload resolution:** a namespace in `namespace_aggregation` → host `k8s-<ns>` (`<ns>/*`, kind `Namespace`). Otherwise the controller `ownerReference` (else the first): `ReplicaSet` → owning `Deployment` via the optional ReplicaSet LIST, falling back to stripping the pod-template-hash suffix (`-[0-9a-z…]{5,10}`); `Job` named `<cronjob>-<8–10 digits>` → `CronJob`, else `Job`; `EphemeralRunner` `<set>-runner-<id>` → `EphemeralRunnerSet`; `StatefulSet` / `DaemonSet` / `CronJob` / any custom controller → that controller; a static mirror Pod (owner `Node`) → its name without the `-<node>` suffix; a bare Pod → its own name (kind `Pod`).
- **Host IDs (deterministic, restart-safe):** `k8s-<slug>-<digest>` where `<digest>` is the first 12 hex digits of a domain-separated SHA-256 over the **length-delimited** identity tuple `(namespace, kind, workload)` and `<slug>` is a readable, purely cosmetic `<ns>-<workload>` (`<ns>` for an aggregated namespace), lowercased with every character outside `[a-z0-9._-]` mapped to `-` and truncated so the ID fits 64 characters. Identity comes only from the digest, so separator-ambiguous slugs (`a`/`b-c` vs `a-b`/`c`) and same-named workloads of different kinds (Deployment vs StatefulSet `x`) always get distinct IDs, and an ID never depends on which other workloads exist, observation order or process restarts (no in-memory claim state). An aggregated namespace hashes `(namespace, "Namespace", "*")`; `*` is not a valid object name, so it is disjoint from every workload tuple. The form `k8s-<slug>-<12 hex>` is reserved for the adapter: `static_hosts` and `create_host` reject it, so a generated ID can never adopt an operator-made host. A workload whose ID is a `static_hosts` ID of the network or a `cidr_map` host ID is **refused** (fail closed: counted, logged once as an error, never adopted or re-keyed; its Pod IPs keep the `cidr_map` fallback). Changing the resolved kind (e.g. ReplicaSet lookup becoming unavailable for a standalone ReplicaSet, which the hash-strip heuristic reports as a Deployment) yields a different host. Hosts are created insert-if-absent with `display_name` `<ns>/<workload>`, `role: container`, `mode: observe`, `agent_autonomy: suggest_only`, `name_source: auto` and an advisory context (`summary` `Kubernetes <Kind> <ns>/<workload> (cluster <cluster_name>)`, tags `k8s`, `ns-<ns>`, `kind-<kind>` — hyphenated so the context round-trips through `update_host_context` validation). An existing host (any operator edit of `display_name`, `role`, `mode`, `protected`, `notes` or `context`) is never modified. `k8s-*` hosts are not observed hosts: they are never orphan-GC'd and accept `update_host`, `update_host_context`, `set_host_mode`, `delete_host` (the next sync re-creates a still-running workload) and — newly — `merge_host` as the **source**; `create_host` / `static_hosts` may still use `k8s-*` IDs.
- **Binding provenance (migration `0011_k8s_pod_source`):** the `host_address_bindings.source` CHECK is widened to admit `k8s_pod` (PostgreSQL replaces **only** the original `CHECK (source IN ('static_inventory','cidr_map','observed'))`, identified by its normalized `pg_get_constraintdef` (computed from an identical temporary probe constraint) whatever its name, leaves every other CHECK — e.g. a site-specific `CHECK (source <> ...)` — intact, and fails closed when the original is missing or duplicated; SQLite rebuilds the table FK-safely, preserving every row, the hosts FK and both stock indexes, and the Go migration runner captures operator-added triggers/indexes on `host_address_bindings` from `sqlite_master` and recreates them in the same transaction, rolling back if one cannot be recreated; no data change). 0011 is forward-only: running an older binary afterwards does not remove `k8s_pod` rows. Bindings use `source = "k8s_pod"` and rank `RankK8sPod` (between auto `mac-*` and named hosts) whatever host holds them. They displace provisional `unknown-*` (`SupersedeProvisional`) and auto `mac-*` holders but **never** a `static_inventory`, named or operator-owned binding (`ErrBindingPrecedence`, counted and retried at the next resync). **Pod IP recycling:** a `k8s_pod` binding for workload B closes workload A's open `k8s_pod` binding of the same IP at B's `valid_from` (another host's `k8s_pod` row starting at/after it is deleted and a closed one straddling it truncated), preserving the half-open `[valid_from, valid_to)` non-overlap invariant on both dialects. Withdrawals use `CloseSourceBinding(..., "k8s_pod", ...)`, which never closes an operator / static binding of the same host; `ListActiveBindingsBySource` drives the resync reconciliation. A `k8s-*` host merged into another host is followed via `host_merges` (`CurrentHost` / write-host resolution), so new bindings land on the merge target and the source host is not re-created.
- **Attribution:** exact active bindings already outrank `cidr_map` in `resolveKnownHost`, so a watched Pod IP attributes to its `k8s-*` host while short-lived / pre-watch / excluded Pod IPs fall back to the `cidr_map` host covering `pod_cidrs` (configure one, e.g. `k8s-pods`, so they never create `unknown-*` hosts).

### 5.7 Gateway Adapter Health (windowed rules, silence detection, alerts)
Every heartbeat carries `AgentHealth.adapters[]` with `status` (`ok` / `degraded` / `error`). Status reflects **current** conditions: a counter that rose once does not degrade an adapter forever, and a source that should be busy but delivers nothing does not look healthy.

- **Fields (additive, all optional):** each adapter may carry `reason` (why the status is not `ok`), `last_event_at` (last data received), `clients` (connected producers; dnstap) and `counters` (informational cumulative counters since agent start). `AgentHealth.capture` holds the windowed capture rate: `known`, `window_sec`, `window_packets`, `window_drops`, `window_drop_ratio`, `drop_threshold`, `kernel_packets`, `kernel_drops`, `sensor_restarts`, `stale`, `last_sample_at`. `capture_drops` stays the cumulative `kernel_drops` (informational).
- **`suricata_eve`:** `error` on an EVE read error; `degraded` when `kernel_drops / kernel_packets` over the last `suricata.capture_drop_window_sec` (default 300 s) is at or above `suricata.capture_drop_threshold_pct` (default 1.0 %) and at least `suricata.capture_drop_min_packets` (default 100) packets were dropped in the window (so a few drops at low volume, e.g. right after a restart, never degrade), computed from consecutive `stats` records over the window ending now; it returns to `ok` once the window no longer contains the drops, and the rate becomes unknown (`capture.stale`) when no `stats` record arrived within the window, so it never freezes. A decrease of either counter means Suricata restarted: the window restarts from zero (drops since the restart still count, no negative rates), and older records re-read after a retry are ignored. `degraded` also when parse errors are material relative to EVE lines read (error-rate rule below), and when no EVE line was read since start, or none for `suricata.silence_after_sec` (default 600 s; negative disables). Suricata writes `stats` records every few seconds and flow/DNS records continuously, so 10 minutes of silence means the sensor or its EVE output stopped.
- **`dnstap`:** `error` when the listener never bound; `degraded` when queue drops are material relative to events (loss rule) or parse/frame errors, invalid messages (e.g. CHAOS-class or zero-question responses) and rejected connections are material relative to frames and connections (malformed rule); cumulative values stay in `counters` and `drops`, and `invalid_time` is informational only. `degraded` when no valid message arrived since the listener started, or none for `dnstap.silence_after_sec` (default 600 s; negative disables), with `no producer connected` added when `clients` is 0. Undecodable or invalid frames do not count as data, so garbage cannot hide silence. A LAN resolver answers queries every few seconds, so the default does not fire on a working setup.
- **`conntrack_netlink`:** `degraded` when kernel ENOBUFS overruns reach `health.loss_min_count` (default 3) within the window, judged by count alone because one overrun can lose any number of events; queue overflows use the loss rule (count plus ratio).
- **Error-rate rule:** isolated errors stay visible as counters but leave the adapter `ok`. Errors degrade only when, within `health.error_window_sec` (default 600 s), there are at least the minimum count **and** they make up at least the ratio of all items seen (errors included). Malformed input, which any LAN host can produce: `health.malformed_min_count` 20 and `health.malformed_ratio_pct` 5 %. Real loss: `health.loss_min_count` 3 and `health.loss_ratio_pct` 0.5 %. A single event never degrades with the defaults; a source that is mostly failing degrades as soon as it reaches the minimum count. Counters that reset (process restart) restart the window.
- **No silence rules** for naturally quiet adapters: `neighbors_netlink`, `dhcp_leases`, `dns_allow`, `policy_sync`, `nft_helper`, `tls_proxy`, `flow_evictor` and the exporters keep their existing error-driven status. Conntrack has no silence rule either (an idle gateway can go minutes without a DESTROY event).
- **Server summary:** `GET /api/v1/gateways` and the MCP `get_gateway_health` tool return each stored record unchanged plus `health_summary`: `status` (worst adapter status, and `degraded` / `error` when the last heartbeat is older than 2 / 10 minutes), `reasons` (`"<adapter> <status>: <reason or last_error>"`), `heartbeat_age_sec`, `last_seen_at` (server receive time of the latest heartbeat), `lost` / `lost_since` / `lost_declared_at` (§5.9), `capture`, and per-adapter `reason` / `last_error` / `last_event_at` / `clients`. Once the heartbeat is 2 minutes old, or the gateway is lost, each adapter's `status` is `unknown` and `reported_status` keeps what the agent last reported, so a silent agent's adapters never read as currently `ok` (a last-reported `degraded` / `error` still counts toward the summary status, with `(last reported … ago)` in its reason). Health from older agents (no `reason`) falls back to `last_error`. The Console Gateways view and gateway drawer show the same reasons, last event times, client counts and the windowed drop rate (the cumulative count is in the tooltip).
- **Alerts:** the server compares each heartbeat with the agent's previous adapter states. An adapter that turns `degraded` (severity `medium`) or `error` (`high`) and stays that way for 2 minutes raises one notification through the existing alert outbox (SMTP / webhooks, `notifications.min_severity` applies). Escalation from `degraded` to `error` alerts again, recovery to `ok` re-arms, and the dedup key (`agent_health:<network>:<agent>:<adapter>:<status>:<bucket>`) is bucketed by `notifications.dedup_window_sec`, so a flapping adapter alerts at most once per window and status. Reports older than 15 minutes (spool backlog replays) update the state but never alert. Age is server receive time minus the report's `reported_at`. This assumes agent clocks are NTP-synced to within 15 minutes of the server: an agent clock further behind never alerts, and `health_summary` then shows a reason (`last health report is … older than its receipt` or `agent clock is … ahead of the server`); the same reason appears while a spool backlog is being replayed. The 2-minute delay is measured on the agent clock. After a server restart the state is seeded from the stored heartbeat and adapters already unhealthy count as alerted. These alerts are evaluated only from reports the agent sends, so they cannot fire when the agent, its host or its path to the server is gone; the server-side liveness monitor (§5.9) covers that.
- **Gateway record revisions:** each heartbeat mirrors the agent's `installed_revision` / `acked_revision` into the gateway record (the store keeps the maximum seen), and agents running policy sync get the network's latest signed revision as `desired_revision`. The record's `role` comes from the server's `agents[].role` (default `ingest_only`); set `role: enforcer` there for enforcing gateways.
- **Compatibility:** all new fields are optional. A new server reads old agents' health unchanged (summary falls back to `last_error`); an older server ignores the new fields (it re-encodes `AgentHealth` with its own struct, which is outside the payload hash, so batches are never quarantined), showing the status without reasons.

### 5.8 Generic External Sensors
- Restricted local JSONL / Unix socket adapter (`adapters/generic`) where `sensor_id`, allowed `network_id`, and trust level are bound strictly to peer credentials/ACL—**never trusting self-declared source labels in payloads**.

---

### 5.9 Gateway Liveness (agent lost alerts)
Adapter health alerts (§5.7) need a report to evaluate, so a dead agent process, a dead gateway host or a broken path to the server would raise nothing. The server therefore runs a clock-driven liveness monitor (`internal/gatewayhealth/liveness.go`, every 30 s) that works only from `agents.last_heartbeat_at`, the **server receive time** of the latest batch carrying a health report. The agent's `reported_at` and the age of replayed spool data are never used: any batch the server receives, including a spool backlog replay or a duplicate, proves the agent and its path are working now.
- **Threshold:** a gateway is **lost** after 5 minutes without a received heartbeat. Agents heartbeat every `spool.heartbeat_interval_sec` (default 30 s; batches carrying events also carry health, so a busy gateway reports every second or so), and an agent restart or a NixOS switch on the gateway resumes within seconds (the spool survives and the agent retries every flush interval), so ordinary restarts and deploys never alert. **The agent's `spool.heartbeat_interval_sec` must stay well below the 5-minute threshold** (keep it at the default 30 s, at most about 60 s): the threshold is fixed on the server, so an agent configured with a longer interval would be declared lost between heartbeats while idle.
- **One alert per outage:** the transition is a compare-and-set on `agents.lost_at` (migration 0015) committed in the same transaction as the outbox row, severity `high` (subject to `notifications.min_severity`), dedup key `agent_lost:<network>:<agent>:<lost_at>`. Later checks never repeat it, however long the outage lasts.
- **Recovery:** the first heartbeat received afterwards ends the outage immediately in `health_summary` (`lost` turns false). Received heartbeats are counted (`agents.heartbeat_seq`) and the count is recorded when the gateway is declared lost, so recovery does not depend on wall-clock order; the next check clears `lost_at` / `lost_last_heartbeat_at` and enqueues one resolution notice (`[RESOLVED] gateway … is reporting again after about …`, severity `info`, dedup key `agent_recovered:<network>:<agent>:<lost_at>`). The notice is sent only if the lost alert passed `min_severity` (it is always sent then, even though `info` is below the default threshold). Adapter health alerts resume from fresh reports; the outage backlog is replayed without adapter alerts (§5.7).
- **RESOLVED never precedes LOST:** in the transaction that enqueues the recovery notice, a lost alert that is still undelivered (typically failed and waiting for a retry because the internet was down) is superseded: it becomes `failed` with `last_error` `superseded: …` and is never sent, on any channel. The recovery notice already carries the outage start and length. If that lost alert may be mid-send at that moment (a dispatcher holds its 2-minute claim lease), the recovery notice is held until the lease ends, so it cannot overtake it on SMTP or any webhook (the outbox cannot tell a held lease from a retry wait, so the notice may wait up to 2 minutes in either case); if that in-flight send succeeds, the row is still recorded as `sent`. Channels that already received the lost alert get the recovery after it; channels that had not do not get a stale lost alert later. (The dispatcher retries an alert on all channels together, so a channel that succeeded can receive a retried lost alert twice, as for every alert; it is still always before the recovery.)
- **Server restarts:** the monitor declares nothing until the server process itself has been up for 5 minutes (measured on the monotonic clock), so time the server was down never counts as agent silence. `lost_at` is persisted, so an outage already alerted is not alerted again after a restart, and a gateway that recovered while the server was down gets its recovery notice from the restarted server. An outage that continues across a restart is alerted once the grace ends (at most 5 minutes later than without the restart). An outage that both started and ended while the server was down is not visible to the server and is not reported.
- **Server clock steps:** each check compares wall-clock and monotonic time elapsed since the previous check. A difference of more than 30 s counts as a clock step and restarts the 5-minute grace, so a forward step never produces a false lost alert; a gateway that really stays silent is alerted once the grace ends. After a backward step, heartbeats received before the step carry later timestamps, so a gateway that dies right then is declared lost up to the size of the step late; recovery is unaffected (heartbeat count).
- **Which gateways:** only gateways that have sent at least one heartbeat (an `agents` row) and whose `agents[]` credential is currently configured and not revoked, in the same network. Enrolled agents that never reported, rows left behind by agents removed from the config, and revoked agents never alert; a lost mark on an agent that is no longer enrolled is cleared without a notice. Several servers sharing one PostgreSQL database alert once (the compare-and-set).
- **Visibility:** the gateway record gains `lost_at` and `lost_last_heartbeat_at`; `health_summary` gains `lost`, `lost_since`, `lost_declared_at` and `last_seen_at`, and its status is `error` with reason `gateway lost: …` while lost. REST `/api/v1/gateways`, MCP `get_gateway_health` and the Console Gateways view and drawer (a `Lost` badge, last-seen time, adapters shown as `unknown (last reported …)`) all show it. All fields are additive. Showing adapters as `unknown` once the heartbeat is 2 minutes old (and while lost) is intended: a silent agent's last report says nothing about the present, so it must not read as `ok`; the reported value stays in `reported_status`.
- **Delivery retries (outlasting a long internet outage):** when the lost gateway is also the site's internet router (lynx is the home router), the Exitward server's own path to the SMTP relay or webhook may run through it, and the lynx agent can reach the server over the LAN before the internet is back. Liveness notices (`agent_lost:` and `agent_recovered:`) are therefore retried much longer than other alerts (`internal/notify/notify.go`): the same backoff as other alerts (15 s, 30 s, 1 min, 2 min, 4 min) capped at **5 minutes**, until the notice is **72 hours** old, then `failed`. The deadline counts from the row's `created_at`, so it survives server restarts. 72 hours outlasts a long home or ISP outage, including one that starts on a Friday evening and is fixed on the Monday; after that the notice is too old to act on and a permanently broken channel stops retrying. The 5-minute cap means the notice arrives within about 5 minutes of the link returning. It costs one request per channel every 5 minutes for the one or two notices of an outage, so there is no flood when the internet returns. Other alerts (new destinations, adapter health) keep the short limit: 5 retries, about 8 minutes in total, then `failed`. They describe a moment, are also visible as review items and gateway health, and a burst of hours-old ones after an outage would bury the current ones.
  - **Order per gateway:** the dispatcher never sends a liveness notice while an earlier one about the same gateway is still `pending`. It puts the later one back, without counting an attempt, until the earlier one is sent or gives up. Example: the gateway recovers over the LAN (RESOLVED queued, lost alert superseded), then is lost again while the internet is still down: LOST #2 waits for RESOLVED #1. Together with superseding, a recovery never arrives before its lost alert and notices never arrive out of order.
  - **Not holding up other alerts:** a failing notice is claimed again only when its retry is due, and a notice that is put back only waits for notices about its own gateway, so other alerts and other gateways go out as usual. Pending rows are never pruned by retention, which deletes only `sent` and `failed` rows.
  - **Partial delivery:** all channels are retried together, so a channel that accepted a notice gets it again on every retry. Once any channel has accepted a liveness notice the outage has been reported, so the notice falls back to the ordinary limit (no retry once it has had 5 retries) instead of repeating on the working channel for 72 hours; its `last_error` starts with `partially delivered:`. A channel that still fails then may never get it.
  - **Limits:** if the internet is down for more than 72 hours, the lost alert is given up; the recovery notice is queued when the gateway reports again and gets its own 72 hours. Failed rows stay in `alert_outbox` (with `last_error`) until retention prunes them. For a notice during the outage itself, deliver through a path that does not depend on that gateway (for example a webhook or SMTP relay reachable over a separate uplink), or monitor the server from outside the site.

### 5.10 Notification Delivery (channels, categories, undelivered alerts)
Alerts are written to `alert_outbox` when they are raised (subject to `notifications.min_severity`). The dispatcher (`internal/notify`, every 5 s) sends them on every usable channel: SMTP when `smtp.enabled` is true and `host` and `to` are set, and every enabled webhook with a `url`.
- **Categories:** `notifications.categories` limits which kinds of alert are delivered, on every channel. Values: `gateway_health` (gateway lost and recovered, §5.9, and adapter health, §5.7) and `review` (review alerts from the correlator). It is empty by default, which delivers everything as before. An unknown value is a configuration error. Alerts are classified by how they were produced, never by their title: a review alert carries its `review_item_id`; gateway health alerts have no review and an `agent_lost:`, `agent_recovered:` or `agent_health:` dedup key. `min_severity` still applies first. A recovery notice is sent only if its lost alert passed `min_severity` (§5.9), and both belong to `gateway_health`, so a filter never passes one without the other. Example for health-only email: `categories: ["gateway_health"]`.
- **Undelivered alerts are recorded honestly:** an alert is never recorded as `sent` unless a channel accepted it. If no channel is usable, the alert's category is excluded, or an ordinary alert is already more than 1 hour old when a dispatcher first sees it, the row becomes `failed` with `last_error` `undelivered: <reason>` and is never retried. The 1-hour case only happens if no dispatcher ran for that long, for example the server was down, or rows were written before a channel existed. Enabling a channel or widening the filter later therefore never sends a burst of old alerts. This also covers rows written before this change: those written without a channel were already marked `sent` and are never sent again, and any stale `pending` ones fall under the 1-hour rule. Liveness notices use their own 72-hour limit instead (§5.9). Retention deletes `undelivered:` rows after 24 hours (or twice `dedup_window_sec` if longer), so a server without channels does not pile them up. Other `sent` and `failed` rows are kept for 30 days.
- **Startup warning:** when no channel is usable, the server logs one warning at startup (`no notification channel is enabled …`). When `categories` is set, it logs the categories in effect.
- **Review re-alerts (`notifications.review_realert_sec`, default 86400):** a review alert's dedup key is `review:<review_id>:<severity>:<strong signals>:<window>`, where the window counts `review_realert_sec` from the review's `created_at` and the strong signals are the trigger's reasons other than `raw_ip`, `sni_is_ip`, `no_sni`, `first_seen` and `unapproved_egress` (an `ids_alert` carries its SID, as `ids_alert/<sid>`, or a hash of its signature or scenario when it has no SID). So an active review mails once, then once a day while it stays open (measured to the last sighting, so one connection open for days still reminds), instead of once per `dedup_window_sec` bucket for every trigger. The same connection raising `raw_ip`, `sni_is_ip` and `no_sni` mails once. A higher severity, the first hit of each IDS SID, `ti_hit`, `policy_denied`, `beacon_suspected` and `newly_registered_domain` each mail at once. A review dismissed and raised again is a new item and mails at once. The per-host overflow review (`__cardinality_overflow__`) stands for many destinations and keeps the hourly `dedup_window_sec` bucket. `0` restores the previous key (`<network>:<host>:<target>:<proto>:<port>:<reasons>:<dedup_window_sec bucket>`), which mails every hour while traffic continues. `dedup_window_sec` still buckets adapter health alerts (§5.7). Why 24 hours: on home-lan on 2026-12-31/2027-01-01, 294 of 737 review alerts in 24 hours (40%) were hourly repeats of a review that had already mailed; a daily reminder keeps an ignored review visible without that.

### 5.11 Raw-IP Noise Controls (role demotion, stale DNS hint)
Two deterministic controls in `triage.*` (YAML, restart to change) cut `raw_ip` findings that are not evidence of anything. Replaying the recorded review alerts of home-lan for the 24 hours to 2027-01-01 02:48Z with `min_severity: high`: 737 alerts (30.8 per hour) become 161 (6.7 per hour) with role demotion plus the re-alert window above; in the 6.2 hours after dnstap was restored, 180 (28.8 per hour) become 41 (6.6 per hour). No alert that is the first of its review, severity and strong-signal set is lost. The critical alerts not mailed (57 in the 24 hours) are all hourly repeats of a critical review that had already mailed that day (chuangmi plug, Tuya, Google Home ×9 each; eth-docker Conti IP ×3; OPPO SSLv2 ×4; single repeats of LG TV, gina, tplink-cam1, gitlab-runner and others).
- **Role demotion (`triage.raw_ip_demote_roles`, default `[mobile, workstation]`; `triage.raw_ip_demote_ports`; `triage.raw_ip_demote_max_bytes_out`, default 10 MiB):** `raw_ip`, `sni_is_ip` and `no_sni` findings from hosts with one of these roles, to an ordinary port for the role, are scored `medium` (risk 60) instead of `high` (risk 75). The review is still raised and visible; with `min_severity: high` it is not mailed. Phones and laptops reach many addresses through names resolved outside the gateway's view: app-level HTTPDNS (WeChat `dns.wechat.com`, Alipay AMDC), iCloud Private Relay (`mask.icloud.com`) and hard-coded endpoints. On home-lan, 53 of 69 mobile `raw_ip` alerts in those 6 hours had no DNS answer for the IP from any host. Ordinary ports (default): workstation `tcp/80`, `tcp/443`, `udp/443`, `tcp/993` (all workstation demotions but one in 24 hours were on these); mobile additionally `tcp/5223` (Apple push), `tcp/5228` (Google FCM) and every UDP port except 53 and 853 (voice, video and game traffic uses random high UDP ports to raw IPs; a wildcard never covers DNS or DNS over TLS/QUIC, so raw DNS from a phone to an outside IP, the shape of a DNS tunnel, stays high). A raw IP on any other port stays `high`: a laptop reverse shell or C2 on `tcp/4444`, `8080` or `8443`, and phones on `tcp/8080`, `5222`, `8883` or `53` (about 2 alerts a day on home-lan). Roles not listed in `raw_ip_demote_ports` use the workstation list; a role listed with `[]` is never demoted. Not demoted either: protected hosts (their `raw_ip` is critical; `sni_is_ip` and `no_sni` stay high), a raw-IP flow that sent at least `raw_ip_demote_max_bytes_out` bytes, and every other finding on the same connection (`ids_alert` keeps the IDS severity, `ti_hit`, `beacon_suspected`, `policy_denied`, `newly_registered_domain`). Accepted roles are `workstation`, `mobile`, `container`, `vpn_client` and `unknown`; `server`, `infra` and `iot` score raw-IP findings critical and cannot be demoted. An empty role list disables demotion. With the default `min_severity: medium` demoted findings are still mailed (subject to the re-alert window).
- **Stale DNS hint (`triage.dns_stale_attribution_sec`, default 7200):** a flow is attributed to a domain only when the same host resolved its destination IP and the answer is still within its TTL (plus 30 s). When a raw-IP flow has no such answer, the newest answer the same host received for that IP within the last `dns_stale_attribution_sec` (TTL expired) is looked up as a **hint**. Clients keep using cached or pooled answers past short TTLs (long-lived IMAP, MQTT and push connections, OS caches, Happy Eyeballs retries), so the name helps the operator, but it is not proof that the connection is to that service. The flow stays a `raw_ip` observation everywhere: its target, baseline and flow record keep the IP, and the name never matches a signal suppression (so a `domain_suffix` suppression cannot silence an IDS hit on that connection), a flow exemption, an allow or deny rule, or a bootstrap / draft-whitelist candidate. The name is shown in the review evidence (`dns_stale_name`) and in the alert mail (`DNS hint: …`). It lowers `raw_ip` from high to medium (evidence `dns_stale_demoted: true`) only on an unprotected `workstation` or `mobile` host in `raw_ip_demote_roles` that already has a baseline for that name on the same protocol and port and sent less than `raw_ip_demote_max_bytes_out`; this covers an unusual port the host is known to use by name. It never lowers a server, infra, IoT, container or protected-host finding, nor an IDS, TI, beacon or policy finding. Only the host's own lookups count. `0` turns the hint off.
- **Upgrade note:** all three controls (these two and `review_realert_sec`) are on when their keys are absent, so a deployment that does not set them gets them on upgrade. Set `raw_ip_demote_roles: []`, `dns_stale_attribution_sec: 0` and `review_realert_sec: 0` to keep the previous behaviour.

- **Critical scoring:** critical review alerts are the ones mailed at once under the daily digest (§5.12), so they must mean something.
  - Destinations that cannot leave the local segment are not egress. These are limited broadcast `255.255.255.255`, multicast, link-local and unspecified addresses (for example DHCP to `255.255.255.255:68`, SSDP or mDNS). They are recorded as baselines without a `raw_ip` finding.
  - `triage.ids_noncritical_sids` (default empty) lists exact SIDs whose `critical` signals score `high`, each optionally limited to host roles (`{sid: 3300050, roles: [mobile], note: "…"}`). Protected hosts keep the reported severity. It is for policy-style rules that name ordinary software; list a SID only when the data shows it hitting ordinary traffic, with the reason in `note`. There is deliberately no category-wide cap: the category "Potential Corporate Privacy Violation" that carries a phone's connectivity check also carries rclone exfiltration (SID 3321420), 50/100 MB TLS uploads to a public IP (3306862/3306863), PowerShell TLS to a bare IP (3300239), remote-access tools (3300385 Remote Utilities), SSH on an unusual port, non-SSH on port 22 and non-DNS TCP on port 53 (3300305, 3300306, 3300300). Those stay critical; where one has a known harmless source (gitlab-runner pushing an image to registry.gitlab.com), add a host- and destination-scoped signal suppression instead.
  - The response direction is deliberately not capped. An alert normalized from the response direction (`direction: response_normalized`) also covers a server's answer on an outbound connection, such as a C2 response.
  - `triage.raw_ip_critical_roles` (default `[server, infra, iot]`) lists the roles whose `raw_ip` is critical on every port. Protected hosts always are. A role left out scores `high`, except on ports outside its `triage.raw_ip_high_ports` list (default `{iot: [tcp/80, tcp/443, udp/80, udp/443]}`; a wildcard never covers 53 or 853), which stay critical: IoT C2 on telnet or IRC, or a miner on a stratum port, is mailed at once even with `iot` left out. On home-lan every unprotected IoT `raw_ip` alert in 24 hours was on one of those four ports, so this costs nothing. A role without an entry scores `high` on every port.
  - `triage.large_upload_bytes` (default 50 MiB, `-1` disables) raises a critical `large_upload` finding on any host. It fires when one connection's cumulative outbound bytes cross the threshold and the host had no baseline for the destination before that connection started. It is checked on each flow update, so a long upload crossing the threshold later is caught too, and it runs before the per-host new-destination cap, so a host that has just contacted hundreds of new destinations still raises it. Exempt flows and non-routable destinations are skipped. It is a tripwire for the careless case, not exfiltration detection. It is not raised when:
    - the upload is split into connections each below the threshold (the count is per connection, not per destination or per day);
    - the destination was already known to the host, including through an earlier tiny connection to it, or because it is a cloud service the host already uses (S3, Google Drive, iCloud);
    - the flow matches a flow exemption.
  - IDS signals keep the reported severity otherwise. TI (`ti_hit`) matches are critical on every host except an unprotected `container`: containers here are P2P nodes (a Tor relay, an Ethereum client) whose peers are on blocklists by design (41 matches from one such container on 12-30), so theirs are `high`. The exception covers every unprotected host with role `container`, not only those P2P nodes: on saber that includes the k3s pods (gitlab-runner, the CI runners, lilium-chat), where a TI match is a strong supply-chain signal but goes to the digest. Mark such a host `protected` to make its TI matches critical again (this also makes its `raw_ip` critical and keeps reported IDS severities).
  - With `raw_ip_critical_roles: [server, infra]` and the SID list in the saber settings, replaying home-lan's recorded alerts gives 19 critical alerts on 2026-12-31 (17 after the two proposed gitlab-runner suppressions). Nine come from IDS rules on the Ethereum container `eth-docker` (peer reputation lists, SSH on an unusual port, Remote Utilities on port 5655, a Nuclei scan), eight from raw IP on the protected hosts `gina` (Ethereum P2P ports, Cloudflare) and `tplink-cam1`. None was lowered to reach a target: whether those hosts' P2P traffic should be suppressed is a decision per host.

### 5.12 Daily Alert Digest (`notifications.digest`)
With `notifications.digest.enabled` (default off, which keeps one mail per alert as before), review alerts below `digest.immediate_min_severity` (default `critical`) that pass `min_severity` are not mailed one by one. They are summarised once a day at `digest.time` (default `09:00`) in `digest.timezone` (IANA name, default `UTC`).
- **What is held and what is sent at once:** critical review alerts are sent at once. Gateway health notices (lost, recovered, adapter health) are sent at once too, because they are not traffic alerts.
  - The dispatcher turns a held alert's row from `pending` into `held` (never `sent`, never `failed`).
  - When a digest that includes it is delivered, the row becomes `digested`, with `sent_at` set to the digest's send time and `digest_id` pointing at the digest.
  - `held` rows are never pruned. `digested` rows age out like `sent` ones.
- **Exactly one digest per period:** the table `alert_digests` has one row per period, keyed by the local date of the scheduled time.
  - The first dispatcher tick after the scheduled time opens the row in one transaction. The row takes every held alert created before the scheduled time, and covers the time since the previous period's end.
  - The open is a no-op when the key exists, so restarts, upgrades, several servers on one PostgreSQL (table lock) and repeated ticks never create a second digest.
  - A failed send stays `pending` and is retried with backoff from 15 s, capped at 5 minutes, for as long as it takes.
  - When the next period opens, any digest still unsent is marked `merged` and its alerts move into the new one. Two days of outage give one mail covering both days, never two.
  - A digest being sent (claim lease) blocks the merge until its send finishes.
  - If any channel accepted the digest it counts as delivered: a retry would send that channel a second copy. A partial failure is kept in `last_error`.
  - Each digest has a stable `Message-ID`, so a receiver can recognise a repeat if the server crashes between the send and the record.
- **No burst when switched on:** the first digest row ever is an anchor recorded as `skipped`. Alerts held from then on go into the next scheduled digest.
- **Nothing to report, no mail:** a period with no held alert is recorded as `skipped`.
- **Content:** written for a phone, in English like the other mails.
  - The subject holds only the date and counts (no value from traffic).
  - The body starts with the period and the totals: held alerts by severity, open host/target pairs and hosts, how many are new in the period, pairs already resolved or dismissed (counted, not listed), the size of the open review queue, and the critical alerts already mailed in the period (up to 5 listed).
  - Then come the lines worth a look first. Alerts are grouped by host and target. Pairs with a strong signal come first (IDS, threat intelligence, beacon, large upload, policy deny, newly registered domain, new-destination flood), then pairs whose only notable reason is a first contact, then pairs that only looked unusual (bare IP, no SNI, not on the allow list). Within each tier: severity, then new targets (review created in the period), risk and repeat count. So a review that already existed but got a new IDS or TI signal that day is never buried under new bare-IP pairs. Each line gives the reasons in plain words (the IDS signature with emoji, pictographs and the `SID:` prefix removed and the SID at the end, "connection to a bare IP", an expired DNS name as "earlier resolved as …").
  - The list is capped at `digest.max_items` (default 15) and ends with "and N more".
  - A line "Only in the Console: N open findings below the mail threshold (medium) …" counts open reviews with a sighting in the period that never produced an alert (below `min_severity`, for example a demoted `raw_ip` or an IDS scan/decode signature at medium). They are in neither the immediate mails nor the digest list.
  - A `Console:` link closes the mail when `digest.console_url` is set.
  - Webhooks receive `{"type": "digest", …}` with the same title and body plus counts. Single alerts now carry `"type": "alert"`.
- **Safe mail:** every mail (single alerts and digests) has `Date`, `Message-ID` and `MIME-Version` headers, a `Subject` encoded as RFC 2047 UTF-8 words, `Content-Type: text/plain; charset=UTF-8` and a quoted-printable body.
  - Header values have every control character removed. The subject is capped at 200 characters.
  - Values taken from traffic (host names, domains, IDS signatures) have control characters replaced before they go into a digest line, so they cannot start a header, a line or a MIME part.
  - SMTP dot-stuffing is done by `net/smtp`.
- **Clock steps:** a digest row whose period ends more than 25 hours after now can only come from a clock that was stepped forward and back. Such rows are ignored (with a warning in the log) when the next period opens, their lease does not block it, and alerts held with a future `created_at` go into the next digest, so digests resume at the next scheduled time instead of waiting until real time reaches the false date. A forward step of less than 25 hours can send one digest early; the next day's digest then has that day's key already and is skipped, its alerts going into the one after.
- **Config mistakes:** an unknown key under `notifications` or `triage` (for example `enable: true` for `enabled: true`, or `digest:` indented under `smtp:`) is a startup error that names the key, because a digest silently turned off would mail every high alert on its own. Unknown keys elsewhere are logged as warnings. `exitward-server -check-config -config <file>` validates a config without starting the server and prints the effective delivery mode; the server logs the same `alert delivery` line once at startup. Roll out by enabling the digest first, checking that line, and only then adding `review` to `notifications.categories`.
- **Host rules (`digest.host_rules`):** send the named signals of one host to the digest at any severity, including critical alerts and protected hosts. This is for a known, noisy but legitimate workload on one host (an Ethereum node's peers on reputation lists, a server's P2P discovery traffic) where a suppression or exemption would lose the record and widening `triage.ids_noncritical_sids` to a role would cover other hosts.
  - Each rule has `host` (exact host id), `sids` (exact IDS SIDs), `raw_ip_ports` (`tcp/N`, `udp/N` or `udp/N-M`; no wildcard) and a required `note`; at least one of `sids` and `raw_ip_ports`.
  - An alert is held only when every signal behind it is named by one rule: each strong signal must be an IDS alert with a listed SID (`ti_hit`, `policy_denied`, `beacon_suspected`, `large_upload`, `newly_registered_domain`, `cardinality_overflow` or an unlisted SID keep the alert immediate), and `raw_ip`, `sni_is_ip` and `no_sni` count only when the connection's protocol and port are listed. `first_seen` and `unapproved_egress` neither match nor block. At least one signal must match.
  - Nothing else changes: the review is raised with the same severity and risk, the signal is recorded, and the alert row is inserted as `held` (its body names the rule's note) and goes into the next digest like any held alert. The same SID on another host, or the host's bare IP on another port or protocol, stays immediate.
  - Rules apply only while review alerts are delivered (digest enabled, a channel enabled, `review` in `categories`); otherwise the alert is recorded as undelivered as before. `-check-config` and the startup `alert delivery` line list the hosts with rules.
  - No migration: `held` exists since 0017. A server without this feature ignores the key only if it predates strict keys (v0.16.1); v0.17.0 refuses to start with `host_rules` (unknown key under `notifications`), so roll back by removing the rules first.
- **Turning it off:** alerts already `held` stay visible as reviews but are not mailed later (a re-upgrade picks them up in the next digest).
- **Migration:** `0017_alert_digest` (SQLite rebuilds `alert_outbox` to extend its status CHECK; PostgreSQL replaces the constraint) adds `alert_outbox.digest_id` and the `alert_digests` table. A rolled-back v0.16.1 binary still inserts and sends alerts: it only claims `pending` rows and ignores `held` ones. It does not know the new keys (`notifications.digest`, `triage.ids_noncritical_sids`, `triage.raw_ip_critical_roles`, `triage.raw_ip_high_ports`, `triage.large_upload_bytes`) and ignores them, so a rollback must also set `notifications.categories` back to `[gateway_health]`; otherwise v0.16.1 mails every high review alert at once. v0.16.1 also predates the alert-volume controls of §5.11 (#43): it has no per-review re-alert window, no raw_ip demotion by role and port, and no stale DNS hint, so with `review` in `categories` it would mail roughly the old 30 to 120 alerts an hour.

## 6. Dual-Database Storage (SQLite & PostgreSQL) & Data Model

### 6.1 Dual-Engine Storage Contract
- Configured via `database.driver: sqlite | postgres` and `database.dsn`.
- **Separate Dialect Migrations** (`migrations/sqlite/` and `migrations/postgres/`), serialized on a pinned lock connection with schema checksums, rejecting incompatible older writers. Real integration tests run against **both SQLite and PostgreSQL** for migrations, concurrency, overlap constraints, and replay semantics.
- **SQLite Discipline:** Pin tested embedded `modernc.org/sqlite` release (with WAL reset fix); enforce connection-scoped PRAGMAs (`journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `synchronous=FULL` for crash-durable commit guarantees) on every connection; single writer process with short `BEGIN IMMEDIATE` transactions, bounded retries on `SQLITE_BUSY`, checkpoint lag & disk-watermark monitoring.

### 6.2 Core Schema Highlights (Per-State Nullability, Concurrency & Indexing)
- **Identity & Segments:** `agents`, `hosts` (includes `network_id`, `protected BOOLEAN NOT NULL DEFAULT FALSE`, `mode`, `agent_autonomy`, `name_source IN ('config','auto','dhcp','operator')`), `host_address_bindings` with **half-open intervals `[valid_from, valid_to)` and no-overlap enforcement** (PostgreSQL: a per-`(network_id, ip)` transaction-scoped advisory lock (`pg_advisory_xact_lock`) serializes binders, then an application-level overlap check runs before insert — there is no range exclusion constraint; SQLite: the same check inside the serialized `BEGIN IMMEDIATE` write transaction, wrapped in a `SAVEPOINT` so a rejected binding never leaves partial changes inside an outer ingest batch).
- **Telemetry & Signals (Bounded Retention):**
  - `ingest_batches (agent_id, boot_epoch, batch_seq PK, payload_sha256, received_at)` — at-least-once idempotent delivery (rejecting key reuse with changed payload hash!).
  - `dns_observations` (response metadata + RR rows, multi-valued IP-to-domain history, indexed on `(network_id, host_id, resolved_ip, observed_at DESC)`).
  - `flow_summaries` (unique `(sensor_instance_id, sensor_run_id, sensor_flow_id, network_id)`, ordered sample accounting + proxy leg linkage).
  - `external_signals` (Suricata alerts, generic alerts, with nullable flow FK + distinct `source_event_id`) and `external_decisions` (active CrowdSec LAPI state keyed by `(source_instance, decision_id)` with expiry/deletion & sync generation).
- **Baselines, Enrichment & Reviews:**
  - `egress_baselines` (unique `(network_id, host_id, target_type, target, l4_proto, dst_port)`; effective allow/deny computed dynamically from `policy_rules` — no conflicting duplicate state).
  - `enrichment_cache` (`status IN ('pending','fresh','stale','unavailable')`, RDAP age, ASN/org, TI matches, `expires_at`, `last_error`).
  - `review_items` (`trigger_reasons_json`, `version`, `evidence_digest`, DB-enforced partial unique index on active items per `(network_id, host_id, target_type, target, l4_proto, dst_port)`).
  - `agent_assessments` (append-only suggestions bound to `review_item_id` + `evidence_digest`).
- **Atomic Policy, Audit & Outboxes:**
  - `network_state (network_id PK, state_version BIGINT NOT NULL)` — compare-and-increment CAS anchor for all policy/host/binding mutations!
  - `policy_rules`, `policy_audit_log` (immutable append-only: `revision`, `actor_type`, `actor_id`, `token_id`, `request_id`, `idempotency_key`, `action`, `old_value_json`, `new_value_json`, `reason`, `assessment_id`, `proposal_hash`), `idempotency_ledger (principal, network_id, operation, idempotency_key PK, request_digest, response_json)`, `policy_outbox`, `policy_revisions`, and transactional `alert_outbox` (unique `dedup_key`, attempt lease, retry history).
- **Cardinality & Flood Bounds:** Max body/decompressed bytes, per-host/global baseline & active-review ceilings with `cardinality_overflow` summary aggregation, bounded enrichment queues with single-flight + negative cache, and short bounded telemetry transactions so policy/audit writes are never starved.

---

## 7. OpenAI-Compatible Triage (Tool-less & Recommendation-Only in v1)

- **Capability Profiles:** Configurable `structured_output_mode` (`json_schema` | `json_object` | `prompt_json`), explicit `allow_mode_fallback: false`, non-streaming, bounded input/output tokens, aggregate daily budget across workers, and **strict allowlist of fields sent to external providers** (no raw events, private credentials, or unredacted local host notes by default).
- **v1 Strict Mode:** Both `auto_approve` and `auto_deny` by LLM are **unreachable in v1**. Disabled, over-budget, timed-out, refused, or invalid LLM outputs all route cleanly to `needs_human` with deterministic rules & alerts remaining fully functional.
- **Strict Independent Validation:** Rejects duplicate JSON keys, trailing data, unknown fields/enums, out-of-range numbers, and stale/invented `evidence_refs`. Assessments bind to `evidence_digest`—if stronger evidence arrives later, stale assessments cannot resolve the review.

---

## 8. Unified Authorization, Web UI & MCP Server API

### 8.1 Unified Authorization (`internal/authz` — Shared by UI, REST & MCP)
- **Principal + Network + Capability Binding:** Every credential is hashed at rest, supports expiry & immediate per-request revocation, and is scoped to explicit `network_ids`, allowed `capabilities`, and resource audience—**no global cross-network read leak via cursors, timelines, audit, or previews**.
- **Granular Capabilities:**
  - `read` — scoped observability, baselines, timelines, reviews, external signals, policies, audit log, health.
  - `triage` — rate-limited re-enrichment + append `agent_assessments` only.
  - `grant_temp` — host-scoped exact-domain + explicit proto/port temporary allow only (`ttl <= max_ttl`, capped aggregate renewal lifetime, **forbidden on `protected` hosts**, **rejected if it would shadow any mandatory/role/global deny**).
  - `policy_admin` — permanent/suffix/CIDR/role/global rules and deny management.
  - `override_deny` — explicit separate capability required to create exceptions overriding mandatory denies.
  - `mode_admin` — host `mode`, `protected`, or `agent_autonomy` transitions.
- **Transactional Write Contract:** Every mutation executes in one DB transaction: claim scoped `idempotency_key` + request digest -> authorize principal & affected objects -> compare before/after effective access (including indirect role/global/binding/mode effects on `protected` hosts) -> CAS increment `network_state.state_version` -> verify `review_item.version` & `evidence_digest` -> commit rule + immutable `policy_audit_log` + canonical `policy_outbox`.
- **Protected-Host Two-Step Confirmation:** Bound cryptographically to `(authorized_principal, canonical_operation, affected_hosts, state_version, expires_at, single_use_nonce)` and recomputed at commit time; any intervening change invalidates the preview.

### 8.2 Honest MCP Server Profile (Spec `2025-11-25`)
- **Transport:** MCP Streamable HTTP (`2025-11-25`) at `/mcp` implementing initialization, protocol-version negotiation, strict `Origin`/`Host` validation (rejecting invalid Origins; configurable policy for missing Origin on non-browser CLI clients), session binding, and `exitward-cli mcp-stdio` bridge.
- **Auth Profile Honesty:** Static scoped bearer tokens represent a private profile; full MCP OAuth/resource-metadata discovery is documented separately if enabled later. Read/write MCP clients use **separate credentials**.
- **Output Caps & Tool Visibility:** Every tool enforces both row limits (`max: 200`) and response byte caps (`64 KiB`) with cursor pagination. Unsupported/unenabled phase tools are hidden from `tools/list`.
- **Phase 1 Read-Only MCP Tools (`read`):** `list_hosts`, `get_host` *(v0.3.x, §8.6)*, `summarize_reviews` *(v0.3.x, §8.7)*, `get_host_baseline`, `get_flow_timeline`, `explain_decision` *(explicitly labels whether output is live-verified on `acked_revision` or a control-plane policy simulation)*, `list_review_items`, `group_reviews` *(v0.4.x, §8.11)*, `get_review_detail`, `list_policies`, `list_audit_log`, `get_gateway_health`, `draft_host_whitelist` *(query-budgeted)*, `preview_policy_diff` *(pure dry-run, zero side effects)*.
- **Phase 2+ Triage & Write MCP Tools (`triage` / `grant_temp` / `policy_admin` / `mode_admin`):** `submit_triage_note`, `trigger_enrichment`, `grant_temporary_allow`, `resolve_review_item`, `upsert_policy_rule`, `revoke_policy_rule`, `set_host_mode`, `merge_host`, `update_host`, `update_host_context` *(`triage` or `policy_admin`, §8.6)*.
- **Signal Suppression MCP Tools:** `list_signal_suppressions` (`read`); `create_signal_suppression` / `revoke_signal_suppression` (`triage` or `policy_admin`, hidden from read-only tokens).

### 8.3 Control-Plane Signal Suppressions (`signal_suppressions`, migration `0005`)
- **Purpose:** silence review/notification creation for known-benign IDS/TI signals. A suppression **never** creates, alters, or bypasses `policy_rules`, never bumps `state_version`, and never publishes a signed revision.
- **Forensics preserved:** suppressed signals are still stored in `external_signals` with `suppressed_by = <suppression id>` (or `config:ignore_alert_sids` for static SIDs); the matching suppression's `hit_count` / `last_hit_at` advance once per distinct signal (duplicate deliveries do not count). Signal listings hide suppressed rows unless `include_suppressed=true`.
- **Deterministic matching (no regex):** exact `source` (case-insensitive), exact numeric `sid`, exact `scenario_exact`, or `signature_prefix` *(v0.8.x, #26: case-insensitive literal prefix of `signature_or_scenario`, minimum 4 characters, a leading `SID:<n> ` on the signal is ignored — silences rotating-SID families such as `ET TOR Known Tor Relay` per host+port)*; scope `host` / `role` / `network`; target `domain_exact`, `domain_suffix` (strict DNS label boundary: `example.com` covers `a.example.com`, never `badexample.com`), `ip`, or `any`; optional `l4_proto` / `dst_port`. Static `triage.ignore_alert_sids` is checked first.
- **RBAC:** `triage` may manage only `host`-scoped `domain_exact` / `domain_suffix` / `ip` suppressions; `policy_admin` may manage any scope/target. Protected hosts, `network` scope, and `infra` / `iot` / `server` role scopes reuse the Phase 2 HMAC confirmation token + one-time nonce flow (`428 confirmation_required`). LLM triage stays recommendation-only and cannot create suppressions.
- **Audit:** create (`create_signal_suppression`), revoke (`revoke_signal_suppression`), and reaper expiry (`expire_signal_suppressions`) append to `policy_audit_log`. Creation optionally dismisses the originating review (`dismiss_review_id`) in the same transaction and supports `Idempotency-Key`.
- **REST:** `GET /api/v1/suppressions` (`network_id`, `host_id`, `include_inactive`), `POST /api/v1/suppressions`, `DELETE /api/v1/suppressions/{id}` (alias `POST /api/v1/suppressions/{id}/revoke`), `GET /api/v1/hosts/{network_id}/{host_id}/signals?include_suppressed=true`.

- **Response-direction normalization *(v0.8.x, #26)*:** an IDS alert fired on a server response (`src_ip` outside and `dst_ip` inside the network's `local_cidrs`; without `local_cidrs`: `src_ip` public and `dst_ip` non-public) is re-oriented to client → server before host resolution, review keying and suppression matching: the review and `dst_port`-scoped suppressions use the remote server `(ip, port)` (the sensor's `src_ip` / `src_port`), never the client's ephemeral port. Review evidence records the oriented `src_ip` / `src_port` / `dst_ip` / `dst_port` and `direction = "response_normalized"`. Signals from agents that predate `src_port` on `ExternalSignal` key on port `0`.
- **Origin evidence *(v0.8.x, #26)*:** every review raised or updated by a flow, L7 observation or external signal carries `src_ip`, `src_port` (when > 0) and `sensor_flow_id` (when non-empty) in `evidence_json`; the dedup key `(network_id, host_id, target_type, target, l4_proto, dst_port)` is unchanged.
- **Migration `0012_triage_p1_indexes_and_prefix` *(v0.8.x, #26)*:** `(network_id, sni | http_host, started_at DESC)` indexes on `flow_summaries`; timeline `target` lookups never use one `OR` across columns (which scanned every flow of the network): an IP literal matches `dst_ip` only via `idx_flows_dst`, a domain is a `UNION` of bounded newest-first walks over `matched_domain` / `sni` / `http_host`, and `signal_suppressions.match_kind` admits `signature_prefix` (SQLite: safe table rebuild preserving operator triggers/indexes; PostgreSQL: fail-closed replacement of exactly the original `0005` CHECK). Flow timeline reads (`GET /api/v1/flows`, `get_flow_timeline`) run under a 15 s server-side timeout (`504` on REST). Flow timeline and 5-tuple peer lookups that take ≥ 500 ms (or hit a deadline) log `WARN slow sql query` (`op`, `driver`, `duration_ms`, `has_target`, `rows`, `err`), and any REST/MCP request taking ≥ 500 ms logs `WARN slow http request` (`method`, `path` without query string, `status`, `duration_ms`; never headers or tokens).

### 8.4 Dynamic Triage State in the DB (migration `0007_dynamic_triage`)
Operational triage rules that used to require a YAML edit + restart now live in the control-plane DB and apply on the **next ingest batch**. Static YAML remains supported as a **read-only fallback / default**. None of these tables touch `policy_rules`, `state_version`, or signed revisions (same discipline as `signal_suppressions`); every mutation requires `policy_admin` scoped to the target `network_id`, supports `Idempotency-Key` (`idempotency_ledger`), and appends an immutable `policy_audit_log` entry.

- **Flow exemptions (`flow_exemptions`):** `scope_type` `host` / `role` / `network`, `proto` `any|tcp|udp|icmp|icmpv6`, `src_ports` / `dst_ports` / `src_port_ranges` / `dst_port_ranges` (at least one port constraint is required; a `0-65535` range is rejected), `skip_baseline` (default `true`: matching flows are not baselined at all; `false`: baselined but never reviewed), optional `ttl_sec`. Matching `flow_summary` / `l7_observation` events never raise reviews. Static `triage.exempt_flows` are evaluated first, then active DB exemptions (oldest first). Protected hosts, `network` scope and `infra` / `iot` / `server` role scopes (or a role held by a protected host) require the Phase 2 HMAC two-step confirmation (`428 confirmation_required`). Audit actions: `create_flow_exemption`, `revoke_flow_exemption`, `expire_flow_exemptions` (the policy reaper expires elapsed exemptions alongside signal suppressions and is a no-op when none elapsed). Host-scoped exemptions follow `MergeHost` to the target and count as a reference for orphan `unknown-*` GC (`store.OrphanHostRefsClause`).
- **Per-network triage settings (`network_triage_settings`):** a JSON override document per network for `raw_ip_low_risk_ports`, `suppress_zero_reply_raw_ip`, `suppress_quic_no_sni`, `review_first_seen_in_observe` and `beacon` (`enabled`, `min_samples`, `min_interval_sec`, `max_cv`, `score_threshold`, `long_tunnel_sec`). Every field is optional; an omitted field — or a network with no row at all — uses the YAML `triage.*` value, so existing deployments are unchanged. `PUT` replaces the whole override document (`{}` reverts to YAML) after bounds validation; audit action `update_triage_settings`.
- **Destination CIDR scoping *(#28)*:** an exemption may add `dst_cidrs` (≤ 64 prefixes, migration `0013`, column `dst_cidrs_json`, default `[]` = any destination IP). Prefixes are parsed with `netip.ParsePrefix` and stored canonical (masked, deduplicated, sorted); malformed, IPv4-mapped, zoned and `/0` prefixes are rejected, and `dst_cidrs` never replaces the port-narrowing requirement. A non-empty list requires the flow's `dst_ip` to fall inside one prefix (in addition to scope / proto / port checks); where the destination IP is unknown (the enrichment re-check over aggregate domain baselines) a `dst_cidrs` exemption never matches. A stored row with an unparseable prefix is skipped, never widened. REST `POST /api/v1/exemptions` and MCP `create_flow_exemption` accept it; listings return it.
- **Destination domain scoping:** an exemption may add `dst_domains` (≤ 16 names, migration `0018`, column `dst_domains_json`, default `[]` = no name narrowing). Entries are normalized exact names or `*.example.com` (subdomains only, via `domain.MatchesSuffix`; public-suffix wildcards are rejected), and `dst_domains` never replaces the port-narrowing requirement. A name-scoped exemption never matches on address alone (or on aggregate domain baselines): in `finalizeRawIPFlow` it applies only to raw-IP flows whose destination IP the same host reached over the same protocol and port with a matching SNI, HTTP Host or in-TTL DNS `matched_domain` within `dyntriage.VerifiedNameWindow` (24 h, with a 5 s upper-bound clock-skew tolerance; `RecentFlowNames` deduplicates `(sni, http_host, matched_domain)` tuples in SQL before `LIMIT 50`). Expired DNS answers alone never prove a name. Matching suppresses `raw_ip` and `beacon_suspected` (periodic gateway reconnects such as Discord ~41 s trigger `beacon_suspected`), while explicit policy deny rules, `large_upload` checks (for both `skip_baseline: true` and `false`), IDS signals, and TI hits remain active. A stored row with an invalid name list is skipped, never widened. REST `POST /api/v1/exemptions` and MCP `create_flow_exemption` accept it; listings return it. **Rollback caveat:** a `v0.17.0` binary ignores `dst_domains_json` and treats such rows as plain scope/port/CIDR exemptions, so revoke any `dst_domains` rows before rolling back.
- **Hot path:** the correlator loads a network's active DB exemptions and resolved settings **lazily, at most once per `ProcessBatch`** (and once per DNS-reconcile pass) via a per-batch context cache — never per event — so a new batch always sees operator changes without restart. A corrupt settings row falls back to YAML (never silently widens suppression).
- **Agent alert filters (`agent_alert_filters`):** server-managed L2 IDS alert filters with the exact `config.AlertFilterRule` constraints (`action` `drop|coalesce`, at least one of `sid` / `signature_exact` / `domain_exact` / `domain_suffix`, `src_cidrs`, `dst_ports`, optional `l4_proto`, `window_sec` only for `coalesce`). Filters without narrow `src_cidrs` (≤ /24 IPv4, ≤ /64 IPv6) are network-wide and require two-step confirmation. Agents pull `GET /api/v1/agent/alert-control` with their **agent bearer token** (strictly scoped to the agent's own network) and receive the active filters in `(created_at, id)` order plus a canonical `sha256` / `etag` (`If-None-Match` → `304`). With `alert_control.sync_from_server: true` (default `false`, so existing agents make no new calls) `exitward-agent` polls every `sync_interval_sec` (default 60) and atomically hot-swaps the rule set — static YAML filters first, server filters after — without restarting; an invalid set, a snapshot missing `filters` / `network_id` / a well-formed `sha256`, an `etag` or `ETag` header that does not match the digest, or a network change keeps the previous rules.
- **REST:** `GET /api/v1/exemptions` (`network_id`, `host_id`, `include_inactive`; `read`), `POST /api/v1/exemptions`, `DELETE /api/v1/exemptions/{id}` (alias `POST /api/v1/exemptions/{id}/revoke`); `GET|PUT /api/v1/networks/{network_id}/triage-settings`; `GET /api/v1/agent-filters` (`read`), `POST /api/v1/agent-filters`, `DELETE /api/v1/agent-filters/{id}` (alias `POST …/revoke`); `GET /api/v1/agent/alert-control` (agent token).
- **MCP:** `list_flow_exemptions`, `get_triage_settings`, `list_agent_alert_filters` (`read`); `create_flow_exemption`, `revoke_flow_exemption`, `update_triage_settings`, `create_agent_alert_filter`, `revoke_agent_alert_filter` (`policy_admin`, hidden from other tokens).
- **Console:** *Triage Rules* view (flow exemptions, per-network settings with effective vs. YAML values, agent alert filters) with create / edit / revoke for `policy_admin` tokens.

### 8.5 `static_hosts` Seed vs. Runtime Ownership
`static_hosts` are **seed data**. On every server start `SeedStaticInventory` upserts them, but once an operator has taken ownership of a host in the DB — posture set via the mode endpoint (`mode_locked = 1`) or profile edited via the profile endpoint (`name_source = 'operator'`) — the seed never overwrites that host's `display_name`, `role`, `notes`, `mode`, `protected` or `agent_autonomy` again. Likewise a host whose structured context was edited at runtime (`context_version > 0`, §8.6) keeps its DB `context` and `notes`. Hosts the operator never touched keep following YAML. Static `ips` / `macs` / `cidrs` are seeded insert-if-absent into the DB (`host_address_bindings`, `host_mac_aliases`, `host_cidr_bindings`; §8.9). Since migration `0010` `static_hosts` is an **optional bootstrap seed**: the steady state is `static_hosts: []`, and emptying it never deletes any DB host, binding, role, protected flag or context.

**Release gate evidence:** `internal/dyntriage_gate_test.go` (SQLite + PostgreSQL): flow exemption CRUD / RBAC / `428` confirmation / idempotency / expiry / audit / live correlator application, `MergeHost` + orphan GC protection, one-query-per-batch budget, triage settings live updates + YAML fallback, agent alert filter CRUD + agent-token pull + `If-None-Match` + agent hot reload, and `SeedStaticInventory` non-overwrite of operator-owned hosts; `internal/store/sqlite/migration_test.go` covers the v0.2.4 → `0007` upgrade.

### 8.6 Structured Host Context (migration `0008_host_context`)
Persistent, operator-curated **advisory** context for **every** host — `static_hosts` and observed `mac-*` / `unknown-*` hosts alike — so humans and triage agents stop re-inferring host roles every session.

- **Schema (additive):** `hosts.context_json TEXT NOT NULL DEFAULT '{}'` (canonical JSON), `context_version` (optimistic-concurrency counter; `0` = never edited at runtime), `context_updated_at`, `context_updated_by`. `hosts.notes` stays for backward compatibility. Two keyset indexes on `review_items` back `list_review_items` pagination.
- **Model (`internal/hostctx`):** `summary` (≤ 500 chars), `os`, `owner` (≤ 128), `tags` (≤ 32 normalized lowercase slugs, sorted, de-duplicated), `services[]` (≤ 32: `name`, `ports`, `description`), `expected_egress[]` (≤ 64: `target`, `target_type` `domain|domain_suffix|raw_ip|cidr` — inferred when omitted and canonicalized; `ip` is accepted as an alias of `raw_ip`, `proto` `any|tcp|udp|icmp|icmpv6`, `ports`, `purpose`), `triage_guidance` (≤ 2000). Strict decoding (unknown fields / trailing data rejected), printable UTF-8 only (control and bidi-override characters rejected; newlines/tabs only in multi-line fields), ≤ 16 ports per entry, ≤ 16 KiB canonical serialization. `expected_egress` is **documentation only**: it never enforces, allows or bypasses egress policy.
- **Write path (`policy.Service.UpdateHostContext`, audit action `update_host_context`):** requires `triage` **or** `policy_admin` scoped to the host's network (decoupled from `mode_admin`, which still owns rename / merge / mode). PUT semantics (`context` replaces the whole object, `{}` clears it, omitted keeps it; optional `notes`), required `reason`, optional `expected_context_version` (409 `stale_host` on mismatch; the store update is itself a compare-and-set on `context_version`), `Idempotency-Key` replay via `idempotency_ledger`, one transaction with an immutable `policy_audit_log` entry (old/new context, notes and version). It **never** touches `policy_rules`, `network_state.state_version`, or signed policy revisions. Every context edit also advances `hosts.updated_at`.
- **Shared `notes` concurrency:** `notes` is writable from both the host profile (`update_host` / `POST .../profile`, guarded by `expected_updated_at`) and this path (guarded by `expected_context_version`). Each path advances the other's token whenever it can clobber the field: a context edit advances `updated_at`, and a profile edit that changes `notes` advances `context_version` (and `context_updated_at` / `_by`). A writer holding a stale token in either order gets 409 `stale_host` instead of silently overwriting the other edit. Profile edits that leave `notes` alone (rename / role) do not bump `context_version`.
- **Seed ownership:** `static_hosts[].context` (optional) and `notes` seed a host only while `context_version = 0`; the first runtime edit takes ownership and `SeedStaticInventory` never overwrites that host's context or notes again. A host with runtime context is never an orphan-GC candidate.
- **Merge:** `MergeHost` keeps the target's context when the target has runtime context (`context_version > 0`); otherwise the target inherits the source's runtime context (and its notes if the target has none). `MergeHostStats.context_inherited` reports it.
- **REST:** `GET /api/v1/hosts/{network_id}/{host_id}` returns `context`, `context_version`, `context_updated_at`, `context_updated_by` (and `active_macs`); `PUT /api/v1/hosts/{network_id}/{host_id}/context` (`context`, `notes`, `expected_context_version`, `reason`, `idempotency_key` / `Idempotency-Key`). List endpoints carry only `context_version` to stay compact.
- **MCP:** `get_host` (`read`; full record with the parsed context returned once, as `host.context`, + active IPs/MACs + baseline / pending-review counts; follows merge tombstones), `update_host_context` (`triage` / `policy_admin`), and `get_review_detail` embeds `host.context`.
- **Console:** Host Detail drawer and Review Detail panel render the structured context with an *Edit context…* form (static and observed hosts) for `triage` / `policy_admin` tokens. Services and expected egress are edited as structured rows (per-field inputs and a `target_type` select), so any character — including `|` — round-trips and `target_type` is always sent explicitly; `notes` is included in the PUT only when edited. `web/src/test/hostDrawer.test.tsx` (Vitest + React Testing Library) exercises the form.
- **LLM triage:** `llm.include_host_context` (new, default `false`) or `llm.include_host_notes` opts in to sending a bounded (`hostctx.ForPrompt`, ≤ 2 KiB) copy of the context as `host_context`; the system prompt frames it as advisory operator documentation that cannot override threat-intel hits or other evidence and never authorizes policy. Redacted by default.

### 8.7 MCP Alert-Review Ergonomics
- **`list_review_items`:** `status` accepts exact statuses (`new`, `enriching`, `agent_triaged`, `needs_human`, `approved`, `denied`, `suppressed`) and the aliases `open` / `pending` / `active` (all active statuses), `triaged` (`agent_triaged`), `resolved` / `closed` (all terminal statuses); anything else is rejected with `-32602` naming the accepted values (no more silent `[]`). Keyset pagination via an opaque `cursor` bound to the filter set (`order`, alias `sort`: `risk` = `risk_score DESC, updated_at DESC, id DESC` (default) or `newest` = `created_at DESC, id DESC`). `risk` is a **live view**: risk scores and `updated_at` can change between pages, so a review may be skipped or repeated; use `newest` (immutable keys) for complete, exactly-once walks. `compact` (default `true`) drops the raw `evidence_json` blob but keeps every key field plus a bounded `evidence_summary` and `evidence_bytes`. Responses carry `total_count`, `count`, `next_cursor` and `truncated`; the page is trimmed to the 64 KiB response budget (largest prefix that fits, measured on the final JSON-RPC envelope) instead of failing, as long as one item fits. The envelope is measured with the caller's real request `id`; request ids larger than 4096 bytes are rejected up front with `-32600` (`id: null`).
- **Response bounds and strict arguments:** `get_review_detail` returns the full record when it fits; otherwise `item.evidence_json` becomes the largest UTF-8-safe prefix that fits, flagged with `evidence_truncated: true`, `evidence_bytes` (full size) and a hint to fetch `GET /api/v1/reviews/{id}`. Tool argument type mismatches (e.g. `status: 123`) are `-32602`. REST write bodies must be exactly one JSON value (`{...} {}` or trailing data → 400 before any mutation or audit).
- **`summarize_reviews` (`read`, network-scoped):** exact aggregate over one network (default status `open`; `all` for every status; optional `host_id`, `top_n` ≤ 100): `total`, `by_status`, top `by_host` (`host_id`, `display_name`, `role`, `count`, `max_risk`, `total_occurrences`), `host_count`, `by_trigger_reason` (`count`, `max_risk`), and top `by_ids_sid` (`sid`, `signature`, `count`, `host_count`, `total_occurrences`, `max_risk`). SIDs come from the `sid` recorded in new `ids_alert` review evidence, falling back to a `SID:<n>` signature prefix. `by_ids_sid` counts **review items** attributed to the SID in each review's current (winning) evidence snapshot — not raw per-signal counts; a review that absorbed several triggers/SIDs is attributed to its winning SID only (its `total_occurrences` covers all of them). The response carries `sid_attribution_note` and `unattributed_ids_reviews` (IDS reviews whose snapshot names no SID, reported as sid 0). Identical streaming aggregation on SQLite and PostgreSQL.
- **`last_occurrence_at` *(#28, migration `0013`)*:** event time of the newest real sighting of a review: set on creation and advanced (never backwards) only when `occurrence_count` increments; enrichment evidence/reason refreshes, triage and status changes move `updated_at` but never `last_occurrence_at`. Pre-`0013` rows are backfilled from `updated_at`. Returned by REST and MCP list/detail.
- **`resolved_domains` *(#28)*:** for `raw_ip` reviews, `get_review_detail` / `GET /api/v1/reviews/{id}` lists the distinct qnames any host of the same network resolved to the target IP in the last 7 days (newest first, at most 20, over at most the 2000 newest matching rows), via `idx_dns_net_resolved_ip_observed (network_id, resolved_ip, observed_at DESC)` from migration `0013`; omitted when empty.
- **Correlated `external_signals` in `get_review_detail` / `GET /api/v1/reviews/{id}`:** only unsuppressed signals of the review's host inside the review window (`created_at − 15 min` … last activity `+ 15 min`) whose indicator / domain / raw `dst_ip` / raw `domain` equals the review target, or whose `sensor_flow_id` equals the review evidence's `sensor_flow_id` (filtered in SQL **before** the `LIMIT 20`, ordered `observed_at DESC, id DESC`, so newer unrelated noise cannot hide a match); otherwise none. *(v0.8.x, #26)* The former protocol/port-only fallback was removed: it attached unrelated same-port alerts for other targets of the host. Review `updated_at` is event time on both dialects (first observation keeps its event timestamp; re-observations take the later of stored and incoming), so the window is identical on SQLite and PostgreSQL. `external_signals_match` reports `target` / `sensor_flow_id` / `none`. Host-wide signals stay on the host *Signals* tab.

**Release gate evidence:** `internal/hostctx_mcp_gate_test.go` (SQLite + PostgreSQL) (`TestHostContextGate`, `TestReviewErgonomicsGate`, and the v0.3.0 `0007 → 0008` upgrade `TestHostContextMigrationUpgrade`), `internal/hostctx_followup_gate_test.go` (`TestHostContextFollowupGate`: notes interleavings, correlation under noise, no port-only tier, event-time `updated_at`, MCP sizing, strict decoding, SID attribution), `TestConsoleHostContextForm`, plus `internal/hostctx` and `internal/triage` unit tests.

---

### 8.8 Host Role `mobile` (migration `0009_host_role_mobile`)

Host roles are `server`, `workstation`, `mobile`, `infra`, `iot`, `container`, `vpn_client` and `unknown`. `mobile` covers phones, tablets and watches (APNs/FCM push, app HTTPDNS, randomized Wi-Fi MACs, cloud sync) so they no longer have to be filed as `unknown`, `workstation` or `iot`.

- **Semantics:** `mobile` is a non-protected consumer endpoint, treated like `workstation`. It is **not** a critical role: it does not get the `server` / `infra` / `iot` escalation (risk floor, beacon/new-destination escalation, two-step confirmation for role-scoped suppressions and flow exemptions) unless the host is explicitly `protected: true`.
- **Everywhere a role is accepted:** `static_hosts[].role`, `update_host` (REST `POST .../profile`, MCP enum, console *Inventory* dialog), `signal_suppressions` / `flow_exemptions` / `policy_rules` with `scope_type: role, scope_id: mobile`.
- **SQLite migration:** SQLite cannot alter a `CHECK` constraint, so `0009` rebuilds `hosts` (`CREATE hosts_new` → `INSERT ... SELECT` → `DROP hosts` → `RENAME`) preserving every column (`mode_locked`, `name_source`, `notes`, `context_*`) and `idx_hosts_unknown_gc`. Because `host_address_bindings` and `host_mac_aliases` reference `hosts ON DELETE CASCADE` and `PRAGMA foreign_keys` is a no-op inside a transaction, `Store.Migrate` pins the single writer connection, sets `foreign_keys = OFF` **before** the migration transaction, requires `PRAGMA foreign_key_check` to return zero rows before commit, and restores `foreign_keys = ON` on that connection afterwards (success or failure; a connection that cannot be restored is discarded). No child row is cascade-deleted.
- **PostgreSQL migration:** drops every `CHECK` constraint covering exactly `hosts.role` (normally the auto-generated `hosts_role_check`) and adds `hosts_role_check` with the expanded list; no rows are rewritten.

### 8.9 Dynamic Host Inventory (migration `0010_dynamic_hosts`)

The database is the single source of truth for hosts and their bindings; `server.yaml` `static_hosts` only seeds it (§8.5).

- **Schema:** `host_cidr_bindings (network_id, cidr)` PK (canonical masked prefix, e.g. `198.51.100.0/24`), `host_id` (FK → `hosts`, `ON DELETE CASCADE`), `source` (`static_inventory` | `operator`), `created_at`, `created_by`, index `(network_id, host_id)`. `host_mac_aliases` gains `source` (`merge` | `static_inventory` | `operator`; existing rows are `merge`) so MAC ownership is durable in the DB. Additive on both dialects.
- **Seeding:** `SeedStaticInventory` inserts YAML `cidrs` into `host_cidr_bindings` and `mac` / `macs` into `host_mac_aliases` with `ON CONFLICT DO NOTHING` (operator bindings are never overwritten). A YAML entry re-seeds a *missing* binding on each start, so remove it from YAML (ideally `static_hosts: []`) to make a runtime removal stick.
- **Attribution:** exact address bindings → longest-prefix CIDR host → provisional `unknown-*`. The correlator loads `host_cidr_bindings` lazily **once per ingest batch** (same discipline as flow exemptions / signal suppressions), merges the YAML seed underneath (the DB wins on an exact prefix), and sorts by prefix length descending (then address, then host id). Created or changed CIDR hosts apply on the next batch without a restart. MAC lookups consult `host_mac_aliases` first, then the in-memory YAML map.
- **Operations** (all `mode_admin`, network-scoped, `Idempotency-Key`, `state_version` CAS, immutable `policy_audit_log`):
  - `update_host` (`POST /api/v1/hosts/{net}/{host}/profile`, MCP `update_host`): `display_name`, `role` (incl. `mobile`), `protected`, `notes` on **any** host (YAML-seeded or observed), with `expected_updated_at`. Sets `name_source = 'operator'`; the shared `notes` ↔ `context_version` concurrency of §8.6 is unchanged. Editing a currently protected host — including `protected: false` — and protecting a host require the two-step `428` confirmation.
  - `create_host` (`POST /api/v1/hosts`, MCP `create_host`): `host_id` (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`, `unknown-` / `mac-` reserved), `display_name`, `role`, `mode` (default `observe`), `protected` (confirmation), `agent_autonomy`, `ips`, `macs`, `cidrs`, `notes`, `context`. Duplicate ids → `409 host_exists`.
  - `set_host_bindings` (`PUT /api/v1/hosts/{net}/{host}/bindings`, MCP `set_host_bindings`): replaces operator-managed static `ips` (open `static_inventory` bindings), `macs` (non-merge MAC aliases) and/or `cidrs`. An omitted list is untouched; `[]` clears it. Removed IPs are closed at the change time; added IPs take over provisional `unknown-*` holders. Never changes egress policy (no revision); protected hosts still need confirmation.
  - **Conflicts** (`409 binding_conflict` / MCP `-32009`): an IP with an open binding on another non-provisional host, a MAC owned by another host's alias / active binding or by an existing `mac-<hex>` host (merge it instead), or a CIDR **overlapping** (equal or nested) another host's prefix. Nested CIDR hosts from the YAML seed keep working (longest prefix wins) but cannot be created through the API.
  - `MergeHost` moves `host_cidr_bindings` to the target; orphan GC never deletes a host that owns CIDR bindings or non-merge MAC aliases.
- **Reads:** `GET /api/v1/hosts/{net}/{host}` and MCP `get_host` return `static_ips`, `macs` and `cidrs` (sorted canonical strings) next to `active_ips` / `active_macs`.
- **Console:** *Edit host* (name, role incl. `mobile`, protected, notes) and *Manage bindings* (IPs / MACs / CIDRs) on every host; *Merge into…* for observed hosts; a *New host…* button in Inventory.

### 8.10 MCP Two-Step Confirmation Ergonomics

- **`-32010` messages carry the token.** `error.code = -32010` and the full preview in `error.data` (`confirmation_token`, `confirmation_expires_at`, `operation_digest`, `protected_hosts`, `moved_rules`, …) are unchanged, and `error.message` now reads `confirmation required for protected host(s) <ids>: confirmation_token=<token> expires_at=<RFC3339> operation_digest=<digest> …; re-call the same tool with identical arguments plus confirmation_token`, because many MCP clients show only `error.message`.
- **`preview_policy_diff`** (REST `POST /api/v1/policies/preview` and MCP) also accepts `merge_host` (`merge`), `update_host` (`profile`), `create_host` (`create`) and `set_host_bindings` (`bindings`). It returns `summary`, `affected_hosts`, `protected_hosts`, `moved_rules`, `requires_confirmation` and, when needed, a working `confirmation_token` + `confirmation_expires_at` + `operation_digest` in the normal result (like `bulk_dismiss_reviews(dry_run=true)`). The token is bound to the canonical request digest, so the write call must repeat the same arguments, including `reason`.

### 8.11 Review `group_by` Aggregation (REST, MCP & Console; no migration)

- **Store (`GroupReviews`, SQLite & PostgreSQL):** both dialects stream every matching `review_items` row once — with its host `display_name` and role bucket read by the same dialect-neutral correlated sub-selects (a missing host counts as role `unknown`) — into the shared `store.ReviewGrouper`, so buckets, counts and ordering are identical. Dimensions (strictly validated): `host` (`network_id`, `host_id`), `role`, `target` (`target_type`, `target`), `domain` (registrable eTLD+1 of domain targets via `internal/domain`; `(raw_ip)` for raw-IP targets; names without an eTLD+1 such as `localhost` stay as-is), `port` (`l4_proto`, `dst_port`), `trigger_reason` (a multi-reason review counts in each of its buckets, like `summarize_reviews`), `ids_sid` (ids_alert reviews by the SID of the current winning evidence snapshot — same `evidence.sid` / `SID:<n>` extraction as `summarize_reviews`; **sid 0 is one unattributed bucket**, its subtitle names the most common signature), `host_port`, `host_sid`. Filters: `network_id`, `host_id`, `role`, `status` (exact or `open`/`pending`/`active`/`triaged`/`resolved`/`closed` aliases; default `open`; `all`), `target_type`, `trigger_reason` (repeatable / comma-separated; **every** listed reason is required), `l4_proto` (matched **exactly, with no aliases**: absent = any protocol; `l4_proto=` = exactly a blank protocol; `l4_proto=none` = the literal stored protocol `none`, which ingestion keeps distinct from blank; `l4_proto=udp` = `udp`), `dst_port`, `search`, `min_risk`, plus the nested drill-down filters `target`, `domain` (repeatable / comma-separated, all must match), `ids_sid`. `sort` = `count` (default) | `risk` (max risk) | `occurrences` | `recent` (newest `updated_at`), tie-broken by review count, max risk, occurrences, newest update, then `key`; `limit` 1–200 (default 50), `offset`. The result carries `total_reviews` (matching reviews), `grouped_reviews` (reviews in ≥1 bucket), `total_groups`, `has_more`, and per group `key`, `label`, `subtitle`, `review_count`, `total_occurrences`, `host_count`, `max_risk`, `oldest_created_at`, `newest_updated_at`, `sample_targets` (≤ 5, most frequent) and a structured drill-down `filter` (`network_id`, `host_id`, `role`, `target_type`, `target`, `domains[]`, `l4_proto` — present, possibly `""`, on protocol-scoped groups — `dst_port`, `trigger_reasons[]`, `ids_sid`). The multi-valued fields are **intersections**: a `trigger_reason` bucket under `trigger_reason=first_seen` emits `trigger_reasons: [first_seen, ids_alert]`, and a `domain` bucket under `domain=a.example.com` emits `domains: [a.example.com, example.com]`, so a drill-down can never widen the query it came from. A blank protocol is labelled `(none)/<port>` (its filter carries `l4_proto: ""`); a literal stored `none` protocol is labelled `none/<port>` and is a separate group.
- **Exact drill-down:** `ReviewQuery` / `GET /api/v1/reviews` / MCP `list_review_items` accept `role`, `target_type`, `target` (exact), `domain` (bucket or exact domain target; REST repeatable/comma list, MCP `domain` + `domains[]`, AND), `trigger_reason` (REST repeatable/comma list, MCP `trigger_reason` + `trigger_reasons[]`, AND), `l4_proto` (`*string`, exact match with no aliases: nil = any, `""` = blank protocol, `"none"` = the literal stored protocol `none`; MCP distinguishes an omitted `l4_proto` from `"l4_proto": ""`), `dst_port` (`*int`: `0` ≠ unset), `ids_sid` (`*int`: `0` = unattributed ids_alert reviews) and `search`. The `(other)` domain bucket's SQL prefilter keeps domain targets as candidates (e.g. a stored `.`), so it drills down like every other bucket. A group's `filter` plus the same base filters selects exactly that group's reviews (counts and ids). `domain`, `ids_sid` and `search` are evaluated in Go after an SQL superset prefilter; both stores then stream candidates in order and apply `offset` / `limit` / keyset cursors after matching, so pages and `CountReviewItems` stay exact. `GET /api/v1/reviews` also accepts status aliases and `all`, validates strictly (unknown statuses; malformed or out-of-range `min_risk` 0–100, `limit` 1–200, `offset` ≥ 0, `dst_port`, `ids_sid` → 400 before any query) and `with_total=1` (adds `total_count`).
- **REST (`read`, network-scoped):** `GET /api/v1/reviews/summary` (the `summarize_reviews` aggregate: `network_id` required when the token spans several networks; `status`, `host_id`, `top_n` 1–100) and `GET /api/v1/reviews/groups`. Both reject unknown query parameters, unknown enums and malformed integers with 400. They are literal ServeMux patterns, so they take precedence over `GET /api/v1/reviews/{id}`, which keeps working.
- **MCP `group_reviews` (`read`, network-scoped):** same arguments and result as the REST endpoint; unknown arguments, explicit `null` values (including a top-level `"arguments": null`, for `list_review_items` too), enums and out-of-range values (including `limit: 0`) are `-32602`; `label`, `subtitle` and `sample_targets` are bounded to 256 characters (`key` and `filter` are never shortened); the group page is trimmed to the 64 KiB envelope budget measured with the real request id (`truncated: true`, `next_offset`), and when even one group cannot fit the tool returns an actionable `-32602` instead of a non-advancing page. `list_review_items` applies the same strict decoding (unknown / `null` arguments, `limit: 0` → `-32602`), accepts `status: all` like `group_reviews`, and reports an exact `has_more` (a full page peeks one matching row ahead), so a terminal page carries no `next_cursor`.
- **Console:** the Review Inbox has *Group by* (None, Host, Role, Target, Domain (eTLD+1), Proto / Port, Trigger Reason, IDS SID, Host × Port, Host × SID) and group *Sort* (Count, Max Risk, Occurrences, Recent) selectors. Grouped rows show label, subtitle, review / hit / host counts, a max-risk meter, recency and sample targets, with **Expand** (lazy inline fetch of the group's reviews, aborted with the view; rows open the Review Detail drawer), **Filter** (flat view with the group's filter as removable drill-down chips; reasons and domains are intersected with the active filters, never replaced; `l4_proto` travels exactly: a blank protocol as present-but-empty `l4_proto=` in both the route and the API query, `none` / `udp` as themselves, and an unset protocol omits the key) and **Dismiss group…** (loads the group's active review ids up to the 200-id bulk limit with an explicit count/cap note, then the existing `dry_run=true` preview, reason, protected-host acknowledgement and 428 confirmation). *Dismiss matching filter…* is disabled while drill-down-only filters, multi-reason intersections or a text search are active, so it can never broaden a dismissal. The flat list sends `status` (incl. `open` / `all`) and `search` to the server instead of re-filtering a partial page; switching the top network selector drops any drill-down-pinned `network_id`; the grouped pager's *Next* follows `has_more`. Inventory has a **Group by Role** toggle rendering collapsible role sections (`server`, `infra`, `container`, `workstation`, `mobile`, `iot`, `vpn_client`, `unknown`) with per-role counts and pending badges; the hosts fetch is scoped to the selected network, and a capped (200-host) list is disclosed as "showing first 200" with `N+` counts instead of presenting partial counts as totals.

**Release gate evidence:** `internal/review_groups_gate_test.go` (`TestReviewGroupsGate`, SQLite + PostgreSQL): all nine dimensions × eight filter/status/scope variants against an independent oracle, drill-down equality for every bucket through REST and MCP, sorts / tie-breakers / paging, nested drill-down, REST 400 and MCP `-32602` validation, network scoping, `/reviews/summary`, route precedence, and 64 KiB trimming. `TestReviewGroupsFollowupGate` (SQLite + PostgreSQL) covers the review follow-ups: reason/domain intersection drill-downs with exact ids, blank-protocol vs UDP port 0 ingested through `ProcessBatch`, the 17,000-character target (bounded display, full filter) and an oversized single group (`-32602`), strict REST/MCP validation and `status=all` parity, the `(other)` bucket, and exact `has_more` walks. `web/src/test/reviews.test.tsx` and `web/src/lib/review.test.ts` (Vitest) cover the grouped Inbox query contract, drill-down filters and Dismiss group… dry-run.

### 8.12 Host Delete (`delete_host`; no migration)

- **Operation** (`mode_admin`, network-scoped, `Idempotency-Key`, `state_version` CAS, immutable `policy_audit_log`): REST `DELETE /api/v1/hosts/{network_id}/{host_id}` with an optional JSON body `{expected_updated_at, expected_state_version, reason, confirmation_token}` (strict: an empty or whitespace-only body means `{}`; a top-level `null`, array or scalar, unknown fields and trailing data → 400. Every REST write body follows the same one-JSON-object rule), MCP tool `delete_host` (`network_id`, `host_id`, `expected_updated_at`, `expected_state_version`, `reason`, `confirmation_token`; unknown / `null` arguments → `-32602`), and `preview_policy_diff` / `POST /api/v1/policies/preview` with `operation: delete_host` + `delete: {host_id, expected_updated_at, expected_state_version}`.
- **Always two-step:** deletion is irreversible, so it **always** requires confirmation, protected or not: the first call returns `428` / `-32010` with `delete_impact` and a confirmation token (the MCP message reads `confirmation required for destructive, irreversible delete_host … delete_impact=open_bindings:N,total_bindings:N,…`). The preview returns the same token in a normal result.
- **Impact counts** (`delete_impact` in the preview / 428 data, and the audit `old_value`): `open_bindings`, `total_bindings`, `mac_aliases`, `cidr_bindings`, `baselines`, `open_reviews`, `total_reviews`, `flows`, `dns_observations`, `external_signals`, `merge_tombstones`, `active_policy_rules`, `active_signal_suppressions`, `active_flow_exemptions`.
- **Guards:** unknown host → `404`; `expected_updated_at` mismatch → `409 stale_host`; `expected_state_version` mismatch → `409 state_conflict`; any **active** host-scoped policy rule, signal suppression or flow exemption → `409 host_in_use` / MCP `-32009` (revoke them first; expired or revoked ones do not block). Deletion never silently changes an egress decision.
- **Effect (one transaction):** deletes the host row plus everything it owns — address bindings (open and closed), MAC aliases, CIDR bindings, egress baselines, review items and their agent assessments, flow summaries, DNS observations, external signals and merge tombstones naming it as source or target. The result (`delete`) reports per-table deleted counts. Removing the host changes the signed policy content, so `state_version` is bumped and a new signed revision is published. The audit row stores `old_value = {host, impact, deleted}` and `new_value = null`.
- **After delete:** a later observation of the same MAC creates a fresh `mac-<hex>` host (the correlator re-checks a seeded MAC → host mapping against the DB); flows buffered in the DNS-grace window for the deleted host are dropped, not resurrected. A host still listed in `static_hosts` is re-seeded on the next server start (§8.5), so remove it from YAML first.
- **Console:** *Delete host…* (danger button, `mode_admin` only) on every host drawer: it refreshes the host, runs the preview, shows the impact table and enables *Delete host permanently* only after the host id is typed; `409 host_in_use` / stale conflicts are shown with a hint.

**Release gate evidence:** `internal/ether_delete_gate_test.go` (`TestEtherDeleteGate`, SQLite + PostgreSQL): real `Follower` → `ProcessBatch` attribution for every record type and direction (IPv4 + IPv6), backward extension, the CIDR pool guard, and the full `delete_host` contract (RBAC, 404/400, `host_in_use` for each reference type on REST / preview / MCP, CAS conflicts, exact impact, preview-token + idempotent replay, zero owned rows left, SQLite `foreign_key_check`, audit + revision, MCP strict args / `-32010` / foreign-principal token rejection, MAC re-ingest after deleting a static host, no resurrection from the DNS-grace buffer). `internal/adapters/suricata/ether_test.go` covers extraction, filters, staged dedup, TTL, atomic budgeting and cache bounds; `web/src/test/hostDrawer.test.tsx` (Vitest) covers the console delete flow.

## 9. Phased Implementation Plan & Release Gates

| Phase | Deliverable Slice | Mandatory Release Gate Before Promotion |
|---|---|---|
| **Phase 1 — Passive Observability MVP *(Start Now)*** | Repo scaffold; dual SQLite + PostgreSQL stores & migrations; versioned wire envelopes; Suricata EVE adapter + durable spool + replay-safe ingest; `dnstap` & CrowdSec LAPI read-only state sync (incremental PRs); segment-aware host bindings & multi-valued DNS correlation; deterministic anomaly engine (`raw_ip`, `no_sni`, `first_seen`, `ids_alert`, `ti_hit`); **transactional SMTP/Webhook alerts**; minimal read-only Web UI & scoped `read` MCP server. | **Passive MVP Gate:** Both SQLite & PostgreSQL produce identical review/alert counts under replay, lost ACK, concurrent ingest, log rotation, delayed DNS, overlapping sensor IDs, and IPv6 lease handoff; flood tests prove bounded growth & visible capture drops; cross-network token isolation verified. |
| **Phase 2 — Enrichment, Approval Workflows & LLM Triage** | SSRF-hardened RDAP/ASN/TI enricher; beacon/long-tunnel detector; transactional policy writes + `policy_audit_log` + Ed25519 signed `policy_revisions` + expiry reaper; full Web UI inbox; recommendation-only OpenAI-compatible LLM triage; `triage` & `grant_temp` MCP tools; optional CrowdSec JSONL export (loop-proofed). | **Policy Write Gate:** Concurrent grants cannot defeat denies or reuse confirmations; changed evidence invalidates stale assessments; matched rules or TI-only hits emit zero spurious policy revisions; outbox recovery reproduces exact committed digest. *(Approvals are explicitly labeled "desired only" until Phase 3.)* |
| **Phase 3 — Active Data-Plane Enforcement** | Unprivileged dual-stack `TPROXY` L7 TLS-SNI proxy (with `validate_original_dst` default, `OUTPUT` mandatory-deny parity, `proxy_connection_id` linkage, and parser fuzzing); optional HTTP/1.x origin-form proxy; Linux `exitward-nft-helper` (fixed template, Unix IPC peer-cred, independent signature verification, two-phase generation staging, strict UDP/443 deny); optional Suricata dataset & RPZ exporters (unconditional global denies only). | **Active Enforcement & External Action Gates:** Linux netns dual-stack counters prove zero unauthorized upstream dial during cold boot, proxy crash, missing route, flowtable exclusion, mark conflict, denied destination (even on allowed SNI!), TTL expiry, and generation switch; LAPI delta repair, overlapping decision retention, non-amplifying exports, and strict UDP/443 denial all verified. |

### 9.1 Phase 2 Implementation Checklist (v0.2.0)

Status of the Phase 2 slice. Every approval/grant produces **desired policy only**; the console, REST and MCP label it *"Desired policy (enforcement activates in Phase 3)"*.

**Noise reduction (carried into Phase 2)**
- [x] `observe` hosts baseline new destinations silently; `first_seen` only when `triage.review_first_seen_in_observe: true`. `raw_ip`, `no_sni`, `ids_alert`, `beacon_suspected`, and `cardinality_overflow` stay active in `observe`.
- [x] DNS observations alone never raise `first_seen`; the follow-up TLS/QUIC/flow sighting does.
- [x] Empty-SNI TLS/QUIC flows are attributed via recent DNS answers, then via the flow's previously matched domain, before `no_sni`. `triage.suppress_quic_no_sni` (Go default `false`, example `true`) baselines unresolved QUIC.
- [x] `exempt_flows[].src_port_ranges` / `dst_port_ranges` (validated inclusive `"lo-hi"`); `ipv6-icmp` / `icmp6` normalize to `icmpv6`.
- [x] Neighbor startup dump is backdated by 10 minutes (`InitialDump`); single-RST rejected TCP (`bytes_in<=80`, `bytes_out<=320`, `duration==0`) is suppressed with `suppress_zero_reply_raw_ip`.

**Policy write path (§8.1)**
- [x] One transaction per mutation: network row lock + `state_version` CAS, scoped idempotency ledger (replay returns the cached result; a digest mismatch returns `409`), authorization, before/after effective-access impact incl. indirect role/global/mode effects, review `version` + `evidence_digest` CAS, append-only `policy_audit_log`.
- [x] `grant_temp`: host-scoped exact domain, explicit `tcp`/`udp` + port, `ttl <= policy.max_temp_ttl_sec`, aggregate renewal cap, forbidden on protected hosts, rejected if any deny matches.
- [x] Protected-host two-step confirmation: HMAC token bound to principal, operation digest, affected protected hosts, `state_version`, expiry, and a single-use nonce consumed at commit.
- [x] Ed25519-signed `policy_revisions` (`exitward.policy.v1`, `enforcement: desired_only`) written only when effective content changes, plus `policy_outbox`; the relay re-verifies digest + signature before marking an entry published.
- [x] Expiry reaper: marks elapsed temporary rules expired and publishes a revision only when effective content changed; idle ticks emit nothing.
- [x] Signing key from `policy.signing_key_env`, `policy.signing_key_path`, or auto-generated `policy_signing_ed25519.pem` (`0600`) in the data directory.
- [x] Dual signatures: every revision and agent bundle is also signed with ML-DSA-65 (`policy_signing_mldsa65.pem`, same loading rules); verifiers pin several keys per algorithm and choose `signature_mode: ed25519 | ed25519+mldsa65`. See [POLICY_SIGNING.md](POLICY_SIGNING.md).

**Enrichment, detection, triage, export**
- [x] SSRF-hardened RDAP enricher (`enrichment.enabled: false` by default): https only, dial-time address guard (loopback/private/link-local/CGNAT/ULA/documentation/NAT64), no ambient proxy, ≤3 https redirects, byte cap, timeouts, bounded worker pool + queue, single-flight, negative cache, forced-refresh cooldown. Domain age below `nrd_days` raises `newly_registered_domain`.
- [x] IP RDAP org / origin-ASN enrichment for public `raw_ip` targets (IANA `ipv4.json` / `ipv6.json` bootstrap or `rdap_ip_base_url`), reusing the same SSRF-hardened client, byte cap, redirect limit, single-flight, positive/negative cache and forced-refresh cooldown; non-public addresses are refused before any I/O. `raw_ip`, `ids_alert` and `beacon_suspected` reviews on IP targets are queued automatically, and the ASN/org/TI summary is attached to review evidence.
- [x] Optional read-only threat-intel indicator files (`enrichment.ti_feeds`: domains with strict label-boundary suffix matching, IPs, CIDRs; `#` comments; per-file size cap with `limit+1` check; stat-polled reload keeping the last good contents). Matches populate `ti_matches_json` and raise `ti_hit` (risk ≥ 90) without touching policy.
- [x] Observe-mode NRD: every new (non-DNS-only, non-exempt) domain baseline is queued for an RDAP age check after the ingest batch commits, so `newly_registered_domain` surfaces even when `first_seen` reviews are suppressed. NRD/`ti_hit` evidence is host-scoped (`host_id` is part of the evidence digest).
- [x] Cached enrichment (`asn`, `org`, `domain_age_days`, `registrar`, `ti_matches`) is passed to the LLM triage worker as a bounded, allowlisted `enrichment` object and shown as badges in the console review drawer.
- [x] Beacon / long-tunnel scoring (Welford inter-arrival statistics per baseline) raises `beacon_suspected`. *(#28)* Dismissal cooldown: once an operator dismisses a review carrying `beacon_suspected` for the exact `(host, target_type, target, l4_proto, dst_port)` key, flows that started at or before its `resolved_at` (periodic samples or long tunnels) never re-raise it, and the inter-arrival accumulator restarts with the first later flow, so a re-raise needs `min_samples` fresh post-dismissal intervals (or a long tunnel that started after the dismissal). Use a `dst_cidrs` flow exemption to silence a known-benign beacon permanently.
- [x] Recommendation-only LLM triage worker: durable aggregate daily budget, field allowlist, assessments bound to the evidence digest they saw (stale results dropped). Never resolves reviews or writes policy.
- [x] Optional CrowdSec JSONL export (`export.crowdsec.enabled: false`): deterministic `event_id`, `provenance: exitward`; IDS/TI-derived reasons are never re-exported, and signals with exitward provenance are never ingested back.

**Interfaces**
- [x] REST: `POST /api/v1/policies/preview`, `POST /api/v1/policies`, `DELETE /api/v1/policies/{id}`, `POST /api/v1/reviews/{id}/resolve`, `POST /api/v1/reviews/{id}/triage`, `POST /api/v1/hosts/{network_id}/{host_id}/mode`, `GET /api/v1/revisions/latest`, `GET /api/v1/whoami`.
- [x] MCP write tools, shown only to tokens with the matching capability and re-checked on every call: `preview_policy_diff`, `trigger_enrichment`, `grant_temporary_allow`, `resolve_review_item`, `upsert_policy_rule`, `revoke_policy_rule`, `set_host_mode`, `merge_host`, `update_host`.
- [x] Web console: Approve / Grant Temp (TTL) / Deny / Dismiss / Trigger Enrichment / Add Triage Note, protected-host confirmation dialog, enrichment and assessment display, revoke on active rules, host posture control, and a Signed Policy Revision badge.

**Release gate evidence:** `internal/phase2_gate_test.go` runs on SQLite, and on PostgreSQL when `EXITWARD_TEST_PG_DSN` is set. It covers concurrent grants against denies, single-use confirmation, `state_version` invalidation, idempotency replay/`409`, stale `evidence_digest` resolution and assessment rejection, Ed25519 revision verification and tamper detection, reaper expiry with zero-revision idle ticks, SSRF blocking and timeouts, the four noise fixes, and MCP capability gating.

### 9.2 Inventory Aggregation (MAC hosts, `cidr_map`, DHCP leases, merge & GC)

**Attribution precedence** for a source address in a network (flows, DNS and external signals alike): (1) an authoritative exact active `host_address_bindings` row (static `ips`, a named host, or an observed `mac-*` binding); (2) the most-specific `static_hosts[].cidrs` prefix (`cidr_map`), matched in memory from compiled prefixes sorted longest-first — no per-IP hosts or binding rows are written for pool addresses; (3) a provisional per-IP `unknown-<ip>` binding (a stale provisional binding never outranks a `cidr_map` owner); (4) otherwise a new `unknown-<ip>` host.

**Binding provenance** is enforced inside the per-address lock before any mutation: an incoming binding may only close/displace another host's open binding of equal or lower rank — `static_inventory` source (3) > named host: config `static_hosts` entry, or a protected / posture-locked / operator-claimed observed host (2) > auto `mac-*` (1) > provisional `unknown-*` (0). A refused binding fails with `ErrBindingPrecedence` (an `ErrOverlapBinding`) and changes nothing, so an unconfigured device that claims a static host's address can never take it over. A claimed `mac-*` host's address is released only by its own lease withdrawal / merge, not by another auto `mac-*` host.

- [x] **MAC aggregation:** a `host_binding` whose MAC is not mapped by `static_hosts[].mac` / `macs` creates (insert-if-absent) a stable `mac-<12 hex>` host (`role: unknown`, `mode: observe`, `suggest_only`), so IPv4, SLAAC and rotating privacy IPv6 addresses of one device share one host. Only 48-bit unicast, non-zero MACs aggregate; addresses inside a `cidr_map` pool never fan out into `mac-*` hosts.
- [x] **Cold-start handoff:** MAC bindings set `SupersedeProvisional`. Inside the binding transaction, provisional `unknown-*` bindings for the same address that start at/after the new `valid_from` (e.g. a packet processed before a backdated neighbor dump, or at the same instant) are deleted; closed ones straddling it are truncated; older active ones are closed at `valid_from` (half-open `[valid_from, valid_to)` intervals never overlap). The provisional host keeps its cold-start evidence until it is merged or garbage-collected.
- [x] **DHCP lease hostnames:** `internal/adapters/leases` (pure Go, no `os/exec`) stat-polls a `dnsmasq` lease file (IPv4 lines and IPv6 lines with MACs recovered from DUID-LLT/DUID-LL) or a Kea DHCPv4 memfile CSV (journal semantics; `state != 0` / `valid_lifetime 0` release), skips expired leases, filters `local_cidrs`, deduplicates `(ip, mac, hostname)` and emits `host_binding` events with a sanitized `hostname`. Files above 32 MiB are rejected (never truncated); Kea rows with malformed or negative `expire` / `valid_lifetime` / `state` are skipped; conflicting dnsmasq rows for one IP keep the latest expiry; pending events are coalesced per IP in a bounded queue (overflow defers and forces a re-parse); the file is re-parsed when a lease expires in place; a lease that disappears (expired / released) emits a `withdrawn` `host_binding` that closes only the lease owner's open binding (resolved via static MAC map, merge alias, or `mac-*` id) and never creates hosts (≤ 64 chars of `[A-Za-z0-9._-]`; `*` ignored). **Upgrade order:** upgrade every server replica before enabling `leases` on any agent — older servers do not understand `hostname` / `withdrawn` and quarantine the whole batch — and before using claims/merges, since pre-inventory server writers overwrite claimed `unknown-*` profiles on conflict. Agent config: `leases.enabled` (default `false`), `format: auto|dnsmasq|kea`, `path`, `poll_interval_sec` (default 30); health reports adapter `dhcp_leases`. The server applies a hostname to `mac-*` hosts only while `name_source` is `auto`/`dhcp` and `mode_locked = 0` — config (`static_hosts`) and operator names are never overwritten.
- [x] **Merge / claim:** `POST /api/v1/hosts/{network_id}/{host_id}/merge` (`{"target_host_id": ...}`), `POST /api/v1/hosts/{network_id}/{host_id}/profile` (`display_name`, `role`, `notes`), MCP `merge_host` / `update_host`, and the console *Inventory* actions on `unknown-*` / `mac-*` hosts. Both run through the policy service (requires `mode_admin` scoped to the network; idempotency key, `state_version` CAS, protected-host confirmation, signed revision when effective content changes, immutable `policy_audit_log` entry `merge_host` / `update_host`). Merge sources must be non-protected `unknown-*` / `mac-*` hosts. Because host-scoped rules move with the source, the merge additionally requires the capability each moved rule kind needs on the target (`policy_admin` for permanent allow/deny, `policy_admin`+`override_deny` for `override_allow`, `grant_temp` or `policy_admin` for temporary grants, which are re-checked against the target's mandatory denies and renewal cap and stay refused on a protected target); a protected target **always** requires two-step confirmation, and the preview / result / console dialog disclose `moved_rules`. Profile updates accept `expected_updated_at` as an optimistic precondition (409 `stale_host` on mismatch); `GET /api/v1/hosts/{network_id}/{host_id}` returns the exact record. One transaction locks both host rows, records a `host_merges` tombstone (source → target; chains are re-pointed) and `host_mac_aliases` for the source's MACs (so a re-observed merged device binds to the target instead of resurrecting a `mac-*` host), reassigns bindings, aggregates colliding `egress_baselines` (sum counters, min `first_seen`, max `last_seen` / duration / beacon score, union `signal_sources`), folds colliding active `review_items` into the target's active review (sum occurrences, max risk, union reasons, merged evidence, recomputed target-bound `evidence_digest`, bump `version`) and re-binds every other moved active review (new digest including the target host, bump `version`) so approvals prepared against the pre-merge review are refused as stale, closes the source duplicate as `suppressed`/`merged` so the active-review partial unique index always holds, moves flows / DNS / signals / host-scoped rules (temporary grants may never move onto a protected target), and deletes the source host. Evidence writers (bindings, flows, DNS, signals, baselines, reviews, beacon stats) resolve their host through `host_merges` inside their own transaction (PostgreSQL additionally `FOR KEY SHARE`-locks the host row, serializing against the merge's `FOR UPDATE`), and delayed-DNS reconciliation re-resolves the buffered flow owner, so late writes land on the surviving host. PostgreSQL retries policy transactions on deadlock / serialization failure.
- [x] **Orphan GC:** `PruneRetention` deletes `unknown-*` hosts not updated for `max(flow_days, 7)` days that are not protected, posture-locked or operator-claimed, hold no active binding and are referenced by no baseline, flow, review, external signal, DNS observation, or host-scoped policy rule (history included); closed bindings cascade. The scan is bounded: pages of 500 candidates oldest-first (`updated_at, network_id, id` cursor, resumed across runs), at most 4 pages / 2 s per run. On PostgreSQL each page locks its candidates `FOR UPDATE SKIP LOCKED` (hosts key-shared by in-flight evidence writers or locked by a merge are skipped) and re-verifies every reference check in the `DELETE`. Reported as `orphan_hosts_deleted`.

**Release gate evidence:** `internal/inventory_gate_test.go` (SQLite + PostgreSQL) and `internal/adapters/leases/leases_test.go`.

## Phase 3A: signed agent policy and allowlist bootstrap

`GET /api/v1/agent/policy` authenticates an agent bearer token and returns an
`exitward.agent_policy.v1` Ed25519 envelope scoped to that agent and network.
The signed content includes hosts, active address and CIDR bindings, active
rules, and an explicit mandatory-deny projection. `policy_revision_sha256`
identifies the immutable policy revision, while `content_sha256` covers the
live agent bundle. This distinction allows newly observed `mac-*` hosts to
appear between policy revisions without false equivocation. The server serves
conditional ETags and renews the signature before half its validity elapses.
The public key is exposed as `public_key_b64` by the latest-revision REST
endpoint and MCP `get_latest_revision` tool.

An opt-in agent `PolicySyncer` pins that key, verifies the envelope, rejects
revision/state/timestamp rollback and equivocation, and atomically persists a
0600 cache. It reports the current revision, bundle digest, validity and sync
status in agent health. The bundle is desired policy only; data-plane
enforcement is not enabled by Phase 3A.

The agent also keeps a signed high-water copy at `<cache_path>.hwm`. If both
the cache and this copy are corrupted, policy sync fails closed. To reset it,
stop the agent, delete both `<cache_path>` and `<cache_path>.hwm`, then restart
the agent so it can fetch and verify a fresh bundle.

`bootstrap_host_allowlist` and the host detail Bootstrap Allowlist dialog
preview eligible observed baselines, apply deterministic safety filters, and
create selected host allow rules in one audited transaction and signed
revision. Protected hosts and raw IP inclusion require two-step confirmation.
The correlator evaluates active policy in dry-run mode once per ingest batch:
explicit denies raise `policy_denied` reviews in every host mode, while warn
and enforce-whitelist hosts raise `unapproved_egress` for destinations that a
strict allowlist would block. This evaluation never blocks traffic.

## Phase 3B: `exitward-nft-helper` L3/L4 enforcement and two-phase staging

`cmd/exitward-nft-helper` (package `internal/nfthelper`) is the privileged
enforcer. Its only dependencies are the Go standard library, `yaml.v3` for its
config and the shared `internal/protocol` verifier. It owns only
`table inet exitward`. Every rendered script is one atomic `nft -f -`
transaction:

```nft
table inet exitward
delete table inet exitward
table inet exitward { ... }
```

The helper never emits `flush ruleset` and never names any other table. `nft`
is executed directly (`exec.CommandContext(ctx, nft_path, "-f", "-")`, with
`-c` for checks), never through a shell, with an empty environment.

**Control socket.** It serves HTTP over a Unix socket with stdlib `net/http`
and a 16 MiB body cap. Peers are authenticated at `accept()` with
`SO_PEERCRED`. Every configured `allowed_uid` / `allowed_gid` constraint must
match; otherwise the connection is closed before any request byte is read.
Non-Linux builds reject every peer. A `socket_mode` that grants world access
is refused.

| Endpoint | Behaviour |
|---|---|
| `GET /v1/status` | `applied_revision`, `applied_state_version`, `ruleset_sha256`, `bundle_sha256`, `mode` (`bootstrap` / `active` / `dry_run`), `last_error` |
| `POST /v1/stage` | Body is the raw signed `AgentPolicyEnvelope`. The helper verifies it with its own pinned key. This covers the signature, canonical JSON, the content and mandatory-deny projections, expiry and clock skew. It also checks `network_id` and runs rollback and equivocation checks against its own high-water mark. It then renders the ruleset and runs `nft -c -f -` (skipped in `dry_run`). It returns `stage_id` and `ruleset_sha256`. Nothing is applied. |
| `POST /v1/commit` | Accepts `{stage_id, ruleset_sha256}`. Both must exactly match the single live stage, which is valid for 60 s. The helper re-verifies the stage, persists the signed envelope to `hwm_path` (0600, atomic, fsynced), then applies the exact staged bytes. |

**Rendering** is deterministic: inputs are sorted and deduplicated, so equal
`(config, bundle, now)` gives byte-identical output and the same
`ruleset_sha256`. Every IP and CIDR is parsed with `net/netip`; zones and
IPv4-mapped forms are rejected. Ports must be in `0..65535`. Protocols must be
in `{any, tcp, udp, icmp, icmpv6}`. Interfaces must match
`^[A-Za-z0-9_.:-]{1,15}$`. Host IDs and roles are regex-checked and never
appear in the script. Any violation rejects the whole bundle.

Hosts in `enforce_whitelist` mode populate `enforced_v4/v6`. `ip_cidr`
mandatory denies populate `deny_*`. `allow` rules populate `allow_*` and
`override_allow` rules populate `override_*`. Each tuple kind has three
precision levels: `src . dst`, `src . dst . l4proto`, and
`src . dst . l4proto . dport`. All are interval sets. Allow and override sets
add the `timeout` flag. A temporary grant becomes an element with
`timeout <ceil(expires_at-now)>s`, so it lapses in the kernel even if both
daemons die. Already-expired grants are skipped. Denies carry no timeout and
persist until the next signed bundle. Domain rules are not rendered; the
transparent proxy enforces them.

The forward chain runs at `hook forward priority filter - 5; policy accept`,
in this order:

1. Reply-direction and `related` packets are accepted. There is no blanket
   `established` bypass: original-direction packets of an existing flow are
   re-evaluated on every packet, so a revoked allow or a new deny cuts flows
   immediately.
2. Unknown addresses inside `strict_bootstrap_cidrs` (not bound to any host)
   may reach only local destinations and gateway DNS.
3. Enforced hosts: UDP 443 (QUIC) is rejected, TCP/UDP 853 (DoT/DoQ) is
   rejected, and TCP/UDP 53 to anything other than `gateway_ips` is rejected.
4. `override_allow` tuples are accepted.
5. Mandatory denies are dropped.
6. Enforced hosts: gateway DNS, local east-west traffic not leaving a
   `wan_interfaces` link, and explicit allows are accepted. Everything else is
   rejected (TCP reset or ICMPX admin-prohibited).

Observe and warn hosts are untouched. With
`enforce_mandatory_denies_all_modes: true`, mandatory denies apply to every
bound host, but the whitelist default-deny still applies only to enforced
hosts.

**Proxy (optional, off by default).** A `prerouting` (mangle) chain intercepts
enforced TCP 443 (and TCP 80 with `enable_http80`) with TPROXY to
`127.0.0.1` / `[::1]:tproxy_port`. It first returns for local, gateway,
override, deny and explicit-allow destinations, so denied flows reach the
forward drop and are never intercepted. Marks are always written as
`meta mark set meta mark & ~mask | value`. Config validation requires
`mask != 0`, `value != 0` and `(value & ~mask) == 0`. An `input` rule drops
unmarked direct connections to the proxy port. An `output` chain restricts
connections that `meta skuid <proxy_uid>` originates: it first accepts
`ct direction reply` packets from that uid, then gateway DNS and any
`allowed_control_endpoints`, and rejects destinations in `proxy_deny_*`. The
reply accept has to come first. Replies on connections that someone else
opened to the agent carry the proxy uid and a LAN destination. That covers
SYN-ACKs and data from the agent's own listeners (for example the dnstap TCP
input) and TPROXY replies to intercepted clients, which are sourced from the
original destination. Without the accept, `proxy_deny_*` (which contains
`local_cidrs`) rejects them. Conntrack runs at priority -200, so the
direction is known at this hook. Flows the agent itself opens are in the
original direction and still hit the reject. The rejected set (`proxy_deny_*`)
is the union of the mandatory-deny destinations and `local_cidrs`. This deliberately over-blocks for role- and host-scoped denies;
the proxy still re-evaluates each dial precisely. The operator provisions
policy routing for the mark (`ip rule fwmark value/mask lookup <t>` plus a
`local` default route in that table). Operators must also keep flows from
enforced sources out of any `nf_flowtable` `flow add` rule in other tables,
because flowtable hits bypass the forward hook. For example, guard
the `flow add` rule with `ip saddr != @<enforced set>`.

**Cold start and expiry.** Before the socket opens, the helper verifies the
signed envelope in `hwm_path` at its own `issued_at`. If that bundle is still
valid, the helper re-renders and re-applies it. Otherwise it loads the strict
bootstrap guard: sources in `strict_bootstrap_cidrs` may reach only
`local_cidrs` and gateway DNS, and everything else is dropped. If strict CIDRs
are configured and this load fails, the process exits non-zero. A ticker
reverts to the bootstrap guard once the applied bundle's `valid_until`
passes. A corrupt or unverifiable `hwm_path` (or dual-signed floor
`hwm_path.mldsa65`) refuses all stages until manual reset, and the helper
status reports `blocked: true` with `blocked_reason` naming the file and the
recovery (see `docs/POLICY_SIGNING.md`, "Recovering from a blocked high-water
mark"). A bad `hwm_path` keeps the bootstrap guard; a bad floor file keeps the
policy restored from `hwm_path` enforced. `dry_run` renders, verifies and records digests and the high-water
mark without invoking `nft`.

**Agent side.** The optional `enforcement` block (`enabled: false`,
`helper_socket`, `timeout_sec`) requires `policy_sync`. Once per sync interval
the agent compares the helper's `bundle_sha256` with the exact signed envelope
it last verified. If they differ, or the helper is in `bootstrap` mode, the
agent relays the envelope byte-for-byte via stage then commit. It reports
adapter `nft_helper` (`ok` / `degraded` / `error`), `installed_revision` (the
helper's applied revision) and `acked_revision` (the last acknowledged
commit) in `AgentHealth`. A compromised agent cannot roll the helper back: the
helper's own high-water mark rejects it.

**Residual notes.** The kernel `pipapo` backend accepted overlapping
multi-field intervals in our validation. On kernels that reject a given
overlap, `nft -c` fails at stage time and the previous ruleset stays in
place, which fails safe. The architecture text above originally listed
`apply` / `reconcile` verbs; Phase 3B implements them as `stage` / `commit` /
`status`.

## Phase 3C: unprivileged dual-stack TPROXY TLS-SNI proxy

Package `internal/proxy` implements the transparent TLS-SNI proxy. It runs
inside `exitward-agent` when the optional `proxy` block is enabled
(`enabled: false` by default, requires `policy_sync`). It never terminates
TLS and uses only the Go standard library plus existing module dependencies.

**Listener.** On Linux, `ListenTransparent` sets `SO_REUSEADDR` plus
`IP_TRANSPARENT`/`IP_FREEBIND` (IPv4) or `IPV6_TRANSPARENT`/`IPV6_FREEBIND`
(IPv6) on `listen_v4` / `listen_v6` (default `127.0.0.1:15001` and
`[::1]:15001`, matching the helper's `proxy.tproxy_port`). The client source
is `RemoteAddr()` and the original destination is `LocalAddr()`, which TPROXY
populates. Setting `IP_TRANSPARENT` needs `CAP_NET_RAW` or `CAP_NET_ADMIN` as
an ambient capability; root is not required. Pre-opened socket FD passing is
not implemented yet. `ListenDirect` plus an injected `OrigDst` function runs
the same path without TPROXY, which the end-to-end tests use on macOS and
Linux.

**ClientHello.** `ReadClientHello` reads exactly the handshake records that
carry the first ClientHello and nothing more. The read is bounded by a
deadline (`handshake_timeout_sec`), a 16 KiB handshake limit and 64 records,
and fragmented hellos are reassembled. The proxy replays the raw bytes
upstream unmodified. It rejects:

- non-TLS input, malformed or truncated records, and trailing bytes;
- duplicate extensions, or garbage inside `server_name`;
- a missing SNI or more than one SNI entry;
- non-LDH, over-long or trailing-dot names;
- IPv4, IPv6 or dotted-numeric literal SNI.

ECH (`0xfe0d`) is detected. With `ech_policy: allow_approved_outer_sni` (the
default) the outer SNI must pass normal policy. With `reject_ech` any ECH
hello is denied. `FuzzParseClientHello` checks that the slice parser and the
socket reader agree.

**DNS validation.** `DNSValidator` is a dedicated UDP DNS client with a TCP
retry on truncation. It does not use `net.LookupNetIP`. It queries the
configured `dns_resolvers` and handles responses as follows:

- It checks the ID, flags and question of every response.
- It walks at most 8 CNAME links, with cycle detection across responses.
- Each answer's TTL is clamped to the minimum TTL along its CNAME chain.
- Cached entries are bounded by remaining TTL (capped at 5 minutes) and by
  `dns_cache_max_entries`. Expired entries are evicted on access and never
  served.
- Zero-TTL answers are valid only for the lookup that fetched them and are
  never cached.

With `validate_original_dst` (the default), the original destination must be
in the live A answer set (IPv4) or AAAA answer set (IPv6). A cached answer
set that does not contain it is re-queried once from the wire, and there is
never a fallback to the unvalidated original destination. With
`redial_validated`, the proxy dials a validated literal. It keeps the
original destination if that address is a live answer; otherwise it uses the
first answer of the same family, then the other family.

**Pre-dial evaluation.** For every connection the proxy works on one
snapshot of the active verified bundle. The source must resolve to exactly
one host: an exact address binding wins, then the longest CIDR binding.
Ambiguous or unknown sources fail closed. A missing or expired policy also
fails closed. A whitelist-enforced SNI that no rule could allow is denied
before any DNS query. After validation the generation is re-checked, then
this precedence applies:

1. Mandatory denies on the SNI, on every CNAME name walked, and on the final
   pinned IP.
2. Prohibited destinations:
   - loopback, link-local, RFC 1918, CGNAT, ULA, unspecified and multicast
     addresses, plus broadcast and other reserved IPv4 ranges;
   - IPv4-mapped (`::ffff:0:0/96`) and IPv4-compatible addresses, and the
     NAT64, 6to4, Teredo and ORCHID ranges;
   - the agent's `local_cidrs` and the `prohibited_cidrs` setting.
3. `override_allow`.
4. `allow`. Host scope beats role scope, which beats global. Within a scope,
   an exact domain beats the longest suffix, which beats a CIDR. Temporary
   grants past `expires_at` are ignored.
5. Host mode default: `enforce_whitelist` denies; `observe` and `warn`
   allow.

Each permitted connection gets a fresh `net.Dialer` to the literal `IP:port`.
There is no `HTTP_PROXY` and no connection reuse, and dial and idle timeouts
are bounded. The splice propagates half-close (`CloseWrite`), applies an idle
timeout shared by both directions, and ends on context cancellation.

**Telemetry.** Every accepted or denied connection yields one
`ConnectionRecord` with these fields: `proxy_connection_id`, `client_src`,
`orig_dst`, `validated_sni`, `proxy_egress_dst`, `policy_revision`,
`verdict`, `deny_reason`, `dial_outcome`, `bytes_out`, `bytes_in` and
`duration_sec`. The agent maps each record onto **existing** wire kinds and
adds no new fields. This matters because servers re-hash decoded events, so
any unknown field would break `payload_sha256` on older servers. The mapping
is:

- an `l7_observation` (when an SNI was validated) and a `flow_summary`, both
  with `sensor_flow_id = proxy_connection_id`,
  `sensor_instance_id = <sensor>:tls-proxy` and `capture_point = tls-proxy`;
- an `external_signal` (`source: exitward_proxy`, scenario
  `exitward/tls_proxy/<verdict>`, metadata `provenance: exitward`) that
  carries the full linkage. The server stores Exitward-provenance signals as
  evidence and never raises them as reviews.

The queue is bounded (`max_queued_events`). Overflow drops whole records and
marks the adapter degraded.

**Coordinated generation switch.** `GenerationCoordinator` replaces the
Phase 3B reconcile loop when the proxy is enabled. In each interval:

1. Read the helper status.
2. If the proxy is not serving, stop: report `tls_proxy: error` and withhold
   the commit.
3. Stage the verified envelope on the helper if its bundle differs or it is
   in `bootstrap`.
4. Swap the proxy's active bundle. The proxy verifies the envelope with its
   own pinned key and refuses rollback or equivocation.
5. Commit the helper only when the staged `bundle_sha256`, the proxy's active
   digest and the verified envelope digest are identical.

A dead proxy or any digest mismatch leaves the helper on its previous
ruleset or its strict bootstrap guard. A missing listener also makes
intercepted connections fail at the TCP level, which is fail-closed. Without
`enforcement`, the coordinator only keeps the proxy on the current verified
envelope. `AgentHealth` reports adapter `tls_proxy` (`ok` / `degraded` /
`error`) next to `nft_helper`.

**Residual notes.**

- The proxy swaps its bundle a few milliseconds before the helper commits, so
  for that window the proxy evaluates the new generation while the old
  ruleset decides what is intercepted.
- In the proxy, `override_allow` never beats a mandatory deny, as §4.3
  requires. The correlator's dry-run `eval.Evaluate` and the helper's
  forward chain still check `override_allow` before denies. The proxy is
  therefore stricter for domain overrides that overlap a deny.
- The helper's `output` chain constrains `meta skuid <proxy_uid>`, which is
  the agent's UID. Connections the agent opens to destinations in
  `local_cidrs` are rejected by that chain unless they go to gateway DNS or
  a listed `proxy.allowed_control_endpoints` entry, which is how a
  LAN-hosted Exitward server is reached. Replies on inbound connections
  (`ct direction reply`) are always accepted, so the agent's LAN-facing
  listeners such as dnstap keep working. `dns_resolvers` should be the
  helper's `gateway_ips`.
- Keep the helper's `enable_http80: false` unless the Phase 3D HTTP/1.x proxy
  is enabled (`proxy.http_enabled` plus the helper's `http_tproxy_port`).
  Without a dedicated port, intercepted port-80 traffic reaches the TLS
  listener and is denied as `not_tls`.
- TI and CrowdSec outbound deny sets are not part of the signed bundle. The
  proxy enforces the bundle's mandatory denies and the prohibited ranges
  only.

## Phase 3D: active enforcement extensions

Phase 3D adds four opt-in features. Every one is disabled by default, adds no
DB migration and no wire field (older servers keep accepting batches), and
uses only the standard library plus existing module dependencies. No library
code starts subprocesses.

### HTTP/1.x origin-form proxy (`internal/proxy/http1.go`)

`proxy.http_enabled: true` starts a second `proxy.Server` with
`Protocol: http` on `http_listen_v4` / `http_listen_v6` (default
`127.0.0.1:15080` / `[::1]:15080`). The helper delivers intercepted TCP/80
there when `proxy.enable_http80: true` and `proxy.http_tproxy_port` names
that port; the helper also renders a direct-access guard for the port. Both
servers verify and activate every generation; the coordinator commits the
helper only when both enforce the same digest.

Every request head is read with bounded sizes (8 KiB request line, 8 KiB per
field, 100 fields, 32 KiB total, `handshake_timeout_sec` for the first
request and `idle_timeout_sec` between requests) and strictly parsed. The
parser accepts CRLF only and rejects the following:

- `CONNECT`, `Upgrade`, `Connection: upgrade` and `HTTP2-Settings` (WebSocket
  and h2c), and the HTTP/2 prior-knowledge preface `PRI * HTTP/2.0`;
- absolute-form, authority-form, asterisk-form and `//` targets, and
  fragments;
- a missing, empty, duplicate, comma-joined or conflicting `Host`; an IP
  literal `Host` (IPv4, bracketed IPv6, dotted numeric); userinfo; and
  non-LDH names;
- a `Host` port that is not the original destination port (`:80` is
  stripped as the default);
- `Transfer-Encoding` with `Content-Length`, more than one `Transfer-Encoding`
  or any coding other than `chunked`, `Transfer-Encoding` on HTTP/1.0,
  differing or signed `Content-Length` values, and `Connection` options that
  name framing fields;
- obsolete line folding, whitespace before `:`, bare CR/LF, NUL and other
  control characters.

The request is re-serialized canonically: request line, canonical `Host`,
end-to-end fields in order, regenerated framing (`Content-Length` or a
re-encoded chunked body with trailers dropped) and `Connection: close` where
needed. Hop-by-hop fields, `Connection`-listed fields, `Proxy-*` fields and
`Expect` are dropped. The proxy answers `Expect: 100-continue` itself.
Responses are read with Go's `net/http` response framing and re-written one
exchange at a time. A `101` from upstream aborts the connection.

**Keep-alive re-authorization.** Every request on a persistent connection
runs the full pre-dial pipeline that the TLS proxy uses (`Server.authorize`):

1. active, unexpired generation;
2. exactly one source host;
3. domain mandatory denies before DNS;
4. whitelist pre-check;
5. DNS validation (`validate_original_dst` or `redial_validated`);
6. generation re-check;
7. `Policy.Evaluate` on the pinned IP, including the prohibited ranges.

A revoked allow, an expired temporary grant or a switch to an unauthorized
`Host` gets `403 Forbidden`, and the connection is closed. The upstream
connection is reused only while the pinned egress is unchanged.

**Telemetry.** One `ConnectionRecord` is emitted per connection, with
`app_proto: http`, `http_hosts` and `requests`. It maps onto the existing
kinds under `capture_point: http-proxy` and sensor suffix `:http-proxy`:

- one `l7_observation` (`app_proto: http`, `http_host`) per distinct
  authorized `Host`;
- one `flow_summary`;
- an `exitward/http_proxy/<verdict>` external signal with
  `provenance: exitward`.

**Fuzzing.** `FuzzParseHTTP1Request` checks that accepted requests never
carry `CONNECT`, an IP-literal `Host` or a hop-by-hop or framing field. It
also checks that the canonical form is a fixed point: re-parsing gives the
same request and the same bytes.

### Active flow eviction (`internal/agent/evict.go`)

`enforcement.evict_on_policy_change: true` requires `enforcement.enabled`.
The `FlowEvictor` runs only after a reconcile in which the helper reports the
exact verified generation as `active`. Because it runs on every tick, grant
expiry is caught without a new bundle. Each run happens in the background,
and a run already in flight makes a new trigger a counted no-op. The
evictor verifies the envelope with its own pinned key and refuses rollbacks.

- **Proxy connections.** `Server.EvictDisallowed` re-evaluates every
  established TLS and HTTP connection with `Policy.Evaluate` on its
  validated names and pinned egress. It cancels the connections that are now
  denied, and the record carries `evict_reason`.
- **Conntrack tuples** (also need `conntrack.enabled` and `CAP_NET_ADMIN`).
  `conntrack.Config.Observer` feeds a bounded `FlowTable`
  (`evict_max_tracked_flows`) from egress NEW and DESTROY events. A tuple is
  evicted only on a transition from allowed to denied under
  `Policy.EvaluateL3`. That function applies a raw_ip mandatory deny on
  (dst, proto, port), then `override_allow` and `allow` `ip_cidr` rules, then
  the host mode default. The baseline is the generation that was in force
  when the flow was first seen, so a flow admitted by generation N and denied
  by N+1 is cut. A flow first seen while already denied is left alone.
  Tuples of unknown or ambiguous sources are never touched. TCP 443 (and 80
  with `http_enabled`) of `enforce_whitelist` hosts are left to the proxy.
  Deletes use `conntrack.Deleter.DeleteFlow` (`IPCTNL_MSG_CT_DELETE`), at
  most `evict_max_per_run` per run with a 1 s timeout each. `ENOENT` is
  counted as already gone, and other errors are retried at most 3 times.

`AgentHealth` reports adapter `flow_evictor`. Its `events_read` counts the
evicted flows and connections. Its `drops` counts delete errors and table
overflow.

### 5-tuple / time correlation (`internal/correlator/flowcorr.go`)

A flow source is one `(agent_id, sensor_instance_id, sensor_run_id)`. For
every `flow_summary`, the correlator looks up rows of the same network and
`(src_ip, src_port, dst_ip, dst_port, l4_proto)` whose `started_at` lies
within ±30 s of the flow's `[start, end]`. The lookup is
`Store.LookupPeerFlows` and uses the existing `idx_flows_dst` index on both
dialects. Rows from the same source are never peers.

- **L7 inheritance.** The closest peer with a validated SNI or HTTP Host
  lends it to the flow. The flow row stores `sni` / `http_host` too, so
  `LookupFlowDomain` and signal attribution work. The flow is credited as
  `l7,flow` to that domain instead of raising `raw_ip`. A flow buffered for
  the DNS grace period also checks peers when it is reconciled, so a late
  Suricata TLS record still prevents a false `raw_ip`.
- **Coalescing.** If a peer from another source was already credited as a
  flow (it has counters, a duration or `state: closed`), the new flow is
  stored for evidence and timelines but not credited again. That means no
  second baseline sighting, byte delta, beacon sample, TI check or review.
  The first credited source wins in either arrival order. The decision is
  kept in a bounded in-memory set (16384 entries), so later updates of a
  coalesced flow stay coalesced. After a server restart, a later update of a
  coalesced flow may add its byte delta once.

### Global-deny exporters (`internal/export/{globaldeny,suricata_dataset,dns_rpz}`)

Both exporters run on the gateway inside `exitward-agent` (`export.*`, with
`policy_sync` required). They re-verify the current envelope with the pinned
key and export **only unconditional global denies**, selected by
`globaldeny.Select`:

- `scope_type: global` and `action: deny`;
- no `expires_at`;
- `l4_proto` empty or `any`, and no `dst_port`;
- a valid pattern;
- no `override_allow` (any scope) that overlaps it.

Host- and role-scoped denies are refused and listed as skipped with a reason.
Neither exporter ever emits an allow or an exception, so neither can lift
the strict UDP/443 rejection (§4.1). Neither is part of the local atomic
generation commit. Each tracks `desired_digest` and `applied_digest`
separately and reports adapter `suricata_dataset_export` / `dns_rpz_export`,
which is `degraded` while the two differ.

- **Suricata datasets.** Files:
  - `exitward-deny-domains.lst`: type `string`, base64 lines, exact match;
  - `exitward-deny-suffixes.lst`: type `string`, base64 of `.base`, for
    rules using `dotprefix` with `endswith`;
  - `exitward-deny-ips.lst`: type `ip`, one address per line.

  Wider CIDRs are listed as `unexported_prefixes` and stay enforced by the
  helper and proxy. Each generation is staged in `<dir>/v-<digest>/`, then
  published by an atomic swap of the `current` symlink plus an atomic
  `manifest.json` (temp, fsync, rename, directory fsync). Next comes the
  optional `Reloader` (`SocketReloader` sends `reload-rules` over Suricata's
  unix-command socket in pure Go) and a `Canary` (default: re-read every
  file through `current/` and check the manifest digests). On failure the
  previous generation is restored and `applied_digest` is unchanged. Only
  the current and previous version directories are kept.
- **DNS RPZ.** `exact_domain` becomes `name IN CNAME .` (NXDOMAIN).
  `suffix_domain` `*.base` becomes `*.base IN CNAME .`, which matches
  strict subdomains and never the apex, as in Exitward. `ip_cidr` denies are
  not exported. The SOA serial is
  `max(last + 1, unix seconds)`. It is persisted atomically in `state_path`
  **before** the zone is written, so it strictly increases on every write:
  across policy rollback, a content revert to an earlier zone, restarts and
  wall-clock steps backwards. A corrupt state file stops the exporter rather
  than resetting the serial. The zone is rewritten only when the desired
  digest (serial excluded) differs from the applied one. A failed reload
  burns the serial and leaves `applied_digest` behind.

### Residual notes

- Bare-tuple eviction cannot see hostnames, so domain-only allows on
  non-proxied ports are not modelled (the helper cannot enforce them either).
- Suricata datasets match exactly. Suffix entries need operator rules
  (`dotprefix` + `endswith`), and CIDR denies wider than one address are not
  representable in an `ip` dataset.
- The coalescing memory is per server process (see above).


## Phase 4: layered FQDN allow sets and optional per-host TPROXY inspection

Phase 4 (issue #31) splits `enforce_whitelist` domain allowlisting into two
composable layers. Earlier phases enforced domain rules only through the
TPROXY TLS-SNI / HTTP proxy, so they covered only TCP/443 (and optionally
TCP/80). Domain rules on any other port could not be enforced at all.

| Layer | What it enforces | Requires |
|---|---|---|
| 1. DNS-resolved dynamic allow sets (base) | `allow` / `override_allow` `exact_domain` / `suffix_domain` rules on **any** protocol / port (`tcp/443`, `tcp/22`, `tcp/8883`, `udp/123`, ...), per host | helper `dns_allow.enabled`, agent `enforcement.dns_allow_sync` |
| 2. TPROXY L7 inspection (opt-in per host) | additionally checks the TLS SNI (and HTTP Host) of TCP/443 (/80) | helper `proxy.enabled` |

### Control plane: `hosts.l7_inspect` (migration `0014_host_l7_inspect`)

`hosts.l7_inspect TEXT NOT NULL DEFAULT ''` (SQLite and PostgreSQL, additive)
accepts only these values. Anything else is `ErrInvalid` / HTTP 400:

- `""` (default): inherit the gateway's `proxy.default_inspect`. Existing
  hosts and configs behave exactly as before.
- `"none"`: Layer 1 only. The host is never redirected to TPROXY, even with
  `proxy.enabled`.
- `"tls_sni"`: Layer 1 plus Layer 2 TPROXY TLS-SNI inspection.

It flows through `store.HostRecord`, both dialects' host CRUD
(`CreateHost`, `SetHostPosture`, `GetHost`, `ListHosts`),
`policy.HostPostureSpec.L7Inspect` (`*string`: nil leaves it unchanged, `""`
resets it), `policy.HostCreateSpec`, REST `POST /api/v1/hosts/{net}/{host}/mode`,
and the MCP tools `set_host_mode`, `create_host`, `get_host` and `list_hosts`.
It also appears in the audit old/new values and in the console Host Posture
form ("L7 Inspect: Default / None (DNS-only) / TLS-SNI (TPROXY)").

`protocol.PolicyHost.L7Inspect` is `json:"l7_inspect,omitempty"`. Hosts that
leave it unset keep the same canonical JSON, so every existing signed revision
and agent bundle digest is unchanged. Setting it changes the policy content
digest, so changing `l7_inspect` is `policy_changed = true` and publishes a new
signed revision.

### `exitward-nft-helper` rendering

- `@enforced_v4` / `@enforced_v6` still hold **every** `enforce_whitelist` host
  and drive `chain forward` enforcement.
- `@tproxy_v4` / `@tproxy_v6` (rendered only with `proxy.enabled`) hold just
  the enforced hosts where `l7_inspect == "tls_sni"`, or where
  `l7_inspect == ""` and `proxy.default_inspect` is true. The latter defaults
  to true when omitted. `chain prerouting` uses `@tproxy_*` for both the
  `socket transparent 1` rule and the `tproxy` redirect rules, so `"none"`
  hosts bypass TPROXY entirely and are enforced in `chain forward`.
  `default_inspect: false` makes TPROXY strictly opt-in.
- With `dns_allow.enabled`, six empty, size-bounded `flags timeout` sets are
  declared: `dns_allow_v4` (`ipv4_addr . ipv4_addr`), `dns_allow_proto_v4`
  (`... . inet_proto`), `dns_allow_l4_v4` (`... . inet_proto . inet_service`)
  and the matching `_v6` sets (`size dns_allow.max_elements`). In
  `chain forward` the three `@dns_allow_*` accepts come **after**
  `@override_*`, the mandatory `@deny_*` drops, gateway DNS / local and the
  static `@allow_*` accepts, and **before** the enforced default reject.
  Mandatory denies therefore always win. `chain prerouting` never `return`s
  on `@dns_allow_*`, so `@tproxy_*` hosts still get the L7 SNI check on top
  of DNS allowlisting.

### `POST /v1/dns-allow` (helper)

The endpoint uses the same `SO_PEERCRED` listener and body cap as stage and
commit. Requests are bounded to 1024 observations and 64 answers each, and
unknown fields are refused, so agent-supplied verdicts cannot be smuggled in:
`{observations: [{client_ip, qname, answers: [{ip, ttl_sec}]}]}`.

The request is only a hint. The helper evaluates every answer itself against
its **active verified signed bundle**. It returns `applied: 0` with
`disabled` set while dns_allow is off, in bootstrap / blocked mode, or once
the bundle has expired. For each answer the helper checks:

1. `client_ip` binds strictly to one `enforce_whitelist` host H. The longest
   binding prefix wins and an equally specific binding of another host is
   ambiguous, so it is refused. A client is never matched to a different host.
2. `qname` is normalized (`domain.Normalize`). The candidates are H's active,
   unexpired `allow` / `override_allow` `exact_domain` / `suffix_domain` rules
   (host / role / global scope). A suffix rule never matches the apex.
3. An active mandatory domain deny matching (H, qname) shadows every plain
   allow. This is the restrictive choice: a deny on any proto/port counts.
   Only `override_allow` survives a deny, matching `eval` precedence.
4. The answer IP is parsed strictly. The helper refuses zoned, IPv4-mapped,
   non-public (private, CGNAT, loopback, link-local, multicast, unspecified,
   `0/8`, `240/4`, non-`2000::/3`), `local_cidrs`, gateway and
   mandatory-deny-IP destinations. The family must match the client's.
5. `ttl = clamp(ttl_sec + grace_sec, min_ttl_sec, max_ttl_sec)`. If the rule
   has `expires_at`, the ttl is capped to the rule's remaining lifetime, and
   an expired rule is skipped.
6. Each surviving (rule proto/port) maps onto one of the three precision sets.
   For example, `tcp/443` gives
   `add element inet exitward dns_allow_l4_v4 { 192.0.2.10 . 203.0.113.5 . 6 . 443 timeout 330s }`.
   Elements are deduplicated, and an equal or shorter refresh is skipped. A
   longer refresh uses `add` / `delete` / `add` in one transaction, so the
   timeout is replaced atomically. Each set is bounded by `max_elements`.

The helper keeps the remembered answers and live elements in memory. A
commit recreates `table inet exitward`, so the helper re-evaluates every
remembered answer against the **new** bundle, using its remaining DNS
lifetime capped to the new rule's lifetime. The survivors are appended to the
committed ruleset in the **same** nft transaction, so allowed flows see no
gap. Revoked, re-scoped, denied or expired entries are dropped. If nft
refuses the combined script, the helper applies the bare policy and the
dynamic entries refill from later DNS answers. Falling back to strict
bootstrap (expiry) clears all dynamic state. `GET /v1/status` reports
`dns_allow_active`.

Helper config (`configs/nft-helper.example.yaml`):

```yaml
proxy:
  default_inspect: true   # omitted = true (Phase 3B/3C behaviour)
dns_allow:
  enabled: false
  min_ttl_sec: 60         # 10..3600
  max_ttl_sec: 3600       # min..86400
  grace_sec: 30           # 0..600
  max_elements: 4096      # 64..65535, per set
```

### Agent (`internal/agent/dnsallow.go`)

`enforcement.dns_allow_sync` (default false; it requires `enforcement.enabled`)
taps the collected `dns_observation` events from Suricata EVE DNS and from
dnstap. The tap point is the moment they are staged, which happens exactly
once per event. Events go into a bounded (4096) non-blocking queue: a full
queue drops and counts, and never slows ingest or the spool. The agent keeps
only observations with A/AAAA answers whose `client_ip` is currently an
`enforce_whitelist` host in its own verified policy cache. This filter is
purely an optimization. Batches go to `POST /v1/dns-allow` through
`NFTClient` every 200 ms or 32 observations. The `dns_allow` adapter in
`AgentHealth` reports relayed observations (`events_read`), drops and the
last helper error.

### Residual notes

- Layer 1 trusts the DNS answer the client actually received, because
  Suricata / dnstap observe it on the path. A client that uses a resolver the
  agent cannot observe gets no dynamic entries (fail-closed). Gateway-only DNS
  is already enforced for enforced hosts.
- Shared-IP CDNs: allowing `api.example.com` on `tcp/443` also allows any
  other name served from the same IP and port to that host, until the
  element's timeout. Hosts that need name-level precision on TCP/443 should
  use `l7_inspect: tls_sni`.
- Dynamic state is in memory. A helper restart starts with empty sets, and
  they refill as clients re-resolve.
