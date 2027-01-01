# Exitward

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](LICENSE)

**Exitward** is a reusable, deployment-agnostic Go platform for gateway egress observability, anomaly detection, domain-based allowlisting, alerting, recommendation-only OpenAI-compatible LLM triage, and MCP integration for coding and operations agents.

## Key Capabilities

- **Data Plane / Control Plane Split**:
  - `exitward-agent`: Lightweight gateway daemon ingesting telemetry (Suricata `eve.json`, extensible to `dnstap` and CrowdSec LAPI) with a durable bounded disk spool and replay-safe at-least-once delivery.
  - `exitward-server`: Control plane providing multi-segment host attribution, DNS-to-flow correlation, cardinality-bounded anomaly detection, transactional alerting (SMTP & Webhooks), OpenAI-compatible recommendation triage, an embedded Web UI, and a scoped MCP Streamable HTTP (`2025-11-25`) API.
  - `exitward-cli`: Administrative CLI and local MCP stdio-to-HTTP bridge (`exitward-cli mcp-stdio`).
- **Inventory Aggregation**: unconfigured LAN devices aggregate per MAC into stable `mac-*` hosts (IPv4 + SLAAC + privacy IPv6), named from DHCP leases (`dnsmasq` / Kea) when available; `static_hosts[].cidrs` maps whole pod/VPN pools onto one logical host; `unknown-*` / `mac-*` hosts can be claimed or merged (REST, MCP, console) and orphaned `unknown-*` hosts are garbage-collected. Upgrade the server before enabling the agent's `leases` adapter (default `enabled: false`). See [ARCHITECTURE §9.2](docs/ARCHITECTURE.md).
- **Dual Database Support**: First-class pure-Go **SQLite (WAL)** and **PostgreSQL (`pgx/v5`)** backends selectable via config, with separate checksummed dialect migrations and shared compliance tests.
- **Zero CGO**: Compiles to static binaries for `linux/amd64` and `linux/arm64`.
- **Phased Rollout**:
  1. **Phase 1**: Passive observability, DNS/SNI/QUIC/raw-IP/IDS-alert correlation, deterministic alerting, read-only Web UI & scoped MCP server.
  2. **Phase 2 (Current, v0.2.0)**: SSRF-hardened RDAP enrichment, beacon/long-tunnel detection, transactional approval workflows with Ed25519-signed *desired* policy revisions (enforcement activates in Phase 3), recommendation-only OpenAI-compatible triage, capability-gated MCP write tools, and optional loop-proof CrowdSec JSONL export. See [ARCHITECTURE §9.1](docs/ARCHITECTURE.md).
  3. **Phase 3 (Optional Advanced Enforcement)**: Dual-stack transparent L7 SNI/HTTP-Host proxy (`TPROXY`) and isolated `exitward-nft-helper` for shared-CDN domain separation.

## Quick Start

```bash
# Run tests (SQLite; set EXITWARD_TEST_PG_DSN to also test PostgreSQL)
go test -race ./...

# Build static binaries
CGO_ENABLED=0 go build ./cmd/exitward-server
CGO_ENABLED=0 go build ./cmd/exitward-agent
CGO_ENABLED=0 go build ./cmd/exitward-cli
CGO_ENABLED=0 GOOS=linux go build ./cmd/exitward-nft-helper  # Linux-only privileged netfilter helper (configs/nft-helper.example.yaml)

# Start server with synthetic example config
./exitward-server -config configs/server.example.yaml

# Start agent pointing at a Suricata eve.json file
./exitward-agent -config configs/agent.example.yaml
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete architecture specification, security boundaries, and release gates, and [docs/TLS.md](docs/TLS.md) for optional native TLS between agent and server (with ACME certificate rotation).

## License

Copyright (c) 2026 Bearice Ren.

Licensed under the [MIT + No Capture License (`MITNC-1.1`)](LICENSE), a source-available, MIT-style license (`SPDX-License-Identifier: LicenseRef-MITNC-1.1`). "NC" means *No Capture*, not NonCommercial: commercial use, forks, and redistribution are permitted for everyone except the Excluded Parties defined in the license. It is not an OSI-approved open source license. Third-party dependencies remain under their own licenses.
