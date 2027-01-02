# 9Router Documentation Index

Index of documentation, change history, security logs, feature guides, and cross-repository project memory for `9router-nexus`.

## Core & Governance

| Document | Description |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System architecture: request lifecycle, combo/account fallback, OAuth refresh, and data model (note: persistence now uses SQLite under `src/lib/db/` per `CLAUDE.md`) |
| [`CHANGELOG.md`](CHANGELOG.md) | Keep a Changelog index mirroring root [`../CHANGELOG.md`](../CHANGELOG.md) plus `2026-12-19`–`2026-12-23` `NSR-*`, `NBS-49`, wallet hardening, and CI pipeline entries |
| [`SECURITY-LOG.md`](SECURITY-LOG.md) | Wallet hardening history (`76d4a8a8`–`0dba3ac4`), open Windows DACL & single-process lock risks, and cross-platform CI/RPC verification commands |
| [`../CHANGELOG.md`](../CHANGELOG.md) | Repository root release and unreleased changelog |
| [`../CLAUDE.md`](../CLAUDE.md) | Repository engineering, testing, and security conventions |
| [`../DOCKER.md`](../DOCKER.md) | Container build and deployment notes |

## Features & Protocols

| Document | Description |
|---|---|
| [`features/nexus-p2p-network.md`](features/nexus-p2p-network.md) | `nexus-p2p` provider, `#selector` grammar, tier/route picker rows (`NSR-2/3/5`), and SSRF/header-injection controls |
| [`features/network-wallet.md`](features/network-wallet.md) | Local Network Wallet (`NSR-32`, `NSR-36`, `NSR-33d`): x402 EVM + Solana payments, prepaid sessions, spending passport, and known limitations |
| [`features/benchmark-score-floor.md`](features/benchmark-score-floor.md) | Combo benchmark score floor (`NBS-49`) consuming local `nexus-bench-scores-v1` exports fail-closed |
| [`CODEX_STT.md`](CODEX_STT.md) | Codex OAuth transcription endpoint (`/v1/audio/transcriptions`), size/time bounds, and risk notes |

## Design Specs & Implementation Plans

| Document | Description |
|---|---|
| [`superpowers/specs/2026-08-02-gpt-5-6-codex-reasoning-overrides-design.md`](superpowers/specs/2026-08-02-gpt-5-6-codex-reasoning-overrides-design.md) | Design spec for GPT-5.6 Codex reasoning overrides |
| [`superpowers/plans/2026-08-02-gpt-5-6-codex-reasoning-overrides.md`](superpowers/plans/2026-08-02-gpt-5-6-codex-reasoning-overrides.md) | Implementation plan for GPT-5.6 Codex reasoning overrides |
| [`superpowers/specs/2026-09-04-opencode-go-session-header-design.md`](superpowers/specs/2026-09-04-opencode-go-session-header-design.md) | Design spec for OpenCode Go session header support |
| [`superpowers/plans/2026-09-04-opencode-go-session-header.md`](superpowers/plans/2026-09-04-opencode-go-session-header.md) | Implementation plan for OpenCode Go session header support |

## Project Memory & Cross-Repository Links

| Document | Description |
|---|---|
| [`project-memory/README.md`](project-memory/README.md) | Public, redacted NexusEngine project-memory snapshot (`nexus-project-memory/v1`, synced `--privacy public`) |
| [`../../nexus-engine/docs/research/cross-project-agent-workflows-and-world-models.md`](../../nexus-engine/docs/research/cross-project-agent-workflows-and-world-models.md) | Cross-project `v1` agent workflow, x402 payment boundary, and world-model contract |
| [`../../nexus-p2p-network/docs/features/engine-routing-and-auto-clusters.md`](../../nexus-p2p-network/docs/features/engine-routing-and-auto-clusters.md) | `nexus-p2p-network` gateway engine routing, trust levels, and auto-cluster dispatch |
| [`../../nexus-engine/docs/roadmap/MASTER-UNIFIED-ROADMAP.md`](../../nexus-engine/docs/roadmap/MASTER-UNIFIED-ROADMAP.md) | Ecosystem-wide unified roadmap index |
