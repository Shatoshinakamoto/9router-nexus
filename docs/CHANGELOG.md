# Changelog (`docs/` Index)

All notable changes to `9router-nexus` are documented in Keep a Changelog format. See [`../CHANGELOG.md`](../CHANGELOG.md) for the full upstream and fork release history (`v0.5.128`–`v0.6.3` and earlier).

## [Unreleased] — 2026-12-19 to 2026-12-23

### Added
- **Documentation & Project Memory (2026-12-23):**
  - Added [`docs/README.md`](README.md), `docs/CHANGELOG.md`, and [`docs/SECURITY-LOG.md`](SECURITY-LOG.md) indexing feature specs, wallet hardening status, and cross-platform verification handoff commands.
  - Added [`docs/project-memory/`](project-memory/README.md) (`--privacy public`, 49 files verified against `manifest.json`) and enforced LF line endings via `.gitattributes`.
- **CI & Reproducible Dependencies (2026-12-21..23, `5c9d57c9`, `2e1f21ad`, `933e8898`, `f3fb4697`):**
  - Added `.github/workflows/ci.yml` running the focused NEXUS wallet and payment regression suite (`npm run test:nexus-pay --prefix tests`) plus full-suite baseline visibility, and tracked root and `tests/` npm lockfiles.
- **Combo Benchmark Score Floor (`NBS-49`, `e2525049`):**
  - Added fail-closed `scoreFloor` filtering in `open-sse/services/benchFloor.js` and `src/sse/handlers/chat.js` reading local `nexus-bench-scores-v1` exports (`NEXUS_BENCH_SCORES_FILE`); documented in [`features/benchmark-score-floor.md`](features/benchmark-score-floor.md).
- **Network Wallet & Prepaid Sessions (`NSR-32`, `NSR-36`, `NSR-33d`, `73822a02`, `aa4302f0`, `0ad84100`):**
  - Added x402 v2 EVM (`TransferWithAuthorization`) and Solana SVM (`ComputeBudget` + `TransferChecked` + `Memo`) signing via HKDF-Ed25519 in `open-sse/services/nexusPay.js` and `src/lib/networkWallet.js`, plus prepaid deposit sessions (`POST /v1/p2p/pay/sessions`, `X-P2P-Budget`); documented in [`features/network-wallet.md`](features/network-wallet.md).
- **NEXUS P2P Network Provider (`NSR-1/2/3/5`, `7ce27315`, `d93103d3`):**
  - Added `nexus-p2p` provider, `#selector` parser, tier/route picker rows, existing-connection edits, and Request details attribution in `open-sse/services/nexusP2p.js` and `open-sse/executors/nexus-p2p.js`; documented in [`features/nexus-p2p-network.md`](features/nexus-p2p-network.md).

### Security & Fixes
- **Network Wallet Hardening (2026-12-20..21, `76d4a8a8`–`0dba3ac4`):**
  - Made private wallet state durable (`fsync`), bounded (1,000-record history cap, symlink/oversize checks, UTC day-key validation, gateway prepaid deposit bounds), and secret-safe (key zeroing on all exit paths, sealing-key removal on wallet deletion, monotonic reservation state transitions, and preserving current-day spend totals when pruning terminal records). See [`SECURITY-LOG.md`](SECURITY-LOG.md).

### Upstream Releases Mirrored in Root Changelog
- **`v0.6.3` (2026-12-15)** and earlier (`v0.6.2`, `v0.6.1`, `v0.5.131`, `v0.5.128`): see [`../CHANGELOG.md`](../CHANGELOG.md).
