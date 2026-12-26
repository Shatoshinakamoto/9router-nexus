# Security Log

Tracks security hardening commits, accepted/open risks, dependency checks, and verification handoff status for `9router-nexus`.

## 2026-12-23 — Documentation, Project-Memory Privacy Gate & Handoff Verification
- **Type:** hardening / documentation
- **CVE / CWE / advisory:** CWE-200, CWE-359, NIST SC-28 / AC-22
- **Affected:** `docs/project-memory/**`, `.gitattributes`, `.gitignore`, `docs/README.md`, `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`
- **What changed:** Synced NexusEngine project memory into `docs/project-memory/` with `--privacy public` redaction, enforced LF line endings in `.gitattributes` for manifest SHA-256 stability, and unignored tracked docs in `.gitignore`. Kept `src/lib/networkWallet.js` unmodified locally because `node_modules` and `tests/node_modules` are absent in this checkout and Vitest cannot execute offline.
- **Why it is secure now:** Public project-memory files pass redaction (`R01`–`R08`) and SHA-256 integrity checks (`sync_project_memory.py check`), and no untested changes were introduced into wallet runtime code.
- **Verification:**
  - `node --check src/lib/networkWallet.js` — PASS (exit 0)
  - `node --check open-sse/services/nexusPay.js` — PASS (exit 0)
  - `node --check open-sse/services/nexusP2p.js` — PASS (exit 0)
  - `python -I ..\nexus-engine\scripts\sync_project_memory.py check --dest docs/project-memory` — PASS (`check: ok (49 files, public)`)

## 2026-12-21 — Network Wallet Durable Storage, Bounded State & Secret-Zeroing Hardening
- **Type:** hardening / patch
- **CVE / CWE / advisory:** CWE-312, CWE-316, CWE-345, CWE-400, CWE-59, CWE-770, CWE-837, NIST AC-3 / AC-6 / SC-28
- **Affected:** `src/lib/networkWallet.js`, `open-sse/services/nexusPay.js`, `tests/unit/nexus-pay.test.js`, `.github/workflows/ci.yml` (commits `76d4a8a8`, `d4a84d6a`, `11273b57`, `b0e6dff7`, `0d6dbb83`, `baa4dab2`, `2d112fb0`, `3768acd1`, `1acb7b54`, `6b252522`, `20bd3712`, `0dba3ac4`, `5b43e3f6`, `af45d2b9`, `5c9d57c9`, `2e1f21ad`, `933e8898`, `f3fb4697`)
- **What changed:**
  - Enforced `fsync`-backed private writes, symlink/oversize state-file rejection, and UTC day-key validation (`76d4a8a8`, `d4a84d6a`, `2d112fb0`).
  - Zeroed imported/in-memory secret buffers on every exit and error path (`11273b57`, `0d6dbb83`) and removed `network-wallet.key` when deleting a wallet (`baa4dab2`).
  - Enforced monotonic reservation transitions, gateway prepaid deposit bounds (`$0.01`–`$10`), and terminal history pruning that preserves current-day spend totals (`b0e6dff7`, `1acb7b54`, `0dba3ac4`).
  - Added focused Vitest regression coverage and `.github/workflows/ci.yml` (`payment-regression` job).
- **Why it is secure now:** Fail-closed cap enforcement prevents runaway spend or bypassed daily limits during pruning/error paths, and secrets do not linger in buffer memory or orphaned sealing files after deletion.
- **Verification:** `node --check` passed locally on `src/lib/networkWallet.js`, `open-sse/services/nexusPay.js`, and `open-sse/services/nexusP2p.js`. Full Vitest execution is **externally blocked** in the local offline checkout (see Open Risks & Cross-Platform Handoff below).

## Open Risks & Cross-Platform Handoff

### 1. Windows DACL Enforcement Risk (Open)
- **Reference:** [`features/network-wallet.md`](features/network-wallet.md#limitations--known-risks)
- **Detail:** On Windows, Node's `chmod(0o600)` does not create a private NTFS DACL. `src/lib/networkWallet.js` currently relies on the parent data directory's inherited ACL and does not verify or restrict it programmatically.
- **Mitigation until resolved:** Keep `NETWORK_WALLET_DIR` inside a user-private application-data directory and verify inherited ACLs; explicit Windows DACL enforcement remains an open security task.

### 2. Single-Process `NETWORK_WALLET_DIR` Lock Limitation (Open)
- **Reference:** [`features/network-wallet.md`](features/network-wallet.md#limitations--known-risks)
- **Detail:** The wallet spending/reservation lock in `src/lib/networkWallet.js` is process-local. Running multiple 9Router worker processes against the same `NETWORK_WALLET_DIR` can race spending-cap reservations.
- **Mitigation until resolved:** Run strictly one 9Router process per `NETWORK_WALLET_DIR`; multi-process deployments require an OS-backed file lock or transactional store before sharing a wallet safely.

### 3. Externally Blocked Verification Commands (Run in CI or Installed Environment)
Because `node_modules` and `tests/node_modules` are not installed in this checkout and live blockchain RPCs are not targeted here, run the following commands on a machine with npm access or in GitHub Actions (`.github/workflows/ci.yml`):

```bash
# 1. Install root and test dependencies (matching .github/workflows/ci.yml)
npm ci --no-audit --no-fund
npm ci --prefix tests --no-audit --no-fund

# 2. Run focused NEXUS wallet & payment regression suite (Vitest)
npm run test:nexus-pay --prefix tests

# 3. Run full unit suite and regression baseline check
npm test --prefix tests
node tests/__baseline__/verify-no-regression.mjs

# 4. Dependency & secret audit
npm audit
npm audit --prefix cli
gitleaks detect --no-git --source docs/project-memory
```

**Externally blocked live network tests:**
- Live Solana mainnet/devnet `getLatestBlockhash` (`NEXUS_SOLANA_RPC_URL`) and EVM x402 `/verify` + `/settle` facilitator round trips require live RPC endpoints and funded test keys.
