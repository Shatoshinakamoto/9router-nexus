# Network Wallet: paid nexus-p2p-network jobs (NSR-32)

## Overview

A nexus-p2p-network gateway can sell jobs: when a request is marked paid, the gateway answers HTTP 402 with a
signed price quote (x402 v2). The Network Wallet lets 9Router answer that quote by itself, so any client that
talks to 9Router (Claude Desktop, Claude Code, Cursor, scripts) can use paid jobs without knowing anything about
crypto. Free use is unchanged and needs no wallet.

Spending only happens inside limits the owner sets on the **Network Wallet** dashboard page: an on/off switch,
a per-request cap, a per-day cap (UTC day), an optional end date and the chains allowed. These limits are the
"spending passport".

## How it works

```mermaid
sequenceDiagram
  participant C as Client (Claude Desktop…)
  participant R as 9Router nexus-p2p executor
  participant W as Network Wallet (local files)
  participant G as nexus-p2p-network gateway
  participant F as x402 facilitator
  C->>R: chat request (model nexus-p2p/…)
  R->>G: POST /v1/chat/completions + X-P2P-Pay: paid
  G-->>R: 402 + PAYMENT-REQUIRED (quote signed by the gateway key)
  R->>W: quote signed by the pinned key? price within caps? reserve
  W-->>R: reservation + key (in memory only)
  R->>R: sign EIP-3009 TransferWithAuthorization, wipe key
  R->>G: same request + PAYMENT-SIGNATURE (once, no retries)
  G->>F: /verify, /settle
  G-->>R: 200 answer + X-P2P-Pay-Receipt (signed receipt)
  R->>W: receipt signed by the pinned key? mark "paid", else "unconfirmed"
  R-->>C: the answer
```

Pieces:

| File | Role |
|---|---|
| `open-sse/services/nexusPay.js` | quote/receipt canonical strings, Ed25519 checks, passport rules, chain choice, EIP-3009 signing |
| `src/lib/networkWallet.js` | wallet store: sealed key, passport, pinned gateway keys, spend history, reservations |
| `open-sse/executors/nexus-p2p.js` | sends `X-P2P-Pay: paid` for paid connections; on 402 pays once and resends |
| `src/app/api/network-wallet/*` | dashboard API: status + passport, key create/import/remove, pin/unpin gateway keys |
| `src/app/(dashboard)/dashboard/network-wallet/` | the dashboard page |

Signed strings are shared with the gateway (`pay_quotes.go`, `pay_settle.go` in nexus-p2p-network):

- quote: `"NEXUS-PAY-QUOTE-v1\0"` + fields joined by `\n` (see `quoteCanonical`);
- receipt: `"NEXUS-PAY-RECEIPT-v1\0"` + fields joined by `\n` (see `receiptCanonical`).

`tests/fixtures/nexus-pay/pay-quote-vector.json` and `pay-receipt-vector.json` are copies of the gateway's test
vectors; the tests fail if either side changes the format.

Payment: the wallet holds one secp256k1 key, so its address is the same on every EVM chain (Ethereum, Base,
Polygon, Arbitrum, Optimism, Avalanche, BNB Smart Chain, zkSync Era, Linea, Scroll, Kite). It pays the x402
"exact" scheme with an EIP-3009 `TransferWithAuthorization` signed under the token's EIP-712 domain (name and
version come from the quote's `extra`).

Solana (NSR-36): the wallet also holds an Ed25519 key, derived from the same sealed secret with HKDF-SHA256
(info `nexus-9router network wallet solana ed25519 v1`), so the Solana address is separate from the EVM key
and shown on the page. It pays the x402 "exact" SVM scheme: 9Router builds a v0 transaction with exactly
ComputeBudget limit (60,000 CU) and price (1 micro-lamport), a `TransferChecked` from its token account to the
payee's associated token account, and a Memo carrying the quote id. The facilitator named in `extra.feePayer`
pays the fee and adds its signature; 9Router signs only as token owner. The recent blockhash comes from
`getLatestBlockhash` on `NEXUS_SOLANA_RPC_URL` (default `https://api.mainnet-beta.solana.com`; https only,
plain http only on loopback, no credentials in the URL). Solana is off until you tick it in the allowed chains.
Sui is quoted by the gateway but cannot be paid: x402 has no Sui scheme yet.

### Prepaid sessions (NSR-33d)

Paying every job on chain costs a payment per request. A connection set to **Prepaid session** pays one
deposit instead and draws many jobs from it:

1. When the wallet holds no open session for the gateway, the executor sends
   `POST /v1/p2p/pay/sessions {"deposit_micro_usd": N}` (N = the session deposit set on the page). The gateway
   answers 402 with a signed quote. 9Router checks that it is signed by the pinned key and that it is a session
   quote for exactly N (`model` `nexus-session`, no gateway fee), reserves N against the daily cap, pays it once
   (EVM or Solana, as above) and expects 201 with the session and a signed `settled` receipt.
2. Each job then goes out with `X-P2P-Pay: session`, `X-P2P-Pay-Session: ps_…` and
   `X-P2P-Budget: max=<per-request cap>`. The gateway prices the job, refuses it when the price is above the
   budget, and draws it from the balance (no chain payment). The answer carries `X-P2P-Pay-Session-Balance`,
   which the wallet stores and Request details show.
3. When the gateway answers `session_exhausted`, `session_unknown`, `session_closed` or `session_expired`, the
   executor closes the old session (so its unused balance is recorded as `refund_due` on the gateway), forgets
   it, opens a new one and sends the job once more. Sessions expire after 24 hours on the gateway; the wallet
   stops using one a minute before.

The pay routes get the connection's own auth header only; no routing or pay headers of the chat path.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| A fake or hijacked gateway asks for money | the quote must be signed by the gateway key the owner **pinned**; the key inside the quote is ignored | CWE-347, NIST SC-12 |
| Price, payee or token changed in transit | `payTo`, `asset`, `amount`, network and price are inside the signed quote; the EIP-712 `name`/`version` are not, but a changed domain only makes the signature invalid for the token contract named in the signed `asset` | CWE-345 |
| Runaway spending (loops, agents) | off by default; per-request and per-day caps checked and reserved under one lock before signing; end date | NIST AC-3, AC-6 |
| Double payment | one paid attempt per quote, no executor retries on the paid resend; reservations stay counted when no valid receipt comes back | CWE-837 |
| Key theft from backups or cloud sync | key kept outside SQLite in `network-wallet.json`, sealed with AES-256-GCM under a random key in `network-wallet.key`, both mode 0600 | CWE-312, NIST SC-28 |
| Key leak through the API or logs | no route returns the key; status returns the address only; key wiped from memory after signing; import field is a password field cleared after sending | CWE-200, CWE-316, CWE-532 |
| Remote or cross-site use of the wallet API | `/api/network-wallet*` always needs a dashboard session; key create/import is loopback-only with an Origin check | NIST AC-3, CWE-352 |
| Solana quote tricks (fee payer drains the wallet, wrong token program, extra instructions) | fee payer must differ from the wallet and never appears in an instruction; token program allow-listed (spl-token, token-2022); exactly four instructions; all eight keys distinct; amount, payee, mint and network come from the signed quote | CWE-345, CWE-20 |
| One key reused across curves | Solana key derived by HKDF with its own label; seed wiped after signing | NIST SP 800-108, CWE-323 |
| Blockhash fetch to arbitrary hosts | RPC URL from env only, https (loopback http), no credentials, 10 s timeout, 64 KiB answer cap | CWE-918, CWE-400 |
| A session open spends more than the person chose | the deposit quote must be for exactly the saved deposit (0.01 to 10 USD, never above the daily cap), no fee; it is reserved against the daily cap like any payment and sent once, no redirects | CWE-770, CWE-837, CWE-601 |
| A session job above the per-request cap | every session job carries `X-P2P-Budget: max=<per-request cap>`; the gateway refuses a job priced above it before drawing | NIST AC-6, CWE-770 |
| Header injection through a stored session id | session ids are allow-listed (`ps_` + 32 hex) before they are stored or sent | CWE-113, CWE-20 |
| Pin fetch to arbitrary hosts | pinning reads `/v1/p2p/pay/quote-key` from the saved connection URL only (https or loopback), no redirects, 10 s timeout | CWE-918 |

Writing this code does not by itself make the system compliant with any standard; that needs an assessment.

## How to use it

1. Open **Network Wallet** in the sidebar.
2. **Create wallet** (new random key) or import a 64-hex key you hold. Send the shown address a small USDC
   balance on the chain you want to use.
3. Set the caps, tick the chains in the order you prefer, **Save caps**, then switch **Allow paid jobs** on.
4. Under **Gateways**, set a nexus-p2p connection to **Paid allowed** and press **Pin quote key**. Compare the
   pinned key with the one your gateway operator published.
5. Use the connection as usual, e.g. model `nexus-p2p/qwen2.5:7b`. Paid jobs show up under **Recent payments**.

New connections can choose **Payment: Paid jobs from my Network Wallet** in the add dialog.

Prepaid sessions: set **Session deposit (USD)** under Spending caps (for example 0.50), **Save caps**, and set
the connection to **Prepaid session** (or choose it in the add/edit dialog). Open sessions and their balance
are listed under **Gateways**. Set the deposit back to 0 to switch sessions off.

## Dependencies

| Package | Version | Purpose | CVE check |
|---|---|---|---|
| `@noble/curves` | 2.5.1 (exact) | secp256k1 signing and key derivation | OSV.dev query 2026-12-20: no advisories; `npm audit`: 0 vulnerabilities |
| `@noble/hashes` | 2.5.1 (exact) | keccak-256 for EIP-712 / addresses | OSV.dev query 2026-12-20: no advisories |

Ed25519 and AES-256-GCM use Node's built-in `crypto`. Both noble packages are audited, dependency-free and
widely used by Ethereum tooling.

## Limitations & known risks

- EVM chains and Solana can be paid; Sui waits for an x402 Sui scheme.
- Solana: the payee's token account must already exist (9Router does not create it), and the public
  mainnet RPC is rate-limited; set `NEXUS_SOLANA_RPC_URL` to your own endpoint for heavy use.
- Prices are in USD-pegged tokens only (the gateway refuses volatile assets in quotes).
- A created key can not be exported. Keep only a small balance, or import a key you also hold elsewhere.
- "unconfirmed" spends (payment sent, no valid receipt) count against the caps until reconciled by hand with
  the gateway's `GET /v1/p2p/pay/receipts`.
- A session's unused balance is not paid back by 9Router: the gateway records a signed `refund_due` receipt
  when the session closes or expires, and the operator pays it out. A session left open simply expires.
- Session balances are shared by concurrent jobs, so Request details show the balance after the job, not
  the cost of each job.
- The wallet API needs a real dashboard login (a session cookie), also when "require login" is off.
- Anyone with access to the 9Router data folder and the machine can spend within the caps; keep caps low.
- The wallet lock is process-local. Run exactly one 9Router process per `NETWORK_WALLET_DIR`; multi-process deployments need an OS-backed lock or transactional store before they can share a wallet safely.
- On Windows, Node's `chmod(0600)` does not create a private DACL. The wallet module currently relies on the parent data directory's inherited ACL and does not verify it. Keep `NETWORK_WALLET_DIR` inside a user-private application-data directory; explicit Windows DACL enforcement remains an open security task.

## Troubleshooting

| Error code (HTTP 402 to the client) | Meaning / fix |
|---|---|
| `nexus_pay_disabled` | switch **Allow paid jobs** on |
| `nexus_pay_not_pinned` | pin the gateway's quote key on the Network Wallet page |
| `nexus_pay_untrusted_quote` | the quote is not signed by the pinned key: the gateway key changed or someone is in between; check with the operator before re-pinning |
| `nexus_pay_budget` | price above the per-request cap, or the daily cap is used up |
| `nexus_pay_history_full` | 1,000 spend records cannot be safely pruned without losing current-day or unresolved entries; reconcile old unconfirmed payments and retry after the history can be safely compacted |
| `nexus_pay_passport_expired` | the end date passed; set a new one |
| `nexus_pay_no_chain` | the gateway accepts none of your ticked chains |
| `nexus_pay_bad_quote` | the gateway sent a malformed quote, or one for another model or another deposit |
| `nexus_pay_session_off` | the connection uses prepaid sessions but the session deposit is 0; set one |
| `nexus_pay_session_refused` | the gateway did not offer a deposit quote (old gateway, or sessions not enabled there); nothing was paid |
| `nexus_pay_session_open_failed` (502) | the deposit was sent but no valid session came back; it stays counted against the caps, check the gateway's receipts |
| `budget_exceeded` (from the gateway) | the job's price is above your per-request cap |

## Test evidence

`tests/unit/nexus-pay.test.js` now includes coverage for fsync-backed private writes, oversized/symlinked state files, current-day history caps, monotonic reservation transitions, bounded prepaid sessions, and sealing-key removal, in addition to gateway vectors, signature recovery, passport rules and fake-gateway payment round trips. The expanded targeted suite has not yet produced a verified CI result; do not treat the new tests as passing until the run completes.

`tests/unit/nexus-pay-session.test.js` (7 tests, NSR-33d): deposit quote rules, deposit vs. caps, deposit
setting validation, and the executor against a fake gateway: one deposit for several jobs with
`X-P2P-Budget`, close + reopen when used up, nothing paid when sessions are off, the gateway is unpinned or the
quote is for another deposit. Run 2026-12-21: 64/64 across the four nexus test files; full suite 5311 pass /
51 fail (baseline 5304 / 51, same failures).

`tests/unit/nexus-pay-solana.test.js` (7 tests, 2026-12-21): the built transaction is byte-identical to one
built with `@solana/web3.js` 1.x and `@solana/spl-token` 0.4 for the same inputs
(`tests/fixtures/nexus-pay/solana-vector.json`); owner signature verifies; associated token address and HKDF
address checks; bad fee payer, token program, mint and RPC URLs are refused.
