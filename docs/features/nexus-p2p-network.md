# NEXUS P2P Network provider (`nexus-p2p`)

## Overview

Lets 9Router send requests to a [nexus-p2p-network](https://github.com/Shatoshinakamoto/nexus-p2p-network)
gateway: a decentralized network of peer nodes behind one OpenAI-compatible endpoint. Any 9Router client
(Claude Code, Codex, Cursor, IDEs) can then use network models like any other provider, and can choose
**where** a request runs (tier, engine lane, trust level, split-model pool) without new 9Router UI.

This is the fork's own implementation. The 9router tab inside NEXUS Engine is a separate product with its
own network support (plan id NSR-40..42); nothing here is shared with it.

Full cross-app plan (selection everywhere, free/paid with a crypto allowance, pooled small-device tiers):
nexus-p2p-network `docs/features/network-selection-and-9router-plan.md`.

## How it works

```mermaid
flowchart LR
  C[Client] -->|model nexus-p2p/qwen2.5:7b#tier=apex| R[9Router chat handler]
  R --> E[NexusP2pExecutor]
  E -->|strip #selector, add X-P2P-* headers, Bearer key| G[Gateway /v1/chat/completions]
  G --> N[Peer node in tier apex]
```

| File | Role |
|---|---|
| `open-sse/services/nexusP2p.js` | selector parser, header mapping, gateway URL rules, catalogue (`/v1/models`, `/v1/combos`) |
| `open-sse/executors/nexus-p2p.js` | executor: URL, body model, headers, local 400 on bad input |
| `open-sse/providers/registry/nexus-p2p.js` | provider entry (aliases `p2p`, `nexus-network`) |
| `open-sse/services/nexusAgentRuns.js`, `src/sse/handlers/nexusAgentRuns.js`, `src/app/api/v1/agents/runs/` | agent runs: request rules, handler, routes |
| `open-sse/services/nexusP2pAuth.js` | sign-in with an account: lookup, PKCE, code exchange, renewal, sign-out |
| `src/lib/oauth/utils/nexusP2pSignIn.js`, `src/app/api/oauth/nexus-p2p/sign-in/route.js`, `src/shared/components/NexusP2pAuthModal.js` | sign-in: local listener and saving, dashboard route, window |
| `src/app/api/providers/[id]/models/route.js` | live catalogue from the gateway, tiers shown in names |
| `src/app/api/providers/validate/route.js` | "Check" button: `GET {gateway}/v1/models` with the key |
| `src/app/(dashboard)/dashboard/providers/[id]/AddApiKeyModal.js` | Gateway URL + routing defaults fields |

### Selector grammar

`<model>#key=value,...` (also the "Routing defaults" field, without the model):

| Key | Values | Sent to the gateway as |
|---|---|---|
| `tier` | 1-8 tier names joined by `|`, tried in order (gateway default tiers: `edge`, `mid`, `apex`) | `X-P2P-Route: custom:t1[/lane],t2...`; one tier also as `X-P2P-Cluster: <tier>`, which works on gateways that have engine routing off |
| `engine` | `auto`, `ollama`, `nexus`, `nexus-proxy`, `nexus-native`, `nexus-slice`, `mixed` | `X-P2P-Engine-Policy` (and inside each tier step when allowed there) |
| `route` | `climb-up` (smaller tiers first), `climb-down` (larger first) | `X-P2P-Route` |
| `mode` | `climb`, `tiered` | `X-P2P-Mode` |
| `trust` | `public`, `trusted`, `private` (the gateway can only raise the key's minimum) | `X-P2P-Trust` |
| `distributed` or `pool=distributed` | the split-model pool | `X-P2P-Cluster: distributed` |

Precedence: model suffix > X-P2P-* headers the client sent to 9Router (`X-P2P-Engine-Policy`, `-Mode`,
`-Trust`, `-Route`, `-Cluster`) > the connection's routing defaults. `tier` and `route` exclude each other;
`distributed` excludes both. `#` cannot occur in gateway model ids, so it never collides with a name.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Header injection through model text or client headers | allow-list parse; header values rebuilt from tokens, never copied | CWE-20, CWE-113, ASVS V5.1.3 |
| Key sent in clear to a remote gateway | plain `http` refused unless the host is loopback | CWE-319, NIST SC-8 |
| SSRF / odd schemes, key replay on redirect | `http(s)` only, no userinfo/query, `redirect: "error"` on catalogue and check calls | CWE-918 |
| Hostile gateway catalogue rendered in the dashboard | ids and tier names re-checked with the gateway's own patterns, max 2000 rows | CWE-79 |
| Hostile combo list | only ids matching `combo:[a-z0-9-]{1,32}` pass, max 200; the owner's free-text description is not used | CWE-79, CWE-770 |
| Bad input causing retries/fallback storms | refused locally with HTTP 400 `nexus_p2p_selector`; nothing sent upstream | fail closed |
| Another page or program finishes the sign-in, or replays its answer | 256-bit state, PKCE S256, issuer check, one use, 10 minutes, listener on `127.0.0.1` only with a Host check | CWE-352, CWE-294, CWE-350, RFC 8252, RFC 9207 |
| Tokens of a sign-in leak | verifier and tokens stay on the server, no redirects followed, never logged; the access token works for one gateway and 5 minutes | CWE-532, CWE-601, NIST AC-6 |
| A copied refresh token | it changes at every use; an old one that comes back ends the session. 9Router never sends a spent one, also not from parallel requests | RFC 9700 4.14.2 |
| A removed connection stays signed in | removing it ends the session at the account service | CWE-613 |
| Reflection in errors | refusal texts are fixed and never echo input | CWE-209 |

The API key and the tokens of a sign-in are stored and sent like those of every other 9Router provider (Bearer header only).
Following these practices does not by itself make a deployment compliant with any standard.

## How to use it

1. Run or reach a gateway (default `http://127.0.0.1:8080`; remote gateways need `https://`).
2. Dashboard → Providers → **NEXUS P2P Network** → Add: name, API key (from the gateway), gateway URL,
   optional routing defaults such as `trust=trusted,engine=nexus-native`. Press **Check**.
3. Use models as `nexus-p2p/<model>` (or `p2p/<model>`), for example:

```bash
curl http://localhost:20128/v1/chat/completions -H "Authorization: Bearer $NINEROUTER_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"nexus-p2p/qwen2.5:7b#tier=mid|apex,engine=nexus-native","messages":[{"role":"user","content":"hi"}]}'
```

Other examples: `nexus-p2p/combo:auto` (gateway's own combo), `nexus-p2p/llama3.1:8b#route=climb-up`
(cheapest tier first), `nexus-p2p/big-model#distributed`. A client can instead send
`X-P2P-Trust: private` to 9Router and it is forwarded after validation.

4. **Pick a tier from a list (NSR-5).** Clients that can only choose a model name (no headers, no typing) see
   extra picker rows: `<model>#tier=<tier>` for every tier the gateway says serves that model, and
   `combo:auto#route=climb-up`, `combo:auto#route=climb-down`, `combo:auto#distributed`. At most 300 extra rows
   are added; embedding models get none. The selector part is checked again when a request uses it.
5. **Change settings later (NSR-2).** Providers → the connection → Edit: gateway URL, routing defaults and
   Free/Paid. The dialog runs the same URL and selector checks as the executor and refuses to save a bad value.
6. **See who served an answer (NSR-3).** Usage → Request details shows a **NEXUS network** box with the gateway's
   job id, served model, tier and combo (from `X-P2P-Job-Id`, `X-P2P-Served-Model` or on older gateways
   `X-P2P-Combo-Model`, `X-P2P-Served-Tier`, `X-P2P-Combo`), the engine kind for
   non-streamed answers (`served_model_engine`), and for paid jobs the cost, chain and receipt id. The console log
   gets one `NEXUS-P2P job=… model=…` line. Values must match `[A-Za-z0-9._:/@+=-]{1,128}` or are dropped
   (CWE-117 log injection, CWE-400).
7. **Pick a gateway combo or "auto" (NSR-4).** The model list also shows every combo your key may use
   (`combo:<name>`, read from `GET {gateway}/v1/combos`) and `auto`, where the gateway picks the model. A gateway
   older than that route simply shows its models and `combo:auto`.
8. **Fall back to the network when a cloud key runs out (NSR-6).** Dashboard → Combos → create one with the
   strategy *fallback* and list the cloud model first, then the network model:

   ```
   openai/<your model>
   nexus-p2p/qwen2.5:7b#tier=mid
   ```

   When the first answers 429 (limit) or 402 (no quota left), 9Router sends the same request to the network. Your
   prompt then reaches a peer: add `,trust=trusted` or `,trust=private` to the network model if that matters.

9. **Start agent runs (NSR-7).** An agent run is a model that works on a gateway project in several steps with the
   project's tools. See below.

### Sign in with an account

Instead of a pasted key, for gateways that accept universal accounts (`GATEWAY_ACCOUNTS_ACCEPT=on`):

1. Providers → **NEXUS P2P Network** → **Sign in with account**. Type the gateway's address and press **Continue**.
2. 9Router asks the gateway (`GET /v1/sign-in`) for its id and account service and shows both. Go on only if you know the
   gateway and trust the account service. An older gateway can't answer; then type the two values its operator gave you.
3. Press **Sign in** and finish in the browser. 9Router tries the gateway once and saves the connection.

9Router asks only for the permissions `chat` and `missions` (agent runs). The access token lives 5 minutes and is renewed by
the next request that needs it, so an unused connection makes no calls. Signing in again with the same account updates the
same connection. **Reconnect** in the edit window does that for one connection.

If 9Router runs on another computer than your browser, the browser shows an error at the end because the answer goes to
`127.0.0.1`. Copy its whole address into the field of the sign-in window.

The account service must know the client `9router` (nexus-p2p-network from 2026-12-26 on).

### Agent runs

The gateway must have agent runs on (`GATEWAY_AGENT_RUNS`) and hold the project; the connection's gateway key needs
access to it. API only, there is no dashboard page for runs.

```bash
curl http://localhost:20128/v1/agents/runs -H "Authorization: Bearer $NINEROUTER_KEY" -H "Content-Type: application/json" \
  -d '{"project_id":"<project id>","model":"nexus-p2p/qwen2.5:7b#trust=trusted","tools":["read_file"],
       "messages":[{"role":"user","content":"Summarize README.md"}]}'
```

| Route (under `/v1/agents/runs`) | Use |
|---|---|
| `POST` (no id) | start; answers 202 with the run's `id` |
| `GET` (no id), `?limit=1..200` | your runs, newest first; `incomplete: true` when a gateway did not answer |
| `GET /{id}` | state, token use and, at the end, `result` |
| `GET /{id}/events` | event stream; continue with `Last-Event-ID` or `?after=` |
| `GET /{id}/tools`, `GET /{id}/artifacts` | tool calls and their outcome; files the run kept |
| `GET /{id}/approvals`, `POST /{id}/approvals` | the write call that waits, and your decision (`approval_id`, `decision`, `arguments_sha256`) |
| `POST /{id}/cancel` | stop the run (send `Content-Type: application/json`) |

- **Fields:** `project_id`, `model`, `messages`, `tools`, `bundle`, `max_steps`, `max_tool_calls`, `timeout_s`,
  `approval_timeout_s`, `keep_artifacts`, `temperature`, `max_tokens`, `context`, `os`, `licence`; their meaning is in the
  gateway's `docs/features/agent-runs.md`. Anything else is a 400.
- **Selector:** `trust` and `engine` (`auto`, `ollama`, `nexus-proxy`). The gateway picks the tier of a run itself, so
  `tier`, `route`, `mode` and `distributed` are refused, also when they come from the connection's routing defaults.
- **Log and usage:** 9Router follows each run in the background, writes a `NEXUS-RUN run=… #7 tool.started` line per
  event, and counts the tokens in Usage and against the key's limits when the run ends. This uses one of the four event
  streams the gateway allows per key. A run that ends while 9Router is off is counted when its client next asks for it.
- **Several gateways:** connections are tried in order until one knows the project.

**Security of agent runs**

| Threat | Control | Reference |
|---|---|---|
| Client A reads, approves or stops client B's run (the gateway sees one key for all) | 9Router stores who started a run; everyone else gets the same 404 as for an unknown id | CWE-639, OWASP API1 |
| Client uses the accounts or runs that belong to the shared gateway key | `connectors`, `connector_*`, `tool_shares`, `parent_run` and `spawn_agent` are refused | CWE-441 |
| Another website starts or approves a run through the browser | no CORS headers, `application/json` required | CWE-352 |
| Prompts, answers or file text in the log | only run id, event number and checked event name are written | CWE-532, CWE-117 |
| Paused or expired key | refused, also where 9Router doesn't require keys | NIST AC-3 |

**SECURITY note:** everyone who uses 9Router without a key on this machine counts as one client, so they share their runs
and can approve each other's file changes. Turn on *Require API key* and give each client its own key if that matters.

## Dependencies

No new packages. Uses Node's `URL` and `fetch`. CVE check: not applicable (no dependency change, 2026-12-19).

## Limitations & known risks

- The engine kind of a **streamed** answer is not recorded (it arrives in the last stream chunk); job id and
  served model are.
- **A list of tiers (`tier=mid|apex`) is ignored by a gateway whose operator left engine routing off**: the request may
  then run on any tier (seen 2026-12-26). One tier is always kept. The request details show the tier that answered.
- `auto` can't be used on a *Paid* connection: the gateway refuses it (400), because the price depends on the model.
- Agent runs are not paid from the Network Wallet. 9Router remembers the newest 1,000 runs; older ones answer 404.
- A key's spending limit is checked when a run starts, and its tokens are counted at the end, so one run can pass the
  limit. Bound it with `max_steps`, `max_tokens` and `timeout_s`.
- A client `X-P2P-Route: custom:...` header keeps only the tier names of each step, not per-step lanes.
- LAN gateways over plain `http` are refused by design; put them behind TLS.
- Paid jobs: see `docs/features/network-wallet.md` (NSR-32). Solana/Sui payments are not built yet (NSR-36).
- **A gateway names itself.** Its id and account service are its own claim. A hostile gateway could name another gateway's id
  and would then receive a 5-minute token for that gateway. That is why the window shows both values first.
- If the connection to the account service breaks in the middle of a renewal, the service may count the next try as a copied
  token and end the session. Sign in again then.

## Troubleshooting

| Symptom | Fix |
|---|---|
| 400 `nexus_p2p_selector` | fix the `#...` part or the saved routing defaults; the message names the key |
| "must use https unless it is on this machine" | use `https://` or a loopback address |
| 503 `no_eligible_node` from the gateway | no peer at that trust/tier; widen `tier` or lower `trust` |
| Empty model list | check the key on the gateway (`GET /v1/models` must answer 200) |
| `This gateway does not offer account sign-in` | The gateway is older than `GET /v1/sign-in` or takes no accounts. Use an API key, or type its id and account service |
| Browser: "unknown app or return address" | The account service does not know the client `9router` yet; update it |
| `The account still has its one-time password` | Choose your own password at the account service first |
| `The sign-in has ended` | It was ended or revoked, or its time is over: edit the connection and press **Reconnect** |

## Test evidence

2026-12-26 (NSR-4, NSR-6): `cd tests && npx vitest run unit/nexus-p2p-provider.test.js`, 41 tests pass, among them
the fallback from a cloud provider's 429 and 402 to a local test server that plays the gateway. Also tried by hand
against the nexus-p2p-network gateway (its own code over HTTP, with simulated nodes; branch of its PR 825): the model
list showed `auto` and `combo:fast`; `auto`, `auto#tier=edge`, `combo:fast`, `combo:auto` and `tiny:1b#tier=edge`
answered with the right model and tier in the request log; `good:8b#tier=edge` was refused (503) as no node fits.
Agent runs (NSR-7): `npx vitest run unit/nexus-agent-runs.test.js`, 18 tests pass. By hand against the gateway's own
code with simulated nodes: a run through a running 9Router (`next dev`) with its events, log lines and answer; and a
`write_file` call that waited, was refused to another client (404) and went on after its owner approved it.
Full suite before the agent runs were added: 5370 pass / 38 fail, the same 38 as on the unchanged `master`.

2026-12-19: `tests/unit/nexus-p2p-provider.test.js` (30 tests, incl. a real HTTP round trip to a local server that
records the gateway request). Full suite 2026-12-19: 5291 pass / 51 fail, no test that passed before
fails now (baseline 5284 / 55, checked with a before/after JSON comparison).
- `tests/unit/nexus-p2p-sign-in.test.js` (18 tests): forged and replayed answers, wrong issuer, redirects, parallel renewal,
  sign-out. On 2026-12-26 also by hand in Chromium against the real gateway and account service code with a 20-second token:
  sign-in, refusal of a one-time password, chat, eight requests at once, renewal, removal (session gone at the service).
  Full suite with it: 5392 pass, and the failing tests are exactly those that fail on the unchanged `master`.
