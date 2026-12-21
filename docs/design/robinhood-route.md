# Robinhood Route: Policy Enforcement & Roadmap Plan

- **Issue:** `Refs #123`
- **Status:** Planning / design artifact only (**no production code changed, no route enabled, no live traffic cut over**)
- **Related:** GitHub gate (`#66`), direct-bind ruling (`#107`), direct-bind enable gate (`#110`), approval-plane decision (`docs/design/direct-bind-approval-plane.md`)

> [!IMPORTANT]
> This document authorizes design review and issue-splitting only. It does **not** decide the three open owner questions in Section 7, and it does **not** authorize setting `enabled = true` in any environment or cutting live traffic over. Enablement remains an owner-confirmed, deploy-level step gated by all six prerequisites in Section 8.

## 1. Context & Why

Today, guardrails for the Robinhood Trading MCP (`https://agent.robinhood.com/mcp/trading`) run inside the connector's own `client.py`, on the same host as the agent that calls it:

- An in-process `ALLOWED_TOOLS` allowlist (reads plus `review_equity_order` preview).
- A trade gate (`check_trade_gate`) that fetches `get_accounts` live before any order and requires the target account to be the single account flagged `agentic_allowed`.
- Strategy rules (position caps, day-loss breakers, cash floor, ladders) one layer up in the engine's versioned `rules.yaml`.

Checks executing inside the caller's own process are self-discipline, not enforcement: a modified, misconfigured, or replaced client removes them. Moving the boundary into Sentinel — caller invokes direct-bind Sentinel with verified caller identity, Sentinel evaluates static policy, and only allowed requests are forwarded to Robinhood MCP — provides an **external enforcement boundary**, following the same rationale as the GitHub gate (`#66`) and the direct-bind ruling (`#107`).

## 2. Policy Placement Matrix

Sentinel evaluates static, per-request policy without live portfolio state. Stateful trading logic remains in the engine/client.

| Rule / Control | Layer | Rationale |
|---|---|---|
| **Tool allowlist** (`get_*` reads, `search`, `review_equity_order`, plus explicitly granted equity order tools) | **Move to Sentinel** | Static, route/identity-shaped; ungranted tools (~87 exposed total, including options, crypto, watchlist/alert writes, transfers, account management) are refused with `423` before reaching Robinhood. |
| **Account pin** (`account_number` on `place_equity_order` / `cancel_equity_order`) | **Move to Sentinel** | Externally enforces that orders target only the agentic account. Mechanism (a) vs (b) is pending owner decision (Section 7). |
| **Optional static hold bounds** (e.g., notional cap, non-pinned symbol) | **Sentinel (opt-in only)** | Static request-body predicate; **off by default** (see Sections 4 & 7). |
| **Position caps** (single-name ≤50%) | **Stay in engine / client** | Depends on live portfolio state and existing holdings. |
| **Cash floor** (15–25%) | **Stay in engine / client** | Requires live account balances and committed expressions. |
| **Day-loss breakers** (−3% soft / −5% hard) | **Stay in engine / client** | Stateful intraday P&L tracking across ticks. |
| **Cumulative stop** (−20%) | **Stay in engine / client** | Stateful cumulative drawdown tracking. |
| **Ladder tiers, watchlists, judge layer** | **Stay in engine / client** | Strategy state and decision logic, not request-shape authorization. |

Sentinel gates the *class* of action (whether a given tool call on the pinned account may pass). The engine decides *whether this order, now, at this size*.

## 3. New `ap-core` / `ap-proxy` Machinery Design

Existing `ap-core` and `ap-proxy` primitives already cover passthrough routing, body inspection, and fail-closed refusal. Two new capabilities are needed for the Robinhood MCP route.

### 3.1 JSON-RPC `tools/call` Classifier (in `ap-core`)

MCP calls are `POST` requests to a single endpoint where the tool name lives inside the JSON-RPC body (`method: "tools/call"`, tool name at `params.name`, arguments at `params.arguments`). This is the direct analogue of the existing GraphQL root-field classifier:

- **`crates/ap-core/src/config.rs`**
  - Existing `Grant` (`config.rs:790-811`) has `body_predicates: Vec<BodyPredicate>` (`config.rs:757-764`, supporting `BodyOp::Eq` and `BodyOp::Exists` with type-sensitive `BodyValue` scalars) and `graphql_mutations: Vec<String>` (`config.rs:810`).
  - Existing validation requires `decision` to be set explicitly on classification-bearing grants (`config.rs:1808-1812`), restricts `graphql_mutations` to passthrough `POST` routes (`config.rs:1761-1763`, `1850-1856`), and rejects overlapping entries on overlapping paths (`config.rs:1686-1693`).
  - New grant field (name to be finalized in the implementation issue, e.g. `mcp_tools` / `jsonrpc_tools`): mirrors `graphql_mutations` validation (passthrough `POST` only, explicit `decision`, no ambiguous overlaps) and composes with `body_predicates` over `/params/arguments/...` (e.g., `/params/arguments/account_number` for the account pin under Option (a)).
- **`crates/ap-core/src/policy.rs`**
  - Existing `Snapshot::needs_body_inspection` (`policy.rs:159-176`) buffers the body only when a matching grant carries `body_predicates` or `graphql_mutations`, preserving zero-copy streaming elsewhere (`crates/ap-proxy/src/passthrough.rs:879`). Extend this predicate to include the new JSON-RPC tool classifier field.
  - Existing `Snapshot::evaluate_verdict_with_body` (`policy.rs:191-285`) runs `eval_body_predicates` (`policy.rs:418-442`, using `parse_json_no_dup_keys` to reject duplicate keys) and `eval_graphql_grant` (`policy.rs:535`).
  - **Key behavioral difference from GraphQL:** in `evaluate_verdict_with_body`, GraphQL/body parse errors fail closed to `Verdict::Hold`. For the Robinhood MCP route, **any unclassifiable tool call** (malformed JSON, missing/non-string `method` or `params.name`, duplicate keys, JSON-RPC batch arrays if unsupported, or unknown tool name) **must reject with HTTP `423` (`Code::NoGrant` / `outcome::passthrough_outcome` → `(423, Decision::Denied)`, `crates/ap-core/src/outcome.rs:33-36`), never `Hold`**. An MCP call Sentinel cannot name must not generate approval cards at 15-second tick cadence.
- **`crates/ap-core/src/github.rs` (pattern reference)**
  - `classify_request` (`github.rs:23`) provides the precedent for structured action classification and audit metadata extraction. A sibling module (e.g., `crates/ap-core/src/mcp.rs` or `jsonrpc.rs`) can extract the classified tool name and safe metadata (never raw secrets or caller keys) for audit records.

### 3.2 Streamable HTTP MCP / SSE Response Passthrough & `Mcp-Session-Id`

Robinhood Trading MCP uses Streamable HTTP MCP, which may return `text/event-stream` (SSE) responses and carry session correlation headers such as `Mcp-Session-Id`.

- **Existing passthrough path (`crates/ap-proxy/src/passthrough.rs`):** already streams response bodies via `audited(upstream.bytes_stream(), audit, deadline, idle)` (`passthrough.rs:1016-1027`) with `upstream_idle_secs` and `request_deadline_secs`.
- **Existing header handling (`crates/ap-core/src/headers.rs`):** `strip_request_headers` (`headers.rs:35-54`) removes `HOP_HEADERS` and `AUTH_HEADERS` while keeping `pass_headers` and unrelated headers.
- **Spec to lock in during the child implementation issue (not assumed from REST routes):**
  - Confirm whether `Mcp-Session-Id` is forwarded verbatim on requests and responses, and whether session IDs are logged/hashed (never treated as authorization).
  - Verify `text/event-stream` framing, flush behavior, and timeout interaction between `upstream_idle_secs` / `request_deadline_secs` and long-lived or bursty SSE streams.
  - Confirm allowed `Content-Type` / `Accept` headers for Streamable HTTP MCP requests (`application/json`, `text/event-stream`).
  - Confirm whether JSON-RPC notifications (no `id`), `initialize`, `tools/list`, or batch arrays are permitted or rejected.

## 4. Gate Conditions (Pass / Gate / Reject)

Following the GitHub route's allow / hold / refuse-by-absence shape:

| Decision | HTTP / Header | Matches | Notes |
|---|---|---|---|
| **Pass (Allow)** | Forwarded upstream | Granted `get_*` reads, `search`, `review_equity_order` (non-executing preview), and `place_equity_order` / `cancel_equity_order` **when the account pin matches**. | **Per-order approval is NOT reintroduced by default.** The owner revoked per-order approval on 2026-12-16 for the agentic account (risk capped at funds placed there); this migration must not silently reimpose it. |
| **Gate (Hold)** | Telegram approval card (async/blocking hold) | **Opt-in only — none enabled by default.** Candidate predicates: static notional cap on order body, or first order in a symbol not on a pinned list. | Running allow/reject-only (zero hold rules) is a valid configuration to record explicitly before enablement. |
| **Reject** | **`423`**, `X-AP-Decision: denied` (`outcome::passthrough_outcome`, never forwarded) | Every non-granted tool (options, crypto, watchlist/alert writes, transfers, account management), any order naming a non-agentic account, and **any unclassifiable JSON-RPC / MCP call**. | Never falls back to `Hold`; never forwarded to Robinhood. |

## 5. Fail-Closed & Recovery Semantics

1. **No direct-call fallback:** If Sentinel is unreachable, times out, or returns `423` / `401` / `503`, the Robinhood client **must not** fall back to calling `https://agent.robinhood.com/mcp/trading` directly. The production client build running post-cutover must contain no silent bypass path.
2. **15-second tick halt:** On trade calls, the engine's 15-second tick treats Sentinel-down as a halt for order actions (skip, log, alert via existing watchdog path), matching the engine's existing fail-closed breakers.
3. **Read-only traffic also routes through Sentinel:** Once cut over, monitoring traffic (5-minute position guard, hourly news sentinel, daily health check) uses the same Sentinel boundary — one enforcement point, no side channel.
   - **Accepted tradeoff:** A Sentinel outage blinds monitoring as well as trading.
   - **Watchdog requirement:** The watchdog must distinguish **"Sentinel down"** from **"market quiet"** so outages are visibly alerted, not silently treated as idle ticks.
4. **Post-outage recovery:** After a Sentinel outage window, the engine must **re-sync live positions and open orders** before resuming order actions, so it never acts on stale state accumulated during the gap.

## 6. Topology Sketch

The final host placement and caller-identity binding are pending owner decision (Section 7). The diagram below captures the target request flow and trust boundaries referenced in `#123`:

```mermaid
flowchart LR
    subgraph MuseVM["Muse VM (engine + Robinhood client)"]
        Engine["Trading Engine\n(strategy rules.yaml,\n15s tick, watchdog)"]
        Client["Robinhood MCP Client\n(no direct fallback)"]
        Engine --> Client
    end

    subgraph SentinelHost["Sentinel Host (placement TBD — Sec 7)"]
        Listener["Direct-bind TLS Listener\n([direct_bind], #107/#110)\nCaller key primary +\nWhoIs where supported"]
        Policy["ap-core Policy Snapshot\nJSON-RPC tools/call classifier\n+ account pin"]
        Audit["Audit Sink\n(peer, caller id, tool,\npin decision; no secrets)"]
        Listener --> Policy
        Policy --> Audit
    end

    RH["Robinhood Trading MCP\nhttps://agent.robinhood.com/mcp/trading\n(upstream OAuth forwarded)"]

    Client -- "HTTPS + Caller Key\n+ Upstream OAuth\n(+ Mcp-Session-Id)" --> Listener
    Policy -- "Allowed & pinned only" --> RH
    Policy -. "423 denied (ungranted /\nwrong account / unclassifiable)" .-> Client
```

## 7. Open Questions — Pending Owner Decision

> [!WARNING]
> All three items below are **NOT DECIDED**. This plan records the options, tradeoffs, and `#123`'s recorded recommendations without committing to a choice.

| # | Question | Status | Options & Tradeoffs | `#123` Recommendation |
|---|---|---|---|---|
| 1 | **Topology & identity binding** | **NOT DECIDED** | Muse VM is currently client-only on the tailnet. Must decide: (i) which host runs Sentinel for this route, (ii) how Muse VM reaches `[direct_bind]` TLS (and whether `tailnet` WhoIs applies end-to-end on that path), and (iii) exact caller-identity binding (caller key primary + WhoIs `StableID` where supported). | Diagram & lock down before splitting deployment/E2E issues (no single host presumed here). |
| 2 | **Account pin mechanism** | **NOT DECIDED** | **(a) Static config pin** (owner-provisioned in Sentinel config): simple, fully external, no pre-forward credential use; requires config update if the agentic account changes. **(b) Sentinel-side live `get_accounts` resolution**: mirrors current client check, zero pin drift; requires Sentinel to hold/use the upstream credential pre-forward, larger machinery and failure surface. | **(a) for the first cut**, retaining the client's live `get_accounts` check during transition (defense in depth, removable later by owner decision). |
| 3 | **Day-one hold rules** | **NOT DECIDED** | **None (allow/reject only):** matches the 2026-12-16 owner ruling (no per-order approval). **Opt-in static hold predicates:** e.g., notional cap or first order in a non-pinned symbol → Telegram approval card. | Owner choice to record explicitly before enablement, not during. |

## 8. Enable Prerequisites Gate

Modeled on the `#110` direct-bind enable gate. **All six prerequisites must pass before `enabled = true` in any environment:**

1. **Classifier & account-pin implementation + tool-matrix test:** JSON-RPC `tools/call` classifier and account-pin enforcement implemented and panel-reviewed, with a test covering **every one of the ~87 tools** explicitly classified as pass, gate, or reject (zero unclassified).
2. **Read-path E2E (scratch config):** Full read matrix through Sentinel behaves identically to the direct client; audit logs record caller identity and tool name per call (zero raw keys/tokens).
3. **Order-path E2E (owner present):** One minimal real equity order through Sentinel (place + verify + cancel path); audit record shows peer/caller identity, tool name, and account-pin decision end to end.
4. **Fail-closed & hot-reload drills:** Sentinel killed mid-session → engine halts orders with no direct-call fallback present in the running client build; hot-reload revocation (identity disabled or `enabled = false`) stops trade calls without a restart.
5. **Runbook complete:** Covers approved topology, direct-bind reachability, credential placement (upstream OAuth stays forwarded; caller key provisioned personally by owner), and rehearsed rollback (repointing client config back to the direct endpoint).
6. **Owner confirmation to enable:** Explicit owner sign-off given against the evidence from items 1–5 (same standard as `#110`).

## 9. Proposed Issue-Splitting Plan

These child issues are **proposed only and have NOT been opened yet**. Split execution waits for owner sign-off on Section 7.

### Dependency DAG

```mermaid
flowchart TD
    D["Owner Decisions (Sec 7):\nTopology, Pin (a) vs (b), Hold rules"]
    I1["1. JSON-RPC tools/call classifier\n(ap-core config + policy)"]
    I2["2. Streamable HTTP / SSE &\nMcp-Session-Id passthrough spec + tests"]
    I3["3. Robinhood ~87-tool matrix\n& example policy config"]
    I4["4. Client integration:\nfail-closed, no fallback, outage re-sync"]
    I5["5. Read-path E2E\n(scratch config + audit check)"]
    I6["6. Fail-closed & hot-reload drills\n+ watchdog Sentinel-down alert"]
    I7["7. Order-path E2E\n(owner present) + Runbook"]
    G["Enable Gate (Sec 8 #6):\nOwner confirmation"]

    D --> I1
    D --> I2
    D --> I4
    I1 --> I3
    I1 --> I5
    I2 --> I5
    I3 --> I5
    I4 --> I6
    I5 --> I6
    I5 --> I7
    I6 --> G
    I7 --> G
```

### Proposed Child Issues

| # | Proposed Title | Scope IN | Scope OUT | Acceptance Criteria | Depends On |
|---|---|---|---|---|---|
| 1 | `ap-core: JSON-RPC tools/call classifier & account-pin predicates` | Add JSON-RPC tool-name grant field to `config.rs`/`policy.rs`, extend `needs_body_inspection`, reject unclassifiable/ambiguous bodies with `423` (`Code::NoGrant`), compose with `body_predicates` on `/params/arguments/*`, emit safe tool metadata in audit. | No Robinhood route enabled; no live `get_accounts` resolution unless Option (b) is chosen; no client changes. | Unit & negative tests pass: valid granted tool passes, ungranted/malformed/duplicate-key/batch returns `423` (never `Hold`), overlapping grants rejected at config load. | Owner decision #2 |
| 2 | `ap-proxy: Streamable HTTP MCP / SSE & Mcp-Session-Id passthrough spec and tests` | Lock in `Mcp-Session-Id` request/response forwarding, `text/event-stream` streaming/idle-timeout behavior, `Content-Type`/`Accept` rules, notification/batch handling; add integration tests against a mock MCP server. | No changes to existing REST/GraphQL/sidecar routes; no real Robinhood calls. | Spec recorded in docs + mock-server tests pass for JSON and SSE responses, session-header roundtrip, and idle/deadline timeouts. | Owner decision #1 (minor) |
| 3 | `policy: Robinhood ~87-tool allowlist matrix & example config` | Enumerate all ~87 Robinhood MCP tools as pass / gate (if any) / reject; add non-enabled example config snippet and automated exhaustiveness test. | No real account number or caller key committed; `enabled = false` only. | Every tool in the captured schema snapshot has an explicit test assertion; zero tools unclassified; config loads cleanly with `ap-core`. | #1, Owner decisions #2 & #3 |
| 4 | `client/engine: route Robinhood MCP through Sentinel, fail-closed & re-sync` | In the Robinhood connector/engine repo: point all traffic (trades + read-only guards) at Sentinel, remove silent direct fallback, halt 15s tick on Sentinel-down, add post-outage position/order re-sync before resuming orders. | No live cutover; rollback config remains available. | Automated tests prove: no direct fallback on `423`/`503`/timeout, tick halts order actions while Sentinel is down, re-sync runs before first post-outage order. | Owner decision #1 |
| 5 | `e2e: Robinhood read-path through Sentinel (scratch config)` | Execute full read matrix (`get_*`, `search`, `review_equity_order`) through Sentinel against real endpoint with scratch config; verify audit lines contain caller identity + tool name without secrets. | No equity orders placed; no production traffic cut over. | Read responses match direct client; ungranted tool probes return `423`; audit check clean (zero raw tokens/keys). | #1, #2, #3, Owner decision #1 |
| 6 | `drills: Robinhood fail-closed, hot-reload revocation & watchdog visibility` | Run kill-Sentinel mid-session drill and hot-reload revocation (`enabled = false` / identity disabled) drill; verify watchdog distinguishes Sentinel-down from market-quiet. | No live order execution. | Evidence attached showing orders halted, outage alerted distinctly from quiet ticks, and revocation taking effect without restart. | #4, #5 |
| 7 | `e2e + runbook: Robinhood order-path E2E (owner present) & enable runbook` | With owner present, execute one minimal real order (place + verify + cancel) through Sentinel; capture full audit chain; write runbook covering topology, credential placement, and rehearsed rollback. | Does **not** enable the route permanently or flip `enabled = true` in production config without item 6 owner sign-off. | Complete audit trail (peer/caller id, tool, pin decision, no secrets) + reviewed runbook with rehearsed rollback. | #5, #6, Owner approval |
