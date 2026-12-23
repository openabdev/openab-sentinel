# Sentinel Gate Design: Structured Gate Events, `libnearpush` Cards, and iOS Phase 2

- **Issue:** `Refs #126`
- **Status:** Design finalized (2026-12-22) — **pilot enablement (`enabled = true` / caller key configuration) is NOT yet authorized**
- **Related:** `openab #1730` (leak incident), direct-bind approval plane (`docs/design/direct-bind-approval-plane.md`)

> [!IMPORTANT]
> This document records the finalized Sentinel Gate architecture only. It does **not** authorize enabling the pilot (`enabled = true`), configuring caller keys, rotating or cutting over live credentials, merging, releasing, or deploying. Pilot enablement requires a separate owner decision after specification and implementation issues are completed.

## 1. Origin & Problem Statement

In **`openab #1730`**, an agent opened an issue on a public repository containing operational details about a P1 node. The owner did not discover the exposure until four days later.

The root cause was structural: agents held direct paths to GitHub without a mandatory, content-aware human approval gate on the request path.

## 2. Core Principles

1. **Mandatory-path enforcement:** Remove direct paths first. Agent credentials may only call Sentinel; real GitHub credentials reside exclusively on Sentinel. Written rules and instructions are not a security boundary.
2. **Two complementary defenses:**
   - **Approval cards** catch *wrong actions* via rapid human-context judgment (for example, `#1730`'s `title × repo` combination).
   - **Deterministic pattern scanning** catches *hidden content* (credentials or infrastructure identifiers embedded in diffs or issue/PR bodies).
3. **Fail-closed by default:** Unreachable clients, unverified decisions, or expired events automatically resolve to **deny**.

## 3. Gate Event Data Model

Finalized with the owner on **2026-12-22 19:58**.

Every gate event reduces to four essential dimensions: **Who (`caller`)**, **Where (`target`)**, **What (`action`)**, and **Content (`payload`)**.

### 3.1 Structured Transport Schema

The transport layer uses a programmatic JSON schema. Every event MUST include at least:

| Field | Purpose |
|---|---|
| `caller` | Authenticated caller identity (agent / node). |
| `target` | Destination repository or external system. |
| `action` | Structured operation (`open_issue`, `edit_issue`, `open_pr`, `merge_pr`, …). |
| `title` | Human-readable action summary / title. |
| `body` / `diff` reference | Reference to the full payload body or diff (kept out of push notifications). |
| `reason` | Single-sentence justification; **requests without a reason are rejected**. |
| `scan` | Deterministic pattern scan summary (**category × count only** — never matched raw values). |
| `risk` | Computed risk tier (`green`, `orange`, `red`). |
| `expiry` | Deadline timestamp; timeout triggers automatic fail-closed deny. |

Illustrative payload shape (exact wire-level schema and validation rules to be frozen in the schema implementation issue):

```json
{
  "id": "evt_01J...",
  "caller": "agent-muse",
  "target": "openabdev/example-public-repo",
  "action": "open_issue",
  "title": "Investigate P1 node timeout",
  "payload_ref": "sha256:...",
  "reason": "Track intermittent P1 health-check latency observed during overnight run.",
  "scan": {
    "risk": "red",
    "hits": {
      "infra_ip": 2,
      "infra_node_name": 3,
      "infra_internal_path": 1
    },
    "escalated": true
  },
  "expiry": "2026-12-22T20:15:00Z"
}
```

### 3.2 Layer Separation & Presentation Themes

- **Policy engine and pattern scanner** consume *only* structured gate events and never touch presentation markup or client themes.
- **Audit log = the event stream itself**, making historical decisions replayable.
- **Presentation separation:** Web and iOS clients only render events and support user-selectable **themes**. A theme is defined strictly as **(field emphasis order + visual style)** over the same underlying event schema.
- **Owner-selected default — Style B ("action-first"):** From the A–D design explorations, the owner selected **Style B**, matching their reading order:
  1. **Action** (primary / most salient)
  2. **Target** (where)
  3. **Caller** (who)
  4. **Content** (title, reason, scan summary, payload reference)

## 4. Deterministic Pattern Tiers (No AI Scanner)

Pattern scanning uses **deterministic regular expressions**, not an AI/LLM scanner. Because the scanned payload is authored by an agent, it can carry persuasive phrasing or prompt injection designed to mislead an AI reviewer; regex rules are deterministic and non-negotiable.

| Tier | Matched Content | Card Behavior |
|---|---|---|
| **Red** (`credential`) | API keys, private keys, tokens, passwords | **Card locked** — swipe-to-approve disabled. Owner must inspect the full content or have the agent revise and resubmit. |
| **Orange** (`infra`) | Concrete IPs, node names, internal filesystem paths, tailnet addresses, and similar infrastructure identifiers | Swipe-to-approve allowed after inspection. |
| **Orange → Red escalation** | Dense simultaneous hits across multiple orange categories (as in `#1730`) | Automatically escalated to **Red** handling (card locked). |
| **Green** | No known pattern matched | Card MUST display **"No hits" (無命中)** — never **"Safe" (安全)**. |

Additional rules for the pattern library:

- **Placeholder allowlist:** Built-in allowlist for known benign examples (e.g., AWS official documentation example keys, RFC 5737 documentation IP ranges) to prevent alert fatigue.
- **Version control:** Rules live in the Sentinel repository under version control; each rule carries a **name**, **tier**, and **test cases**.
- **Output minimization:** Scan results return only **`category × count`**, never the raw matched substring or secret value.

## 5. Channel Architecture: `libnearpush` Embedded in Sentinel

- **Shared Rust crate (`libnearpush`):** Extract the Near Push card layer (card rendering, Web Push, WebSocket sync, and decision endpoint) into a reusable Rust library crate shared by both `nearpushd` and Sentinel — **not a fork**.
- **Single daemon:** Sentinel remains a single daemon, mounting the web module on the tailnet to serve the card UI and decision endpoint.
- **Tailnet-only content plane:** The owner's phone only needs Tailscale connectivity to Sentinel. Push notifications act strictly as a wake-up signal; event details are fetched over the tailnet.
- **Identity verification:** Decisions reuse Sentinel's existing **direct-bind tailnet identity verification** to confirm the request originates from the owner's mobile node.
- **Strict module isolation:**
  - The embedded web module may **only** read pending gate events and write decisions.
  - It **cannot** access GitHub credentials and **cannot** execute upstream actions.
  - Execution is performed exclusively by the gate core after verifying the decision.
- **Existing `nearpushd` unchanged:** The standalone `nearpushd` daemon continues handling existing agent notification workflows untouched.
- **No Telegram:** Telegram is excluded because notifications require extra taps to view details and sensitive payloads would traverse Telegram's servers.

```mermaid
flowchart LR
    Agent["Agent (Sentinel-only key)"] -->|"Gate event request"| Gate["Sentinel Gate Core"]
    Gate -->|"Scan (regex) + policy"| Stream["Event Stream / Audit Log"]
    Gate -->|"Pending events (no creds)"| WebMod["Embedded libnearpush Web Module"]
    WebMod -->|"Wake-up push"| Phone["Owner Phone (Tailscale)"]
    Phone -->|"Fetch details + direct-bind decision"| WebMod
    WebMod -->|"Recorded decision"| Gate
    Gate -->|"Verify decision + use GH creds"| GitHub["GitHub API"]
```

## 6. Long-Term Direction: Native iOS App (Phase 2)

**Motivation:** When the tailnet is unreachable, a tailnet-only Web client cannot reach the owner. APNs does not depend on tailnet connectivity and remains reachable.

> [!NOTE]
> The iOS client direction is approved (owner, 2026-12-22 20:02) with the four product requirements below. Specific APNs credentials, relay deployment, and Secure Enclave enrollment wire formats will be locked in during Phase 2 specification issues.

### 6.1 Transport & Two-Layer Identity Model

- **Minimal APNs payload:** Push notifications carry only minimal metadata (`action` + `target`) — never sensitive body or diff content, because APNs traverses Apple servers. Full event content is fetched only after the app opens.
- **Two-layer identity contract:**
  1. **Device layer (tailnet node identity / direct-bind):** Proves *"this is the owner's phone"*.
  2. **Owner-presence layer (Passkey + Face ID):** Proves *"the owner is present and approves"*.
- **Secure Enclave signed decisions & relay mode:** Decision submission cannot rely solely on tailnet availability. The app signs the decision using a **Secure Enclave device key** and submits it via a thin public relay (e.g., Cloudflare Worker). Sentinel pulls the signed payload and verifies the signature before executing.
  - In **relay mode** (where there is no tailnet source identity), authentication is carried by **passkey assertion + device signature**.
  - The relay sees only the decision and signature — never GitHub credentials and never full event content.
- **Fail-closed:** Delivery failure or timeout still resolves to automatic deny.

### 6.2 Owner-Specified iOS Product Requirements

1. **Login (Passkey + Face ID) & User-Specified Endpoint:**
   - Sentinel is self-hosted; the server endpoint is **never hardcoded**.
   - **Pairing flow:** user enters endpoint → app fetches a well-known config (**RP ID**, **server public key**, **capabilities**) → registers **passkey** + **device signing key** + **APNs token**.
   - Profiles/configuration are **scoped per endpoint** (multi-Sentinel setups are not precluded).
2. **In-App Theme Picker:**
   - Multiple themes are selectable in-app, with **Style B ("action-first")** as the default.
   - Theme definitions are owned by **`libnearpush`**; the app passes the selected **theme ID** to the SPA over the bridge so web and iOS never drift.
3. **Selectable Connection Mode:**
   - **(a) Persistent WebSocket mode:** real-time cards while the app is foregrounded; Sentinel knows the owner is online and suppresses duplicate push notifications (mirrors the **YILAI** presence policy: `online ⇒ no push`).
   - **(b) APNs push mode *(default)*:** no standing WebSocket connection; APNs wakes the app, which then fetches event details.
   - **Background honesty:** iOS kills WebSockets in the background, so persistent WebSocket is strictly a **foreground behavior**; **both modes rely on APNs wake in the background**.
4. **Two-Layer Identity:**
   - Tailnet node identity (device layer) + Passkey/Face ID (owner-presence layer), with relay mode authenticated by passkey assertion + device signature (see Section 6.1).

### 6.3 Phase 2 Hybrid Architecture & JS↔Native Bridge Contract

The Phase 2 iOS app uses a **hybrid shell architecture**: a native iOS host (identity, pairing, APNs/WebSocket delivery) embeds the existing `libnearpush` Web UI (including Style B and future themes) inside a WebView so card rendering stays a single shared codebase across Web and iOS.

The JS↔native action bridge surface is strictly limited to **two methods** (plus passing the selected `libnearpush` theme ID from native into the SPA so web and app share one theme catalog):

| Method | Direction | Responsibility |
|---|---|---|
| `signDecision(eventId, decision)` | JS → Native | Invokes the native layer to sign `(eventId, decision)` using the **Secure Enclave** device key (returning the signature / handling native submission). Private key material never enters JavaScript or WebView memory. |
| `openEvent(id)` | Native ↔ JS | Opens and focuses the specified gate event (`id`) in the hybrid view (e.g., from an APNs notification tap or deep link). |

Bridge security invariants:

- No arbitrary native proxy or general-purpose IPC is exposed to the WebView.
- No GitHub credentials or relay secrets are exposed to JavaScript.
- The WebView cannot execute upstream actions directly; all execution remains in Sentinel Gate Core after signature verification.

## 7. Rollout Order

1. **Remove direct paths:** Route issue/PR creation through the mandatory Sentinel gate first.
2. **Freeze Gate Event schema:** Establish the canonical event JSON schema (foundation for all subsequent work).
3. **Pattern library:** Implement version-controlled deterministic regex rules, placeholder allowlist, and test fixtures.
4. **`libnearpush` card module + Web client:** Extract shared crate, embed in Sentinel with module isolation, and ship the Style B ("action-first") Web theme.
5. **Phase 2 — iOS App + APNs + signed decision relay:** Hybrid iOS shell with the 2-method JS↔native bridge (`signDecision(eventId, decision)` and `openEvent(id)`), minimal APNs wake-up payloads, and Secure Enclave signed relay delivery.

## 8. Current Status & Open Notes

- **Design status:** Finalized in `#126` (2026-12-22).
- **Pilot enablement:** **NOT authorized.** Enabling `enabled = true` and provisioning caller keys require explicit owner approval in a separate step.
- **Child issues:** Implementation / specification issues have not yet been opened.
- **Historical voice note:** `~/workspace/sentinel-gate-design.mp3` (transcript `script.txt` in the same directory) was recorded *before* the Gate Event schema, `libnearpush` embedding, and iOS Phase 2 direction were finalized and therefore omits those three sections.
