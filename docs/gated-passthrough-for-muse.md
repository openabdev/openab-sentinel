# Gated passthrough for Muse

An operator's summary of the Muse gated-passthrough deployment in **OAB Sentinel `v0.2.0`**. Every host, id and hash below is a placeholder. Historical design context is in [muse-gated-passthrough.md](design/muse-gated-passthrough.md) and [muse-async-poll.md](design/muse-async-poll.md); the Sentinel Gate API contract is in [sentinel-gate-api-contract.md](design/sentinel-gate-api-contract.md); direct-bind migration steps are in [direct-bind-migration.md](runbooks/direct-bind-migration.md).

**Gated passthrough** is a route in passthrough mode where the caller's own credential is forwarded. The proxy neither stores nor swaps the caller's upstream credential. Sensitive write requests are held until the owner approves or denies them in the **OAB Sentinel mobile app (iOS / Android)** via Sentinel Gate (or auto-approved by Autopilot when explicitly configured for eligible lower-risk tiers). **Telegram is not used for approvals.**

## 1. Who is who

- **Muse**: the caller. Its helper sends requests through a custom connector. Muse's egress replaces the connector's surrogate with the real upstream token before the request reaches the gate.
- **The gate**: one `auth-proxy` binary (OAB Sentinel) on a user-controlled host, binding the tailnet directly over TLS (`[direct_bind]`) with `oab-tailnet-identity` WhoIs verification and serving the Sentinel Gate mobile API (`sentinel-gate-core`).
- **Upstream**: e.g. Discord (`discord.com`) or GitHub (`api.github.com`).
- **The owner**: approves or denies held requests in the **OAB Sentinel mobile app (iOS / Android)** using device-key / Passkey-backed signed decisions (`POST /api/v1/decisions`), woken by APNs (iOS) or FCM (Android) and synced over WebSocket.

The gate constrains the agent, not the Muse platform. Where Muse holds the real upstream token, Muse (or anyone who compromises it) could call the upstream directly unless direct paths are removed. For GitHub workflows in `v0.2.0`, Sentinel also supports short-lived, single-repo GitHub App token vending (`POST /api/v1/vend/git`) so agents do not hold long-lived PATs.

## 2. Architecture

```mermaid
flowchart LR
    helper["Muse helper"] -->|"HTTPS (direct-bind tailnet TLS),<br/>caller key or token"| gate["OAB Sentinel<br/>(auth-proxy + sentinel-gate-core)"]
    gate -->|"reads and approved writes"| upstream["Upstream API<br/>(Discord / GitHub)"]
    gate -->|"APNs / FCM wake-up<br/>(zero payload content)"| push["APNs / FCM"]
    push --> phone["Owner Mobile App<br/>(iOS / Android v0.2.0)"]
    phone <-->|"WebSocket sync +<br/>signed decisions (tailnet)"| gate
    gate -->|"fail-closed JSONL"| audit["Durable Audit Sink"]
    policy["Policy file"] -->|"load and hot-reload"| gate
```

Push notifications (APNs / FCM) carry only a generic wake-up signal — never event bodies, repository names, or secrets. Event details and signed decisions travel exclusively over the tailnet between the mobile app and Sentinel Gate.

## 3. Request flow, blocking mode

```mermaid
sequenceDiagram
    participant M as Muse helper
    participant G as OAB Sentinel
    participant P as APNs / FCM
    participant O as Owner Mobile App (iOS / Android)
    participant U as Upstream API
    M->>G: POST /discord/api/v10/channels/ID/messages
    G->>G: admission: cooldown, dedupe or supersede, caps
    G->>G: 3-tier classification (green / orange / red) + Autopilot check
    G->>G: write durable held audit record (fsync)
    G->>P: generic wake-up push (if app not foregrounded)
    P->>O: wake notification
    O->>G: fetch event over tailnet WebSocket / REST
    alt owner approves before hold_secs
        O->>G: POST /api/v1/decisions (signed approve)
        G->>G: verify signature, start claim, policy re-check
        G->>G: durable audit forward_started
        G->>U: forward held request
        U-->>G: response
        G->>G: audit completed
        G-->>M: Upstream response unchanged
    else owner denies
        O->>G: POST /api/v1/decisions (signed deny)
        G-->>M: 423 denied
    else hold_secs passes
        G-->>M: 410 expired
    end
```

In blocking mode the gate checks cooldown, then dedupe or supersede, then the caps, and writes the `held` audit record. An admission refusal returns `503` (`cooldown`, `identity_cap`, `table_full`), writes no `held` record and sends no push notification. If the `held` audit write fails under `[audit] mode = "fail_closed"`, the answer is `503 audit_unavailable`, and the hold table is left unchanged. A deny or an expiry starts the cooldown. Async mode (section 4) reverses the order: it writes the `held` record first, then checks admission.

## 4. Request flow, async polling mode

```mermaid
sequenceDiagram
    participant M as Muse helper
    participant G as OAB Sentinel
    participant O as Owner Mobile App (iOS / Android)
    participant U as Upstream API
    M->>G: POST same URL
    G->>G: held audit, admission, push / WS publish
    G-->>M: 202 request_id and poll_token
    loop until a final status
        M->>G: GET /poll/TOKEN?wait=N
        G-->>M: pending
    end
    O->>G: signed approve, deny, or timeout
    G->>U: forward if approved
    M->>G: GET /poll/TOKEN
    G-->>M: final status
    Note over M,G: final status readable for 60 s, then uniform 404
```

Final statuses: `approved_and_sent` (adds `discord_status`, `body` up to 64 KiB, `truncated`), `denied`, `expired`, `dropped`, `send_failed`, `send_unknown`. `wait` is capped at 25 s, and an invalid value is `400`. There is no `Idempotency-Key`; Muse never retries a POST blindly.

## 5. Configuration

Placeholders only. Ranges are from `crates/ap-core/src/config.rs`.

```toml
version = 1

[listen]
proxy = "127.0.0.1:<healthz-port>"      # serves /healthz only in direct_only mode

[direct_bind]
enabled = true
mode = "direct_only"                    # or "dual" during migration
listen = "<tailnet-ipv4>:<port>"        # 100.64.0.0/10 tailnet IPv4
public_authority = "<public-host>:<port>"
cert_dir = "/var/lib/ap-proxy/certs"
whois_mode = "enforce"
require_users = ["<caller-user@example.com>"]

[passthrough]
public_authority = "<public-host>"      # fallback / legacy Host authority
hold_secs = 120                         # 5..=600, blocking routes
held_body_max_bytes = 1048576           # 1..=8 MiB
max_held_total = 32                     # 1..=1024
max_held_per_identity = 4               # 1..=max_held_total
cooldown_secs = 60                      # 0..=3600, 0 disables

[audit]
sink = "file"
mode = "fail_closed"                    # durable fsync audit before forwarding
dir = "/var/lib/ap-proxy/audit"

[autopilot]
max_tier = "green"                      # "off" | "green" (red always requires manual approval)
pending_window_secs = 15

[[identity]]                            # keyed caller
name = "<caller>"
caller_key_sha256 = "<sha256>"

[[route]]
name = "discord"
host = "discord.com"
mode = "passthrough"
hold_mode = "async"                     # default "blocking"
async_hold_secs = 120                   # 5..=600, async only

[[grant]]                               # reads pass
identity = "<caller>"
route = "discord"
methods = ["GET"]
paths = ["/api/v10/channels/", "/api/v10/users/@me"]

[[grant]]                               # writes are held
identity = "<caller>"
route = "discord"
methods = ["POST"]
decision = "hold"
path_patterns = ["/api/v10/channels/*/messages"]
```

Notes:
- A hold grant uses `path_patterns`, never prefix `paths`, and only on a passthrough route.
- Async mode requires a passthrough route with at least one `hold` grant, or policy validation fails at load.
- Sentinel Gate mobile approvals (APNs / FCM / WebSocket / Passkey) are configured via the `sentinel-gate-core` listener settings (see [sentinel-gate-api-contract.md](design/sentinel-gate-api-contract.md) and [pre-deploy-device-checklist.md](runbooks/pre-deploy-device-checklist.md)).
- `[[identity]].authorization_sha256` replaces the legacy single-route `[[token_identity]]` pilot where keyless `Authorization`-header binding is needed (see [authorization-sha256-migration.md](runbooks/authorization-sha256-migration.md)).

## 6. Credentials and secrets

- **Stored by the gate**: caller key hashes (`caller_key_sha256` / `authorization_sha256`), enrolled mobile device public keys (NIST P-256) and Passkey public keys, and (for GitHub App token vending/enrichment) the proxy-owned GitHub App private key. Never a caller's raw key or passthrough `Authorization` token.
- **Upstream passthrough token**: lives in the caller's secure connector storage. On passthrough routes it reaches the gate only in the request's `Authorization` header and is forwarded, not persisted.
- **Audit**: each held-request record carries the `request_id`, identity, route, method, path (query dropped), a credential-blind request digest (SHA-256 of the outbound request with credential headers replaced), tier/autopilot decision metadata, transition, status, and timing. It never logs a raw token, an `Authorization` value, a credential hash, or a request body.
- **Push notifications**: APNs and FCM payloads carry only generic wake-up text (`Sentinel` / `New approval request`) — never `event_id`, repository names, or payload content.

## 7. Operations

- **Deploy**: build one release binary (`auth-proxy`) per commit, validate the policy file, and restart the service when zero pending holds are active. The binary exits `2` on an invalid policy.
- **Hot-reload**: policy changes reload automatically via `reload_tick`; waiting holds are re-checked about once a second and dropped with `dropped_on_reload` if no longer allowed.
- **Roll back**: restore the previous policy and binary, then restart.
- **Audit**: under `[audit] mode = "fail_closed"`, held-write transitions (`held`, `approved`, `forward_started`) are durably fsynced before any upstream connection is opened. Follow one `request_id` across `held → approved → forward_started → completed` (or `denied` / `expired`). `forward_started` without `completed` means the outcome is unknown (the upstream may have acted).
- **Restart**: drops every in-memory pending hold. Blocking callers receive `503 shutdown`. Async callers get a uniform `404` from `/poll/<token>` and must treat the outcome as unknown. Multi-device mobile app sync state is persisted in SQLite (`sync.rs` single-writer sync protocol).
- **Cooldown**: a deny or expiry blocks new holds from that identity for `cooldown_secs` (`503 cooldown`). Audit and notification failures do not start it.

## 8. Known limits

- The old direct connector must be removed, or an agent can bypass the gate directly.
- Network ACLs (Tailscale ACLs + `[direct_bind]` WhoIs allowlists) must keep the owner approval plane separate from caller nodes.
- Audit failures are fail-closed for `held` and `forward_started` (and tier-override changes).
- Exactly-once upstream delivery is not claimed across the window where a response is lost after the upstream has already acted.
