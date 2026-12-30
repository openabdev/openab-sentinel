# Sentinel Gate API Contract (v1 — Frozen)

- **Issue:** `Fixes #135`, `Refs #126`
- **Crate:** `crates/sentinel-gate-core` (embedded workspace crate inside `openabdev/openab-sentinel`, zero external git deps)
- **Status:** Active (`v0.2.0` live in production — wired into `ap-proxy` with SQLite single-writer sync, APNs/FCM push wakeups, Passkey `session-bearer-v2`, Autopilot, and Action Tier Overrides)

## 1. Frozen PM Contract Decisions

1. **`decision` wire enum:** strictly `"approve"` | `"deny"` (never `"reject"`).
2. **`scan` schema:** `risk` (`"none"` | `"orange"` | `"red"`) sits at the **top level** of `GateEvent`; `scan` is `{ "hits": { "<category>": <count> }, "escalated": <bool> }`.
3. **Canonical preimage & crypto format:** domain-separated UTF-8 with trailing `\n`, no `\n`/`\r` inside any field (see §3). Public key is uncompressed ANSI X9.63 P-256 (65 bytes, Base64, validated as an on-curve NIST P-256 point). Signature is **ECDSA-P256-SHA256 ASN.1 DER** (Base64).
4. **Feed / WS auth:** `oab-tailnet-identity` `WhoIsMode::Enforce` **AND** the connecting peer's tailnet identity must match an active enrolled device profile. The short-lived session bearer token extension (`session-bearer-v2`, see [§9](#9-extension-session-bearer-v2--passkey-owner-presence-layer-147)) is implemented and active for Passkey-enrolled devices. `POST /api/v1/pairing/complete` enforces a **16 KiB** body limit.
5. **`sentinel-gate-core` placement:** workspace crate `crates/sentinel-gate-core` inside `openabdev/openab-sentinel` (zero external git deps), wired into the `ap-proxy` daemon with SQLite-backed single-writer sync (`sync.rs`) and Passkey assertion verification (`webauthn.rs`).

## 2. Endpoints

All `/api/v1/*` endpoints require a verified tailnet peer identity (`oab-tailnet-identity` WhoIs Enforce). Untrusted or missing peer identity fails closed with `403 untrusted_peer`.

All error responses — including malformed JSON, invalid query parameters, and oversized request bodies — use the JSON error envelope defined in §5.

### 2.1 `GET /.well-known/sentinel-gate`

Public discovery config for pairing (no enrollment required).

```json
{
  "protocol_version": "2",
  "rp_id": "sentinel.example.test",
  "rp_name": "Sentinel Gate",
  "server_public_key_b64": "<optional base64>",
  "supported_modes": ["apns", "fcm", "websocket"],
  "default_theme": "style-b",
  "auth_extensions": ["session-bearer-v2"]
}
```

> Future Passkey follow-up: a versioned `session-bearer-v2` entry may be advertised here without breaking v1 tailnet-bound clients.

### 2.2 `POST /api/v1/pairing/options`

Requires trusted tailnet peer. Issues a **single-use**, **300s TTL** CSPRNG pairing challenge bound to the caller's `tailnet_identity`. RNG failure fails closed with `500 internal_error`.

```json
{
  "rp_id": "sentinel.example.test",
  "rp_name": "Sentinel Gate",
  "challenge": "<base64url>",
  "tailnet_identity": "alice@example.com",
  "expires_at": "2026-12-23T17:05:00Z"
}
```

### 2.3 `POST /api/v1/pairing/complete`

Requires trusted tailnet peer. **Maximum request body size: 16 KiB (16384 bytes)**; only genuine body-size overflow returns `413 payload_too_large`. Malformed JSON or invalid UTF-8 returns `400 invalid_request`.

Request:

```json
{
  "device_id": "dev_iphone_1",
  "key_id": "key_se_1",
  "public_key_x963_b64": "<65-byte uncompressed X9.63 P-256 base64>",
  "challenge": "<challenge returned by /api/v1/pairing/options>",
  "challenge_signature_der_b64": "<ECDSA-P256-SHA256 ASN.1 DER base64 over pairing preimage>",
  "passkey_credential_id": "<optional base64url>",
  "apns_token": "<optional hex/base64 token>",
  "apns_environment": "production",
  "simulated": false
}
```

Pairing proof-of-possession preimage (domain-separated UTF-8, trailing `\n`, no `\n`/`\r` inside fields):

```text
sentinel-gate-pairing-v1\n
{rp_id}\n
{tailnet_identity}\n
{device_id}\n
{key_id}\n
{challenge}\n
```

Rules:
- `simulated: true` is rejected with `403 simulated_rejected` in production mode.
- Public key must decode to **65 bytes**, start with `0x04`, and be a valid point on the **NIST P-256** curve (`ring::agreement::ECDH_P256` curve validation). Invalid points fail closed with `400 invalid_public_key`.
- `challenge` must exist, be unexpired (`<= 300s`), be unused (single-use), and match the caller's `tailnet_identity`; otherwise `401 invalid_challenge`.
- `challenge_signature_der_b64` must verify under the submitted P-256 public key over the pairing preimage; otherwise `401 invalid_signature`.
- **No silent key overwrite:** re-enrolling an existing `device_id` or active `tailnet_identity` returns `409 device_already_enrolled`.
- Response (`201 Created`): enrolled `DeviceProfile`.

### 2.4 `PATCH /api/v1/devices/{device_id}/apns`, `/fcm`, and `/locale`

Updates the push token/environment (iOS APNs or Android FCM) or locale preference for an enrolled, non-revoked device owned by the caller's tailnet identity.

APNs request (`PATCH /api/v1/devices/{device_id}/apns`):

```json
{
  "apns_token": "<token>",
  "apns_environment": "production"
}
```

FCM request (`PATCH /api/v1/devices/{device_id}/fcm`): updates the Android Firebase Cloud Messaging registration token for push wakeups.

Locale request (`PATCH /api/v1/devices/{device_id}/locale`): updates the device's display locale preference.

Response (`200 OK`): updated `DeviceProfile`.

### 2.5 `DELETE /api/v1/devices/{device_id}`

Revokes the device profile owned by the caller's tailnet identity and **immediately terminates** any active WebSocket streams owned by that `device_id` (clearing its online presence so it stops suppressing APNs). Subsequent event feed access from that peer returns `403 device_revoked`.

Response (`200 OK`): `{ "device_id": "...", "revoked": true }`.

### 2.6 `GET /api/v1/events/stream?since=<cursor>`

Authenticated WebSocket stream (foreground mode). Requires:
1. Trusted tailnet peer (`oab-tailnet-identity` WhoIs Enforce), **AND**
2. Matching active (non-revoked) enrolled device profile (`403 device_revoked` if revoked, `403 unenrolled_device` if never enrolled).

Behavior:
- **Atomic catch-up:** under the store lock, subscribes to the broadcast channel and snapshots all events with `cursor > since` (default `0`). Live frames with `cursor <= last_sent_cursor` are skipped, preventing both duplicates and missed events during connect-during-publish.
- **Per-device presence:** registers `device_id` as online for the lifetime of the socket (RAII guard). On `publish_event_atomic`, APNs suppression (`should_send_apns[device_id]`) is computed atomically under the same write lock that inserts the event.
- **Lag recovery:** if the broadcast receiver lags (`RecvError::Lagged`), the server sends a JSON control frame `{"type":"resync","last_cursor":<u64>,"skipped":<u64>}` and closes the socket (`1013` / Try Again Later) so the client reconnects with `?since=<last_cursor>`.
- **Revoke termination:** `DELETE /api/v1/devices/{device_id}` signals immediate closure (`device_revoked`) of all open sockets for that device.
- **Liveness:** server sends periodic WebSocket `Ping` frames (`WS_PING_INTERVAL = 30s`) and closes idle connections after `WS_IDLE_TIMEOUT = 90s` with no incoming frame/pong so zombie sockets cannot suppress APNs indefinitely.

### 2.7 `GET /api/v1/events?since=<cursor>&status=<pending|approved|denied|expired>`

Catch-up list endpoint. Same auth as `GET /api/v1/events/stream`. Returns JSON array of `GateEvent` objects.

### 2.8 `GET /api/v1/events/{event_id}`

Single event detail fetch. Same auth as `GET /api/v1/events/stream`. Returns `404 event_not_found` if unknown.

### 2.9 `POST /api/v1/decisions`

Signed decision intake. Requires trusted tailnet peer.

Request:

```json
{
  "rp_id": "sentinel.example.test",
  "device_id": "dev_iphone_1",
  "key_id": "key_se_1",
  "decision_id": "dec_01J...",
  "event_id": "evt_01J...",
  "decision": "approve",
  "signed_at": "2026-12-23T16:55:00Z",
  "signature_der_b64": "<ECDSA-P256-SHA256 ASN.1 DER base64>",
  "owner_presence_verified": true,
  "simulated": false
}
```

Response (`200 OK`):

```json
{
  "decision_id": "dec_01J...",
  "event_id": "evt_01J...",
  "decision": "approve",
  "status": "approved",
  "idempotent_replay": false,
  "owner_presence_verified": true,
  "resolved_at": "2026-12-23T16:55:01Z"
}
```

Rules:
- `decision` is strictly `"approve"` or `"deny"`.
- **`owner_presence_verified` semantics:** in v1 this field is **NOT** part of the signed canonical preimage. It is an **unauthenticated client claim** echoed in the `POST /api/v1/decisions` response (and logged on the `ap-proxy` operational decision log line, though **not** stored as a field on `AuditRecord`) for informational parity only — Sentinel **MUST NOT** treat `owner_presence_verified: true` as cryptographic proof of biometric/Passkey presence. Verifiable owner presence requires a WebAuthn/Passkey assertion extension in a future versioned contract.
- `deny` decisions are accepted with `owner_presence_verified: false` at the protocol level.
- Exact replay of an already-accepted `decision_id` (all fields identical: `rp_id`, `device_id`, `key_id`, `event_id`, `decision`, `signed_at`, `signature_der_b64`, `owner_presence_verified`, `simulated`) returns `200 OK` with `idempotent_replay: true`.
- Reusing a `decision_id` with **any** differing field returns `409 replay_conflict`.
- Submitting a new decision for an already-resolved event returns `409 already_resolved`.
- Expired event (`now > expiry`) returns `410 event_expired` and transitions the event to `"expired"`.

### 2.10 `GET /` and `GET` / `POST /api/v1/autopilot`

- `GET /`: Serves the minimal embedded placeholder SPA shell (Style B default).
- `GET /api/v1/autopilot`: Requires trusted tailnet peer and active enrolled-device/session feed access. Returns `AutopilotStatusResponse` (`mode`, `disk_mode`, `overridden`, `pending_window_secs`, `policy_generation`, `orange_locked`, `active_scope`).
- `POST /api/v1/autopilot`: Requires trusted tailnet peer owning the active, non-revoked signing device and a `SignedAutopilotToggleRequest` (`rp_id`, `device_id`, `key_id`, `change_id`, `mode`, `signed_at`, `signature_der_b64`, `owner_presence_verified`).
  - **Biometric / owner-presence requirement:** `owner_presence_verified` MUST be `true` (client verified biometric owner presence before signing); otherwise rejected with `owner_presence_required`.
  - **Mode bounds:** Accepts `"off"` or `"green"`; `"orange"` is rejected under the MVP lock (`autopilot_tier_locked`).
  - **Signature & replay protection:** Verifies the enrolled device's ECDSA-P256-SHA256 ASN.1 DER signature over the `sentinel-gate-autopilot-v1` canonical preimage (`rp_id`, `device_id`, `key_id`, `change_id`, `mode`, `signed_at`, trailing `\n`), checks `signed_at` skew, and enforces idempotent replay / conflict detection by `change_id`. Returns `200 OK` with the updated `AutopilotStatusResponse`.

## 3. Canonical Decision Preimage & Signature Format

The signed message is exact UTF-8 bytes with a trailing newline (`\n`). None of the interpolated fields may contain `\n` or `\r` or be empty:

```text
sentinel-gate-decision-v1\n
{rp_id}\n
{device_id}\n
{key_id}\n
{decision_id}\n
{event_id}\n
{decision}\n
{signed_at}\n
```

- **Public key:** uncompressed ANSI X9.63 P-256 (65 bytes: `0x04 || X(32) || Y(32)`), Base64-encoded, verified on-curve against NIST P-256.
- **Signature:** ECDSA-P256-SHA256 in **ASN.1 DER** encoding, Base64-encoded.
- **Timestamp skew window:** `signed_at` (RFC 3339) must satisfy `now - 300s <= signed_at <= now + 60s` (inclusive).

## 4. `GateEvent` JSON Schema

```json
{
  "id": "evt_01J...",
  "cursor": 1,
  "caller": "agent-muse",
  "target": "openabdev/example-public-repo",
  "action": "open_issue",
  "title": "Investigate P1 node timeout",
  "payload_ref": "sha256:...",
  "reason": "Track intermittent P1 health-check latency observed during overnight run.",
  "risk": "red",
  "scan": {
    "hits": {
      "infra_ip": 2,
      "infra_node_name": 3
    },
    "escalated": true
  },
  "expiry": "2026-12-23T17:15:00Z",
  "status": "pending",
  "resolved_decision": null,
  "resolved_decision_id": null,
  "resolved_at": null
}
```

`risk` is strictly `"none"` | `"orange"` | `"red"` at the top level. `scan` never carries raw matched secrets—only category counts and `escalated`.

### `scan.hits`, `scan.escalated`, and `tier_source` semantics (`#516`)

- **`scan.hits`**: Maps each matched canonical pattern category to the count of **distinct** canonical hit identities observed across all scanner passes (URL path/query raw + percent-decoded, raw UTF-8 body, and recursively decoded JSON string values). Identical `(category, canonical_hit_id)` pairs seen across raw and decoded passes — or repeated verbatim multiple times in a payload — are deduplicated to `1`; multiple distinct matches of the same category (e.g., two distinct private IPv4 addresses or two distinct PEM private keys sharing a common prefix) increment the category count accordingly (`×2`, etc.). All canonical hit identities live only in an ephemeral in-memory dedup set inside the scanner and are discarded before returning; raw matched values and digests are never emitted on the wire or in audit logs.
- **Canonical hit identity per category**:
  - `ambiguous_encoding`, `malformed_graphql`: fixed structural sentinel (at most `×1` per request).
  - `credential_private_key`: full-body `SHA-256` digest of `"{label}\n{canonical_body}"`, where `canonical_body` is the entire PEM body (up to `-----END ... PRIVATE KEY-----`, next `-----BEGIN `, JSON string boundary, or EOF) after unescaping JSON `\n`/`\r`/`\t`/`\uXXXX` escapes and stripping all whitespace.
  - `credential_github_token`, `credential_aws_key`, `credential_api_token`: `SHA-256` digest of the canonical matched token after JSON `\uXXXX` unescaping and percent-decoding.
  - `credential_sentinel_key`: `SHA-256` digest of the lowercase canonical `apk_<hex>` token after JSON `\uXXXX` unescaping and percent-decoding.
  - `infra_tailnet_ip`, `infra_private_ip`: canonical dotted-quad IPv4 string (`a.b.c.d`).
  - `infra_tailnet_host`: lowercase canonical `*.ts.net` hostname after JSON `\uXXXX` unescaping and percent-decoding (up to 2 passes), with leading dots and any trailing `:port` stripped.
- **Optional `tier_source`**: Canonical secret-free string naming the policy layer that determined `risk`:
  - `"pattern: <cat1>, <cat2>"` — iff Layer 3 strictly escalated `final_tier` above `max(base_tier, override_tier)`.
  - `"override: <category>"` — when Layer 2 (`[tier_overrides]`) determined `final_tier`, **including ties** where `override_tier == pattern_tier`.
  - `"base: <category>"` — when Layer 1 base tier applied.
- **Tie consistency invariant**: `scan.escalated == true` **if and only if** `tier_source` starts with `"pattern:"` (incremental-driver semantics). On an `override_tier == pattern_tier` tie, `tier_source` is `"override: <category>"`, `scan.escalated` is `false`, and `scan.hits` still carries all matched pattern categories and real counts.

## 5. Error Table & Fail-Closed Rules

Error response body (used by all handlers and extractor rejections):

```json
{
  "error": {
    "code": "invalid_signature",
    "message": "ECDSA-P256-SHA256 signature verification failed"
  }
}
```

| HTTP | Code | Condition |
|---:|---|---|
| `400` | `invalid_request` | Malformed JSON, invalid query params, or missing required field (e.g. empty `reason`) |
| `400` | `invalid_public_key` | Public key is not valid Base64, not 65-byte uncompressed X9.63 (`0x04...`), or not a valid NIST P-256 curve point |
| `400` | `invalid_preimage_field` | Field in canonical preimage is empty or contains `\n` / `\r` |
| `400` | `clock_skew` | `signed_at` outside `[now - 300s, now + 60s]` or invalid RFC 3339 |
| `400` | `rp_id_mismatch` | Request `rp_id` does not match server `rp_id` |
| `401` | `invalid_challenge` | Pairing challenge is missing, unknown, already consumed, expired, or bound to another peer |
| `401` | `key_id_mismatch` | Request `key_id` does not match enrolled device `key_id` |
| `401` | `invalid_signature` | Invalid Base64, invalid DER, or failed ECDSA-P256-SHA256 verification |
| `403` | `untrusted_peer` | Missing or WhoIs-rejected tailnet peer identity |
| `403` | `unenrolled_device` | Peer or `device_id` has never been enrolled |
| `403` | `device_identity_mismatch` | Authenticated peer does not own the target `device_id` |
| `403` | `device_revoked` | Device has been revoked (feed, WS, APNs update, or decision intake) |
| `403` | `simulated_rejected` | `simulated: true` rejected in production mode |
| `404` | `event_not_found` | Unknown `event_id` |
| `404` | `device_not_found` | Unknown `device_id` on APNs update / revoke |
| `409` | `device_already_enrolled` | Attempt to overwrite an existing device/key during pairing |
| `409` | `already_resolved` | Event already resolved by a different decision |
| `409` | `replay_conflict` | Reused `decision_id` with any differing request field |
| `410` | `event_expired` | Event deadline (`expiry`) has passed |
| `413` | `payload_too_large` | `POST /api/v1/pairing/complete` body exceeds 16 KiB |
| `500` | `internal_error` | CSPRNG failure when issuing a pairing challenge |

## 6. State, Single-Writer Sync & Retention (`v0.2.0`)

In `v0.2.0`, `sentinel-gate-core` pairs bounded in-memory caches with a **SQLite-backed single-writer multi-device sync protocol** (`crates/sentinel-gate-core/src/sync.rs`, `#422`) and durable fail-closed audit (`FsBackend`):

- **Single-writer SQLite sync (`sync_events`):**
  - Internal global monotonic `tx_seq` serialized by a single SQLite writer mutex (commit order equals broadcast order).
  - External per-identity strictly contiguous `identity_seq` (`1, 2, 3, ...`) allocated atomically inside `BEGIN IMMEDIATE` transactions with zero cross-tenant leakage.
  - Non-terminal (`pending`) events are never evicted from the sync log; terminal events are retained per identity for `max(retention_age_secs, retention_min_events)` and protected above the minimum `last_acked_seq` of active (non-stale) devices.
- **Bounded in-memory caps (FIFO eviction):**
  - `MAX_EVENTS = 10_000`: when exceeded, the oldest non-`Pending` events are evicted FIFO (`Pending` events are not evicted while any non-`Pending` event exists). `MAX_EVENTS` governs in-memory event retention only.
    - **Post-eviction behavior:** once an event is evicted from memory (including if an alternate retention policy evicts a pending event), `GET /api/v1/events/{event_id}` and `POST /api/v1/decisions` for that `event_id` return `404 event_not_found`.
    - **Cursor truncation vs. `x-sentinel-oldest-retained-seq` scope:** clients polling `GET /api/v1/events?since=<cursor>` with a cursor older than the oldest retained in-memory event receive only remaining newer events; to preserve the frozen v1 JSON array response schema, the body does not carry a `truncated` boolean. The `x-sentinel-oldest-retained-seq` response header (returned alongside `x-sentinel-sync-epoch`, `x-sentinel-sync-seq`, and `x-sentinel-latest-cursor`) tracks the oldest sequence retained in the SQLite `sync_events` sync log and advances **only** on SQLite sync-log retention pruning — it does **not** advance on in-memory `MAX_EVENTS` eviction. Consequently, checking `since + 1 < oldest_retained_seq` detects SQLite sync-log pruning (triggering a full snapshot resync), but does not detect a pure in-memory `MAX_EVENTS` eviction.
  - `MAX_DECISIONS = 10_000`: when exceeded, oldest decision replay records are evicted FIFO.
    - **Post-eviction replay behavior:** replaying a previously accepted `decision_id` after its replay record has been evicted returns `409 already_resolved` (if the target event is still retained in a resolved state) or `404 event_not_found` (if the target event was also evicted), rather than `200 OK` with `idempotent_replay: true`.
  - `MAX_AUDIT_RECORDS = 10_000`: oldest in-memory audit entries are evicted FIFO (durable audit records persist on disk via `DurableSink` when `[audit] mode = "fail_closed"`).
  - `MAX_PENDING_CHALLENGES = 1_024`: expired challenges are pruned on insert; if still full, oldest challenge is evicted FIFO.
  - `BROADCAST_CAPACITY = 256`: slow WS consumers receive a `resync` frame and close (`1013`) to reconnect with `?since=<last_cursor>`.

## 7. Audit Logging

Pairing enrollments, challenge rejections, APNs updates, revocations, decision acceptances, and verification/policy failures emit structured `AuditRecord` entries capturing timestamp, event kind, `device_id`, `tailnet_identity`, `event_id`, `decision_id`, outcome, and reason (`AuditRecord` intentionally omits the unauthenticated v1 `owner_presence_verified` client claim, which is echoed in the decision response and `ap-proxy` operational decision logs). Raw secret payloads and private keys are never logged.

## 8. Security Boundaries

- Content plane is tailnet-only; push notifications never carry event content.
- Unreachable clients, unverified signatures, or expired events always fail closed.
- Passkey/Face ID short-lived session bearer tokens (`session-bearer-v2`) and WebAuthn owner-presence ceremonies are specified in [§9](#9-extension-session-bearer-v2--passkey-owner-presence-layer-147). Real-device Android (FCM) and iOS (APNs) release verification is governed by [`docs/runbooks/pre-deploy-device-checklist.md`](../runbooks/pre-deploy-device-checklist.md).

### 8.1 APNs Listener Allowlist Precedence & Bound-Tag Override Contract (`#290`)

> **Contract:** Bound is the default; explicit env override of a bound tag always leaves a loud audit trail (non-overlapping env overrides are silent).

On the APNs tailnet listener (`SENTINEL_APNS_LISTEN`), peer allowlist resolution follows this strict precedence order (tags are normalized identically across startup, reload, and admission via the shared `oab_tailnet_identity::normalize_tag` helper):

| Priority | Source | Bound-Tag (`[direct_bind].require_tag_nodes`) Behavior | Reload Behavior | Audit / Warning Trail |
|---:|---|---|---|---|
| 1 (Highest) | Explicit env override (`SENTINEL_APNS_REQUIRE_USERS` / `SENTINEL_APNS_REQUIRE_TAGS`, at least one non-empty entry) | **Operator escape hatch:** `SENTINEL_APNS_REQUIRE_TAGS` overrides bound-tag filtering and permits tag-only APNs admission without blocking or delaying startup. | Static startup snapshot for the allowlist; when `SENTINEL_APNS_REQUIRE_TAGS` is non-empty, `policy.toml` reloads are still watched for newly overlapping `require_tag_nodes` (inactive when only `SENTINEL_APNS_REQUIRE_USERS` is set). | **Silent** when no overlap with active `require_tag_nodes`. When overlapping: (a) loud startup WARN banner listing each overridden tag and its bound node(s); (b) loud reload WARN banner + `apns_bound_tag_override_reload` JSONL audit entry on newly introduced overlaps; (c) per-admission `apns_bound_tag_override_admit` JSONL audit entry (`source="env"`, `tag`, `bypassed_bindings`) on **every** tag-only bypass admission (one entry per bypassed bound tag). |
| 2 (Default) | Inherited `[direct_bind]` (`require_users`, `require_tags`) when both env vars are unset/empty | **Bound is the default:** any tag listed in `[direct_bind].require_tag_nodes` is stripped from inherited `require_tags` (never admitted tag-only). | Tracks live `policy.toml` reloads without restart; revocations and disabling `[direct_bind]` fail closed (`403 untrusted_peer`). | **InheritLive** (non-bound allowlist entries remain): logs a startup warning if `require_tag_nodes` is present and proceeds. **Reject** (no non-bound allowlist entries remain): fails closed at startup (`exit 2`) with an error directing explicit `SENTINEL_APNS_REQUIRE_USERS` or `SENTINEL_APNS_REQUIRE_TAGS`. |
| 3 (Fallback) | Neither env override nor enabled non-empty `[direct_bind]` allowlist | Fails closed at startup (`exit 2`). | N/A | Startup error. |

- **No startup delay or interactive confirmation:** an overlapping `SENTINEL_APNS_REQUIRE_TAGS` override logs the loud WARN banner and proceeds immediately.
- **No false-positive noise:** setting `SENTINEL_APNS_REQUIRE_TAGS` to non-bound tags does not emit the override banner or bypass audit records, and requests from a peer that satisfies a bound tag's `require_tag_nodes` (`node_id` and optional `ip`) do not emit a bypass audit record.


## 9. Extension: `session-bearer-v2` — Passkey Owner-Presence Layer (`#147`)

- **Status:** Added as versioned extension (`protocol_version: "2"`, `auth_extensions: ["session-bearer-v2"]`).
- **Frozen v1 invariants unchanged:** `GateEvent` schema, `risk` / `scan` tiers, `decision` enum (`"approve"` | `"deny"`), and the canonical `sentinel-gate-decision-v1` preimage are **unchanged**. A valid Passkey session alone can never sign a decision.

### 9.1 Endpoints

- `GET /.well-known/apple-app-site-association`: returns `{ "webcredentials": { "apps": ["<TEAM_ID>.<BUNDLE_ID>"] } }`.
  - **Tailnet-private RP caveat:** Apple's CDN cannot fetch AASA from a private tailnet hostname. On real iOS devices during development/pilot testing, use `webcredentials:<rp_id>?mode=developer` with Associated Domains Development Mode enabled, or host AASA on a publicly reachable HTTPS domain for App Store distribution.
- `POST /api/v1/passkey/register/options`: requires trusted tailnet peer owning active `device_id`. Rate-limited per device (`5` requests / `60s` -> `429 rate_limited`). Issues single-use 300s challenge.
- `POST /api/v1/passkey/register/complete` (16 KiB body limit): requires:
  - strict WebAuthn attestation `fmt == "none"` with empty `attStmt` map (`{}`), no `ED` flag, no trailing CBOR bytes, no duplicate CBOR map keys, `1 <= credential_id_len <= 1023`, COSE EC2/ES256/P-256 key on-curve, UP+UV flags, exact `expected_origin` match, `rpIdHash == SHA256(rp_id)`.
  - **Device-key PoP trust root:** `key_id` must match the enrolled device key and `device_signature_der_b64` must verify under the enrolled device public key over:
    ```text
    sentinel-gate-passkey-register-v1\n
    {rp_id}\n
    {tailnet_identity}\n
    {device_id}\n
    {key_id}\n
    {challenge}\n
    {attestation_object_sha256_hex}\n
    ```
  - Stores public key + `sign_count` only. Note: Apple synced passkeys keep `sign_count = 0` (`0 -> 0` accepted by platform design; regression check applies when `stored_sign_count > 0`).
- `POST /api/v1/passkey/auth/options`: rate-limited per device (`5` requests / `60s` -> `429 rate_limited`).
- `POST /api/v1/passkey/auth/complete` (16 KiB body limit): verifies assertion signature over `authData || SHA256(clientDataJSON)`, UP+UV, `rpIdHash`, exact `expected_origin`, and sign counter regression. Issues short-lived session bearer (`ttl_secs = 900`), stored server-side **only as SHA-256 hex**.

### 9.2 Feed / WS Session Transport & Temporary Migration Policy

- Session bearer tokens MUST be sent via the **`Authorization: Bearer <token>` header only** (never in query strings such as `?session_token=`).
- **Temporary migration mode (sunset policy):** `GateConfig.require_passkey_session` defaults to `false` during migration so devices that have not yet enrolled a Passkey retain v1 tailnet + enrolled-device binding. This legacy fallback is **not a permanent end state**: once a device registers a Passkey, a valid unexpired session bearer is mandatory; setting `require_passkey_session = true` disables the legacy fallback globally.
- Additional error codes: `401 unknown_credential`, `401 counter_regression`, `401 user_verification_required`, `401 session_required`, `401 invalid_session`, `401 session_expired`, `403 passkey_not_registered`, `409 credential_already_registered`, `429 rate_limited`.


---

## 10. Action Tier Overrides (`#460` PR 2)

- **Schema version:** `"tier_overrides_v1"` (clients MUST validate `schema_version` fail-closed).
- **Owner-plane isolation (AC4):** Pairing, passkey registration, and `PUT /api/v1/tier-overrides` enforce BOTH a verified human-user principal (`PeerPrincipalKind::User`, derived from tailnet WhoIs with `user = Some(...)` and `tags.is_empty()`) AND an explicit owner identity allowlist (`GateConfig.owner_identities`, wired explicitly from `SENTINEL_OWNER_IDENTITIES` or `apns_listen.require_users` — never from routing settings like `SENTINEL_APNS_PUBLISH_IDENTITY`). Empty allowlists, machine/tagged nodes (`PeerPrincipalKind::Machine`, even if `node_name` collides with an owner string), and unlisted users always fail closed with `403 owner_authorization_required`.
- **Single-owner broadcast assumption (B11-F3):** Because enrollment enforces the single-owner allowlist, `active_devices_all()` targets all active owner devices on every applied override change.

### 10.1 `GET /api/v1/tier-overrides`
- Auth: verified human-user peer (`PeerPrincipalKind::User`, rejects machine/tagged nodes with `403 owner_authorization_required`) + feed/session access check (`Authorization: Bearer <token>` when passkey registered).
- Returns `TierOverridesResponse`: `{ schema_version, policy_generation, categories, effective, seeded_defaults, broadcast }`.
- `broadcast` is always present with `{ attempted_devices, sent_devices, skipped, failed, unconfigured, audit_failed }`, where all four device counters are deduplicated per `device_id` (`attempted_devices == sent_devices + skipped + failed`, precedence `sent > failed > skipped`).

### 10.2 `PUT /api/v1/tier-overrides`
- Strict JSON parsing: rejects duplicate keys at any nesting depth and unknown fields (`#[serde(deny_unknown_fields)]`) with `400 invalid_request`.
- Canonical signing preimage (`sentinel-gate-tier-override-v1`):
  ```text
  sentinel-gate-tier-override-v1
  {rp_id}
  {device_id}
  {key_id}
  {change_id}
  {category}
  {target}
  {signed_at}
  ```
  where `{target}` is `"green"`, `"orange"`, `"red"`, or `"default"` when `reset_to_default == true` (`tier` must be omitted).
- **Direction & step-up (AC1):** Evaluated atomically under the `PolicyStore` write lock. Downgrades (`new_tier < old_tier`) REQUIRE either:
  1. A single-use, action-bound WebAuthn `passkey_assertion` obtained from `POST /api/v1/passkey/auth/options` with `action_binding: { change_id, category, target }`, OR
  2. A single-use, action-bound `device_key_step_up` proof (`{ challenge, signature_der_b64 }`) signed by the device's registered **dedicated** step-up P-256 key (`#547`, see §§10.3–10.5 below). Never falls back to the legacy enrolled device key.
  The two fields are mutually exclusive (`400 invalid_request` if both are supplied). Reusable session bearers are rejected (`403 biometric_step_up_required`).
- **Broadcast (AC2):** Every applied change (upgrade or downgrade) broadcasts a zero-secret APNs + FCM notification to all active registered owner devices. If persisting the post-push `tier_override_broadcast` audit receipt fails after the mutation and push already completed, the server returns `200 OK` with `broadcast.audit_failed = true` and retains the pending receipt in the replay cache so idempotent replay retries durable persistence without losing the receipt.
- **Audit (AC3):** `tier_override_changed` is written durably through `DurableSink` (`FsBackend` with `sync_data` fsync when `audit.mode = "fail_closed"`) BEFORE committing the sidecar file or live snapshot; failed audit writes abort (`503 service_unavailable`) leaving live policy and sidecar unchanged. Replays emit `tier_override_replayed`; rejections emit `tier_override_rejected` (audit failures propagate fail-closed).
  - `step_up_method` (optional, omitted when `None`): `"passkey"` or `"device_key_step_up"`.
  - `step_up_key_id` (optional, omitted when `None`): populated when `step_up_method == "device_key_step_up"`.
  - `biometric_verified`: `true` **only** when WebAuthn UV flag was cryptographically verified server-side (`passkey`). For `device_key_step_up`, `biometric_verified` is **`false`** because the server verifies possession of the registered step-up key rather than hardware attestation of biometric presence.
- **Sidecar integrity:** Corrupt `<policy_path>.tier_overrides.json` fails closed (`503 service_unavailable`).
- **Error codes:** `400 invalid_request`, `400 rp_id_mismatch`, `400 clock_skew`, `401 key_id_mismatch`, `401 invalid_signature`, `401 counter_regression`, `403 untrusted_peer`, `403 owner_authorization_required`, `403 unenrolled_device`, `403 device_identity_mismatch`, `403 device_revoked`, `403 step_up_key_not_registered`, `403 biometric_step_up_required`, `409 replay_conflict`, `503 service_unavailable`.

### 10.3 `POST /api/v1/tier-overrides/step-up/key/challenge` (`#547`)
- Issues a single-use, short-TTL (`120s`) challenge for registering or rotating a dedicated step-up key (`PasskeyChallengePurpose::StepUpKeyRegister`).
- Auth: verified human-user peer (`owner_authorization_required`) + active owned device (`require_owned_active_device`, writes rejected audit on failure) + per-device challenge rate limit.
- Request: `{ "device_id": "<device_id>" }`.
- Response: `{ "rp_id", "device_id", "challenge", "expires_at" }`.

### 10.4 `POST /api/v1/tier-overrides/step-up/key` (`#547`)
- Registers or rotates a dedicated P-256 step-up public key (`DeviceStepUpKey`) stored on the device record (`#[serde(default, skip_serializing_if = "Option::is_none")]`, backwards-compatible with existing `devices.json`).
- Request (`deny_unknown_fields`): `{ rp_id, device_id, key_id, step_up_key_id, step_up_public_key_x963_b64, challenge, rotation_reason?, signed_at, device_signature_der_b64, step_up_pop_signature_der_b64, previous_step_up_signature_der_b64? }`.
- Canonical preimages (UTF-8, trailing `\n`):
  - Device authorization: `sentinel-gate-step-up-key-register-v1\n{rp_id}\n{device_id}\n{key_id}\n{step_up_key_id}\n{step_up_public_key_x963_b64}\n{challenge}\n{rotation_reason}\n{signed_at}\n`
  - New step-up key PoP: `sentinel-gate-step-up-key-pop-v1\n{rp_id}\n{device_id}\n{step_up_key_id}\n{step_up_public_key_x963_b64}\n{challenge}\n{signed_at}\n`
  - Previous step-up key co-signature (voluntary rotation only): `sentinel-gate-step-up-key-rotate-prev-v1\n{rp_id}\n{device_id}\n{prev_step_up_key_id}\n{step_up_key_id}\n{step_up_public_key_x963_b64}\n{challenge}\n{signed_at}\n`
- **Replay protection:** Consumes the server-issued `challenge` atomically even on failure so replaying an old registration request can never roll back the step-up key.
- **Rotation model:**
  - `initial`: when no step-up key is registered yet (default if omitted; `previous_step_up_signature_der_b64` must be omitted).
  - `voluntary`: when rotating an active step-up key; **requires** `previous_step_up_signature_der_b64` verified under the current step-up key.
  - `invalidation_recovery`: when biometric enrollment changes invalidated the old key; authorized by the enrolled legacy device key + new key PoP, explicitly audited with reason `"invalidation_recovery"`.
- **Distinctness:** Rejects registering the exact same P-256 public key bytes as the enrolled legacy device key (`400 invalid_request`).
- **Active security notification:** Every applied registration or rotation broadcasts a best-effort zero-secret security push notification to all active owner devices (`category`: `"step_up_key_registered"`, `"step_up_key_rotated_voluntary"`, or `"step_up_key_rotated_recovery"`) and returns the `broadcast` telemetry in `RegisterStepUpKeyResponse`.

### 10.5 `POST /api/v1/tier-overrides/step-up/challenge` (`#547`)
- Issues a single-use, short-TTL (`120s`) action-bound challenge (`PasskeyChallengePurpose::TierOverrideStepUp`) bound to `(device_id, tailnet_identity, step_up_key_id, change_id, category, target)`.
- Fails closed with `403 step_up_key_not_registered` if the device has no registered dedicated step-up key.
- Request: `{ "device_id", "action_binding": { "change_id", "category", "target" } }`.
- Response: `{ "rp_id", "device_id", "step_up_key_id", "challenge", "action_binding", "expires_at" }`.
- Canonical step-up signature preimage:
  `sentinel-gate-tier-override-step-up-v1\n{rp_id}\n{device_id}\n{step_up_key_id}\n{change_id}\n{category}\n{target}\n{challenge}\n`
- If the device rotates its step-up key after challenge issuance, the challenge fails closed on consumption because `pending.step_up_key_id` no longer matches the device's current `step_up_key.key_id`.

### 10.6 Residual Risks (`#547` Dedicated Step-Up Key)
- **Recovery root of trust:** During `invalidation_recovery` rotation (when biometric enrollment invalidates the previous hardware key), authorization relies on the enrolled legacy device key (which is not hardware biometric-gated). An active security push notification is broadcast to all owner devices to ensure visibility.
- **Automatic step-up key re-binding after biometric invalidation (`#549` Finding 3 / B11 F1) — Accepted Residual Risk:** When a biometric enrollment change invalidates the local step-up key, Android (and any client initiating `invalidation_recovery`) automatically re-registers a new dedicated biometric-bound step-up key authorized by the enrolled legacy device key (single retry, staging alias, zero-secret security push broadcast to all owner devices, and `rotation_reason: "invalidation_recovery"` audit record). Accepted residual risk: if an enrolled legacy device key is compromised AND biometric enrollment is altered or the local key is invalidated, an attacker could trigger `invalidation_recovery` to bind a new step-up key without a separate out-of-band re-binding ceremony; accepted by owner decision on 2026-12-30 with the active security push notification and durable audit trail as compensating controls.
- **No hardware attestation:** The server verifies cryptographic possession of the registered P-256 key pair (via PoP and challenge signatures), not Android Key Attestation or iOS App Attest certificates proving StrongBox / Secure Enclave `setUserAuthenticationRequired` / `.biometryCurrentSet` generation flags. Accordingly, audit records set `biometric_verified: false` for `device_key_step_up`.
- **Deployment prerequisite:** `SENTINEL_OWNER_IDENTITIES` must be configured in the service environment for owner-plane tier-override and step-up endpoints to pass `require_strict_owner`, because `[listen].require_users` is intentionally not read as the owner allowlist.
