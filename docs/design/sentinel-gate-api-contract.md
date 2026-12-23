# Sentinel Gate API Contract (v1 — Frozen)

- **Issue:** `Fixes #135`, `Refs #126`
- **Crate:** `crates/libnearpush` (embedded inside Sentinel, zero external git deps)
- **Status:** Frozen for Phase 2-1 server & iOS client integration

## 1. Frozen PM Contract Decisions

1. **`decision` wire enum:** strictly `"approve"` | `"deny"` (never `"reject"`).
2. **`scan` schema:** `risk` (`"none"` | `"orange"` | `"red"`) sits at the **top level** of `GateEvent`; `scan` is `{ "hits": { "<category>": <count> }, "escalated": <bool> }`.
3. **Canonical preimage & crypto format:** domain-separated UTF-8 with trailing `\n`, no `\n`/`\r` inside any field (see §3). Public key is uncompressed ANSI X9.63 P-256 (65 bytes, Base64). Signature is **ECDSA-P256-SHA256 ASN.1 DER** (Base64).
4. **Feed / WS auth v1:** `oab-tailnet-identity` `WhoIsMode::Enforce` **AND** the connecting peer's tailnet identity must match an active enrolled device profile. A short-lived session bearer token is **planned as a versioned extension** for the Passkey follow-up (non-blocking for v1). `POST /api/v1/pairing/complete` enforces a **16 KiB** body limit.
5. **`libnearpush` placement:** new workspace crate `crates/libnearpush` inside `openabdev/openab-sentinel`, depended on by `crates/ap-proxy`.

## 2. Endpoints

All `/api/v1/*` endpoints require a verified tailnet peer identity (`oab-tailnet-identity` WhoIs Enforce). Untrusted or missing peer identity fails closed with `403 untrusted_peer`.

### 2.1 `GET /.well-known/sentinel-gate`

Public discovery config for pairing (no enrollment required).

```json
{
  "protocol_version": "1",
  "rp_id": "sentinel.tailnet.ts.net",
  "rp_name": "Sentinel Gate",
  "server_public_key_b64": "<optional base64>",
  "supported_modes": ["apns", "websocket"],
  "default_theme": "style-b",
  "auth_extensions": []
}
```

> Future Passkey follow-up: a versioned `session-bearer-v2` entry may be advertised here without breaking v1 tailnet-bound clients.

### 2.2 `POST /api/v1/pairing/options`

Requires trusted tailnet peer. Returns a fresh WebAuthn/pairing challenge bound to the caller's tailnet identity.

```json
{
  "rp_id": "sentinel.tailnet.ts.net",
  "rp_name": "Sentinel Gate",
  "challenge": "<base64url>",
  "tailnet_identity": "alice@example.com"
}
```

### 2.3 `POST /api/v1/pairing/complete`

Requires trusted tailnet peer. **Maximum request body size: 16 KiB (16384 bytes)**; oversized requests fail closed with `413 payload_too_large`.

Request:

```json
{
  "device_id": "dev_iphone_1",
  "key_id": "key_se_1",
  "public_key_x963_b64": "<65-byte uncompressed X9.63 P-256 base64>",
  "passkey_credential_id": "<optional base64url>",
  "apns_token": "<optional hex/base64 token>",
  "apns_environment": "production",
  "simulated": false
}
```

Rules:
- `simulated: true` is rejected with `403 simulated_rejected` in production mode.
- Public key must decode to exactly **65 bytes** starting with `0x04`.
- **No silent key overwrite:** re-enrolling an existing `device_id` or active `tailnet_identity` with a different key returns `409 device_already_enrolled`.
- Response (`201 Created`): enrolled `DeviceProfile`.

### 2.4 `PATCH /api/v1/devices/{device_id}/apns`

Updates the APNs token/environment for an enrolled, non-revoked device owned by the caller's tailnet identity.

Request:

```json
{
  "apns_token": "<token>",
  "apns_environment": "production"
}
```

Response (`200 OK`): updated `DeviceProfile`.

### 2.5 `DELETE /api/v1/devices/{device_id}`

Revokes the device profile owned by the caller's tailnet identity. Subsequent event feed access or decision submissions from a revoked device fail closed with `403`.

Response (`200 OK`): `{ "device_id": "...", "revoked": true }`.

### 2.6 `GET /api/v1/events/stream?since=<cursor>`

Authenticated WebSocket stream (foreground mode). Requires:
1. Trusted tailnet peer (`oab-tailnet-identity` WhoIs Enforce), **AND**
2. Matching active (non-revoked) enrolled device profile (`403 unenrolled_device` otherwise).

Behavior:
- On connect, replays all events with `cursor > since` (default `0`).
- Registers the peer as online for the lifetime of the socket (RAII presence guard). While online, APNs push dispatch is suppressed (`should_send_apns(identity) == false`).
- Streams newly published and updated `GateEvent` JSON text frames.

### 2.7 `GET /api/v1/events?since=<cursor>&status=<pending|approved|denied|expired>`

Catch-up list endpoint. Same auth as `GET /api/v1/events/stream`. Returns JSON array of `GateEvent` objects.

### 2.8 `GET /api/v1/events/{event_id}`

Single event detail fetch. Same auth as `GET /api/v1/events/stream`. Returns `404 event_not_found` if unknown.

### 2.9 `POST /api/v1/decisions`

Signed decision intake. Requires trusted tailnet peer.

Request:

```json
{
  "rp_id": "sentinel.tailnet.ts.net",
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
- `deny` decisions are accepted with `owner_presence_verified: false` at the protocol level.
- Exact replay of an already-accepted `decision_id` (all signed fields + signature identical) returns `200 OK` with `idempotent_replay: true`.
- Reusing a `decision_id` with any differing field returns `409 replay_conflict`.
- Submitting a new decision for an already-resolved event returns `409 already_resolved`.
- Expired event (`now > expiry`) returns `410 event_expired` and transitions the event to `"expired"`.

### 2.10 `GET /`

Serves the minimal embedded placeholder SPA shell (Style B default).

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

- **Public key:** uncompressed ANSI X9.63 P-256 (65 bytes: `0x04 || X(32) || Y(32)`), Base64-encoded.
- **Signature:** ECDSA-P256-SHA256 in **ASN.1 DER** encoding, Base64-encoded.
- **Timestamp skew window:** `signed_at` (RFC 3339) must satisfy `now - 300s <= signed_at <= now + 60s`.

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

## 5. Error Table & Fail-Closed Rules

Error response body:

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
| `400` | `invalid_request` | Malformed JSON or missing required field (e.g. empty `reason`) |
| `400` | `invalid_public_key` | Public key is not valid Base64 or not 65-byte uncompressed X9.63 P-256 (`0x04...`) |
| `400` | `invalid_preimage_field` | Field in canonical preimage is empty or contains `\n` / `\r` |
| `400` | `clock_skew` | `signed_at` outside `[now - 300s, now + 60s]` or invalid RFC 3339 |
| `400` | `rp_id_mismatch` | Request `rp_id` does not match server `rp_id` |
| `401` | `key_id_mismatch` | Request `key_id` does not match enrolled device `key_id` |
| `401` | `invalid_signature` | Invalid Base64, invalid DER, or failed ECDSA-P256-SHA256 verification |
| `403` | `untrusted_peer` | Missing or WhoIs-rejected tailnet peer identity |
| `403` | `unenrolled_device` | Peer or `device_id` is not enrolled |
| `403` | `device_identity_mismatch` | Authenticated peer does not own the target `device_id` |
| `403` | `device_revoked` | Device has been revoked |
| `403` | `simulated_rejected` | `simulated: true` rejected in production mode |
| `404` | `event_not_found` | Unknown `event_id` |
| `404` | `device_not_found` | Unknown `device_id` on APNs update / revoke |
| `409` | `device_already_enrolled` | Attempt to overwrite an existing device/key during pairing |
| `409` | `already_resolved` | Event already resolved by a different decision |
| `409` | `replay_conflict` | Reused `decision_id` with differing signed fields or signature |
| `410` | `event_expired` | Event deadline (`expiry`) has passed |
| `413` | `payload_too_large` | `POST /api/v1/pairing/complete` body exceeds 16 KiB |

## 6. Audit Logging

Pairing enrollments, APNs updates, revocations, decision acceptances, and verification/policy failures emit structured `AuditRecord` entries capturing timestamp, event kind, `device_id`, `tailnet_identity`, `event_id`, `decision_id`, outcome, and reason. Raw secret payloads and private keys are never logged.

## 7. Security Boundaries

- Content plane is tailnet-only; push notifications never carry event content.
- Unreachable clients, unverified signatures, or expired events always fail closed.
- Passkey/Face ID short-lived session bearer tokens are intentionally deferred to a future versioned extension so v1 pairing and daemon wiring stay minimal and auditable.
