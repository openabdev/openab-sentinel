# Sentinel iOS Hybrid Bridge Contract

Status: Skeleton contract for **openabdev/openab-sentinel#126** (Phase 2).
Pilot enablement (`enabled = true`), production APNs delivery, and OTA publishing are **not** authorized by this document.

## 1. Capability Split

The iOS client is a strict hybrid split: **native shell for identity & delivery; SPA (`WKWebView`) for presentation**.

| Layer | Owns | Must NEVER Do |
| --- | --- | --- |
| **Native shell (Swift / iOS)** | APNs registration & receipt, Secure Enclave device key signing, Face ID gate (before signing), notification tap deep-link routing, offline decision queue, Passkey + Face ID pairing (`endpoint` → well-known config → passkey + device key + APNs token), user settings persistence (endpoint profiles, theme ID, connection mode). | Render gate event cards natively. |
| **SPA (`WKWebView`, served by Sentinel via `sentinel-gate-core`)** | Card list, card rendering & theme application (Style B "action-first" default), full body/diff view, audit history. | Access private keys, Secure Enclave handles, raw APNs tokens, Passkey credentials, or GitHub credentials. |

> **Web NEVER touches keys; Native NEVER renders cards.**

## 2. Action Bridge (Strictly 3 Methods)

The native shell registers **exactly three** `WKScriptMessageHandler` channels on the `WKWebView`'s `WKUserContentController`. Any other method name is rejected by `SentinelBridge.allowedMethods`.

### 2.1 `signDecision(eventId, decision)`

- **JS channel**: `window.webkit.messageHandlers.signDecision.postMessage({ eventId, decision })`
- **Request payload**:
  ```json
  {
    "eventId": "evt_01JXYZ...",
    "decision": "approve"
  }
  ```
- **Constraints**:
  - `eventId`: non-empty string identifying the gate event.
  - `decision`: enum, strictly `"approve"` or `"deny"` (aligned with frozen `#135` contract).
- **Native execution flow**:
  1. Validate payload strictly against `SignDecisionRequest`.
  2. Present Face ID / owner-presence gate (`SigningService.authenticateOwnerPresence`).
  3. Sign `{ eventId, decision, timestamp }` with the Secure Enclave device key (`SigningService.signDecision`).
  4. Submit the signed decision to Sentinel (direct tailnet path or signed relay) or enqueue in `OfflineDecisionQueue` when offline.
  5. Notify the SPA of result only as a status callback (never returning key material).

### 2.2 `openEvent(id)`

- **JS channel**: `window.webkit.messageHandlers.openEvent.postMessage({ id })`
- **Request payload**:
  ```json
  {
    "id": "evt_01JXYZ..."
  }
  ```
- **Constraints**:
  - `id`: non-empty string identifying the gate event.
- **Native execution flow**:
  1. Validate payload strictly against `OpenEventRequest`.
  2. Route the app to the event detail context (also reused by APNs notification tap deep-linking).

### 2.3 `dismissExpired(id)`

- **JS channel**: `window.webkit.messageHandlers.dismissExpired.postMessage({ id })`
- **Request payload**:
  ```json
  {
    "id": "evt_01JXYZ..."
  }
  ```
- **Constraints**:
  - `id`: non-empty string identifying the retained expired grey card.
  - Local presentation removal only: **never** signs, **never** sends any decision over the network, and **never** removes an active unexpired pending card.
- **Native execution flow**:
  1. Validate payload strictly against `DismissExpiredRequest`.
  2. Drop the card from `LiveFeedState.retainedExpiredCards` (keeping it tombstoned so refreshes cannot resurrect it).
  3. Re-render the deck synchronously; when count reaches `0`, the expired section disappears.

### 2.4 Disallowed Bridge Operations

The following must **never** be exposed to JS:
- Reading or exporting Secure Enclave keys / key handles.
- Calling signing directly without the Face ID gate.
- Reading raw APNs tokens or pairing secrets.
- Changing endpoint profiles, connection mode, or executing arbitrary HTTP requests with native credentials.

## 3. Theme / Config Handoff

Theme definitions are owned by `sentinel-gate-core` so web and iOS never drift.

- The user selects a theme ID in native `SettingsView` (default: **`style-b`**, "action-first": Action → Target → Caller → Content).
- Native passes the selected `themeId` (and non-sensitive display config only) to the SPA via:
  ```js
  window.SentinelApp?.applyTheme("style-b");
  ```
- Allowed initial theme IDs in the skeleton: `style-a`, `style-b` (default), `style-c`, `style-d`.

## 4. Two-Layer Identity Contract

Sentinel separates **device identity** from **owner presence**:

1. **Device layer — tailnet node identity (direct-bind)**
   - Proves *"this request came from the owner's enrolled phone"*.
2. **Owner-presence layer — Passkey / Face ID**
   - Proves *"the owner is physically present and intentionally approving"*.

**Mode behavior:**
- **Direct tailnet mode**: both layers apply (tailnet direct-bind + Face ID/Passkey gate before signing).
- **Relay mode** (no tailnet source identity): authentication is carried by the **Passkey assertion + Secure Enclave device signature**. The public relay only observes the opaque signed decision payload, never event body/diff or GitHub credentials.

### Pairing Flow (Self-Hosted, No Hardcoded Endpoint)

Profiles are keyed by the user-configured endpoint URL (supporting multiple Sentinel instances):

1. User enters Sentinel `endpoint` URL in `SettingsView`.
2. App fetches well-known configuration from the endpoint (`RP ID`, server public key, supported capabilities).
3. App enrolls:
   - Passkey credential (scoped to RP ID),
   - Secure Enclave device signing key,
   - APNs device token.

## 5. Connection Mode Contract

Connection mode is a user setting in `SettingsView`:

| Mode | Behavior | Default |
| --- | --- | --- |
| **APNs Push (`apns`)** | No standing connection. APNs delivers minimal wake-up payload (`action` + `target` only, no sensitive body); opening the app fetches full event details from Sentinel. | **Yes (default)** |
| **WebSocket (`websocket`)** | Persistent WebSocket **only while the app is foregrounded** for real-time card updates. While connected online, Sentinel suppresses duplicate push notifications (YILAI policy: online ⇒ no push). | No |

> **Honest iOS background semantics:** iOS suspends background WebSockets. Therefore, "persistent WebSocket" is strictly a **foreground-only** behavior. **Both modes converge on APNs wake-up when the app is in the background.**

## 6. Fail-Closed Guarantee

If delivery fails, signing is cancelled, or an event reaches its `expiry` timestamp without a verified decision, Sentinel fails closed and automatically rejects the action.
