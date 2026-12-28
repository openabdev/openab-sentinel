# Sentinel Android

Android v1 companion app for `openab-sentinel`, built on the frozen `sentinel-gate-api-contract.md` / `sentinel-gate-core` contract.

## Build & Test

Requires JDK 17 and Android SDK platform 35 (`build-tools;35.0.0`):

```bash
cd apps/android
./gradlew --no-daemon testDebugUnitTest assembleDebug
```

Debug APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## `placeholder-card.html` vs. Daemon-Served SPA

`app/src/main/assets/placeholder-card.html` is a **local bundled card-deck UI shell** used for:

- **Offline Demo Mode**: renders the 4 fictional sample cards (`demo-org/demo-repo`, RFC 5737 IPs) with zero network egress.
- **Initial v1 shell rendering**: displays live events fetched via the native client without fetching remote HTML/JS assets.

### Relationship to the daemon-served SPA

Both `placeholder-card.html` and the daemon-served SPA share the same WebView bridge contract enforced by `SentinelBridge`:

- **Native → Web**: `window.SentinelApp.applyTheme(themeId)`, `window.SentinelApp.setSwipeConfig({swapSwipeDirection})`, `window.SentinelApp.setEvents(events)`
- **Web → Native** (strict 3-method allowlist via `SentinelNative` and the `window.webkit.messageHandlers` shim): `signDecision({eventId, decision})`, `openEvent({id})`, and local-only `dismissExpired({eventId})`

`WebViewOriginAllowlist` restricts navigation and JS bridge dispatch strictly to `file:///android_asset/placeholder-card.html` or the actively paired daemon origin.

### Ownership & Sync

The **Android app maintainer / PR author** changing `SentinelBridge` or the card-event schema owns keeping `app/src/main/assets/placeholder-card.html` in sync with the daemon-served SPA contract. When the daemon SPA's event payload shape or bridge contract changes, update `placeholder-card.html` (and `BridgeContractTest`) in the same PR or tracked follow-up issue.

## Security Notes

- **Hardware-backed signing keys**: Production pairing fails closed (`KeyStoreError.HardwareKeyRequired`) before calling `/api/v1/pairing/complete` unless the key reports `insideSecureHardware == true` and an accepted hardware source (`STRONGBOX`, `TEE`, or `HARDWARE_UNSPECIFIED` on API < 31). Software/unknown/unavailable keys are rejected in release builds; software-backed simulated keys are only allowed behind `BuildConfig.DEBUG` with explicit `simulated = true`.
- **Per-endpoint key aliases**: Each paired endpoint uses its own deterministic Android Keystore alias. Re-pairing generates a `.pending.<nonce>` candidate alias and only switches after `/api/v1/pairing/complete` returns `201 Created`; failed re-pairs clean up the candidate alias and preserve the previous working key.
- **Biometric gate (v1 trade-off)**: `BiometricPrompt` (`BIOMETRIC_STRONG`) is currently a UI-layer gate without a `CryptoObject` / `setUserAuthenticationRequired(true)` key binding, so a single enrolled EC P-256 key can serve #130's dynamic 4-tier policy.
- **Demo Mode zero-egress**: When Demo Mode is active, `SentinelSessionRouter` routes all HTTP, pairing, and WebSocket calls through `DemoTransport`, which throws `DemoNetworkDisabledException` and increments `attemptCount`.

## Pre-Deploy Device Verification

Before shipping gate or mobile push changes, run the standard 4-scenario real-device push E2E checklist ([docs/runbooks/pre-deploy-device-checklist.md](../../docs/runbooks/pre-deploy-device-checklist.md)) using [`tests/device/push_e2e.py`](../../tests/device/push_e2e.py) (`background`, `locked`, `killed`, `foreground`).
