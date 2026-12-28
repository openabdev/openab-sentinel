# Pre-Deploy Real-Device Verification Checklist

Standard pre-deploy device checklist for `openab-sentinel` gate server and mobile app releases (Android FCM + iOS APNs). Run this checklist before promoting any change that touches push delivery (`apns.rs`, `fcm.rs`, `store.rs`, `sync.rs`), mobile notification pipelines (`ApprovalNotifier`, `SentinelMessagingService`, `APNsService`), or background WebSocket reconnect handling.

> **Release gate:** All 4 push scenarios (`background`, `locked`, `killed`, `foreground`) MUST **PASS** on both Android (FCM) and iOS (APNs). Any `FAIL` blocks deployment until resolved.

## 1. Prerequisites & Environment

Never commit real device serials, UDIDs, hostnames, IPs, or tokens. Supply runtime configuration via environment variables or CLI flags:

| Variable | Required for | Purpose |
| --- | --- | --- |
| `ANDROID_SERIAL` | Android | Target device serial from `adb devices` |
| `IOS_UDID` | iOS | Target device UDID from `xcrun devicectl list devices` |
| `SENTINEL_GATE_URL` | Optional | Gate base URL (e.g. `https://<gate-host>:<port>`) |
| `SENTINEL_TRIGGER_CMD` | Both | Command creating a **harmless test card** and printing `{"event_id": "..."}` (never touch real pending Red cards) |
| `SENTINEL_AUDIT_CMD` | iOS (recommended for Android too) | Command printing recent server push audit/log lines (`sentinel-gate-core` JSONL or stderr) |
| `SENTINEL_VERIFY_CARD_CMD` | Optional | Command verifying the card is visible/open in-app |

Confirm host tools and devices are reachable:

```bash
adb devices
xcrun devicectl list devices
```

Confirm push registration prerequisites on the test devices:
- **Android**: Firebase `google-services.json` was present at build time; **Settings → Push (FCM)** shows `Active`; OS notification permission (`POST_NOTIFICATIONS`) is granted for `com.ttmuse.sentinel` channel `sentinel_approval_requests`.
- **iOS**: Signed with APNs entitlement matching the gate's `APNS_ENVIRONMENT` (`sandbox` for Debug, `production` for TestFlight/Release); OS notification permission is granted for `com.ttmuse.sentinel`.

## 2. Offline Harness Self-Test (Pre-Flight)

Validate the E2E harness, notification/audit parsers, timeout detection, and secret redaction before touching physical devices:

```bash
python3 -m unittest discover -s tests/device -v
python3 tests/device/push_e2e.py --self-test
python3 tests/device/push_e2e.py --dry-run --platform both --scenario all
```

## 3. Automated 4-Scenario Push E2E Regression (`#462`)

Run the full matrix covering all 4 required states:

1. **`background`**: Sentinel backgrounded with another app in foreground → harmless card triggered → system notification posted within timeout → tapping/opening launches Sentinel and shows the card.
2. **`locked`**: Screen off / locked (optionally with `--force-idle` for Android Doze) → harmless card triggered → system notification posted within timeout → unlocking/opening shows the card.
3. **`killed`**: Sentinel force-stopped (`am force-stop` / `devicectl process terminate`) → harmless card triggered → system notification posted within timeout → opening launches Sentinel and shows the card.
4. **`foreground` (Control)**: Sentinel in foreground → harmless card triggered → card appears in-app with **zero** duplicate system notification spam.

### Android (FCM)

```bash
python3 tests/device/push_e2e.py \
  --platform android \
  --scenario all \
  --force-idle \
  --timeout-secs 15 \
  --format markdown \
  --json-out /tmp/sentinel-push-e2e-android.json
```

### iOS (APNs)

```bash
python3 tests/device/push_e2e.py \
  --platform ios \
  --scenario all \
  --timeout-secs 15 \
  --format markdown \
  --json-out /tmp/sentinel-push-e2e-ios.json
```

### Combined Run (Android + iOS)

```bash
python3 tests/device/push_e2e.py \
  --platform both \
  --scenario all \
  --timeout-secs 15 \
  --format markdown \
  --json-out /tmp/sentinel-push-e2e.json \
  --markdown-out /tmp/sentinel-push-e2e.md
```

## 4. Verification Sign-Off Checklist

- [ ] Offline self-test (`--self-test`) and unit tests (`tests/device/test_push_e2e.py`) pass.
- [ ] **Android — `background`**: PASS (notification posted in `sentinel_approval_requests`, generic title/text only, card opens).
- [ ] **Android — `locked` / Doze**: PASS (notification posted while locked/idle, card opens on unlock).
- [ ] **Android — `killed`**: PASS (notification posted after `am force-stop`, cold-starts into card).
- [ ] **Android — `foreground` (Control)**: PASS (card visible in-app, 0 duplicate notifications).
- [ ] **iOS — `background`**: PASS (server APNs `sent` confirmed, notification delivered, card opens).
- [ ] **iOS — `locked`**: PASS (server APNs `sent` confirmed, notification delivered on lock screen, card opens).
- [ ] **iOS — `killed`**: PASS (server APNs `sent` confirmed after process terminate, notification delivered, card opens).
- [ ] **iOS — `foreground` (Control)**: PASS (card visible in-app, no duplicate banner spam).
- [ ] **Privacy check**: Visible notifications display generic text only (`Sentinel` / `New approval request`) and never leak `event_id`, repo names, or payloads; pasted Markdown report contains zero tokens, IPs, hostnames, serials, or UDIDs.

## 5. Recording Results & Failure Triage

1. Paste the redacted Markdown summary table (`--format markdown`) into the release PR or tracking issue.
2. If any scenario returns `FAIL`:
   - **Timeout with 0 notifications (Android)**: Inspect server FCM audit (`skipped_no_token`, `failed_transient`, or unexpected WS-based suppression) and verify `google-services.json` / FCM token sync on-device.
   - **APNs `skipped_env_mismatch` or `skipped_no_token` (iOS)**: Verify the build's APNs entitlement (`sandbox` vs `production`) matches the gate server's `APNS_ENVIRONMENT` and that `PATCH /api/v1/devices/{id}/apns` succeeded.
   - **Foreground duplicate notification spam**: Check client-side dedup (`NotificationDedupTracker` on Android, `APNsForegroundPresentationPolicy` on iOS).
   - **Privacy violation**: Block release immediately — `event_id` or payload content leaked into visible notification text.
