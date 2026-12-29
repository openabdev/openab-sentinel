#!/usr/bin/env python3
"""Unit tests for tests/device/push_e2e.py (#462).

Validates notification-dump parsing, iOS process parsing, server push audit parsing,
4-scenario orchestration (Android FCM + iOS APNs), timeout/FAIL detection, foreground
duplicate-spam detection, privacy-invariant checks, CLI dry-run/self-test, and strict
secret redaction. Zero physical devices required.

Run from repo root:
    python3 -m unittest discover -s tests/device -v
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Optional, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import push_e2e as pe  # noqa: E402


SAMPLE_DUMPSYS_NOTIF = """
Current Notification Manager state:
  Notification List:
    NotificationRecord(0x1111111 pkg=com.android.systemui user=UserHandle{0} id=100 tag=null key=0|com.android.systemui|100|null|1000)
      channel=system_channel
      postTime=1735400000000
      extras={
        android.title=String (System Update)
        android.text=String (Ready)
      }
    NotificationRecord(0x2222222 pkg=com.ttmuse.sentinel user=UserHandle{0} id=22401 tag=sentinel_event_9f8e7d6c key=0|com.ttmuse.sentinel|22401|sentinel_event_9f8e7d6c|10342)
      channel=sentinel_approval_requests
      postTime=1735400012345
      extras={
        android.title=String (Sentinel)
        android.text=String (New approval request)
      }
"""

SAMPLE_IOS_PROCS_RUNNING = json.dumps(
    {
        "result": {
            "runningProcesses": [
                {
                    "processIdentifier": 412,
                    "bundleIdentifier": "com.apple.Preferences",
                    "executable": "/Applications/Preferences.app/Preferences",
                },
                {
                    "processIdentifier": 891,
                    "bundleIdentifier": "com.ttmuse.sentinel",
                    "executable": "/private/var/containers/Bundle/Application/UUID/Sentinel.app/Sentinel",
                },
            ]
        }
    }
)

SAMPLE_IOS_PROCS_STOPPED = json.dumps(
    {
        "result": {
            "runningProcesses": [
                {
                    "processIdentifier": 412,
                    "bundleIdentifier": "com.apple.Preferences",
                    "executable": "/Applications/Preferences.app/Preferences",
                }
            ]
        }
    }
)


class MockAndroidRunner(pe.CommandRunner):
    """Simulates adb + trigger + verify hooks for all 4 Android scenarios."""

    def __init__(
        self,
        *,
        post_notif_on_trigger: bool = True,
        post_notif_in_foreground: bool = False,
        leak_event_id_in_notif: bool = False,
        fcm_audit_line: Optional[str] = None,
        prove_screen_locked: bool = True,
        gate_http_status: int = 200,
        shade_has_notification: bool = True,
        override_notif_tag: Optional[str] = None,
    ) -> None:
        self.now = 0.0
        self.fg_pkg = pe.DEFAULT_ANDROID_PKG
        self.running = True
        self.screen_locked = False
        self.prove_screen_locked = prove_screen_locked
        self.gate_http_status = gate_http_status
        self.shade_has_notification = shade_has_notification
        self.override_notif_tag = override_notif_tag
        self.notifications: list[str] = []
        self.commands: list[list[str]] = []
        self.post_notif_on_trigger = post_notif_on_trigger
        self.post_notif_in_foreground = post_notif_in_foreground
        self.leak_event_id_in_notif = leak_event_id_in_notif
        self.fcm_audit_line = fcm_audit_line
        self.last_event_id: Optional[str] = None
        self._seq = 0

    def http_get_json(self, url: str, *, timeout: float = 10.0) -> tuple[int, Any]:
        if self.gate_http_status == 200:
            return 200, {"event_id": self.last_event_id or "ev-gate"}
        return self.gate_http_status, None

    def sleep(self, sec: float) -> None:
        self.now += sec

    def _add_notif(self, event_id: str) -> None:
        self._seq += 1
        tag = self.override_notif_tag or pe.expected_android_notification_tag(event_id)
        text = f"Approve {event_id}" if self.leak_event_id_in_notif else "New approval request"
        self.notifications.append(
            f"NotificationRecord(0x{self._seq:04x} pkg=com.ttmuse.sentinel user=UserHandle{{0}} "
            f"id=22401 tag={tag} "
            f"key=0|com.ttmuse.sentinel|22401|{tag}|10342)\n"
            f"  channel=sentinel_approval_requests\n"
            f"  postTime=173540000{self._seq}\n"
            f"  android.title=String (Sentinel)\n"
            f"  android.text=String ({text})\n"
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 30.0,
        env_overrides: Optional[dict[str, str]] = None,
    ) -> pe.CommandResult:
        cmd_list = list(argv)
        self.commands.append(cmd_list)
        joined = " ".join(cmd_list)

        if "KEYCODE_HOME" in joined:
            self.fg_pkg = "com.android.launcher"
            return pe.CommandResult(0, "", "")
        if "KEYCODE_SLEEP" in joined:
            self.screen_locked = True
            return pe.CommandResult(0, "", "")
        if "KEYCODE_WAKEUP" in joined:
            self.screen_locked = False
            return pe.CommandResult(0, "", "")
        if "dumpsys power" in joined:
            if self.screen_locked and self.prove_screen_locked:
                return pe.CommandResult(0, "  mWakefulness=Asleep\n  Display Power: state=OFF\n", "")
            return pe.CommandResult(0, "  mWakefulness=Awake\n  Display Power: state=ON\n", "")
        if "monkey -p com.android.settings" in joined:
            self.fg_pkg = "com.android.settings"
            return pe.CommandResult(0, "", "")
        if "am start -n com.ttmuse.sentinel" in joined:
            self.fg_pkg = pe.DEFAULT_ANDROID_PKG
            self.running = True
            return pe.CommandResult(0, "Starting: Intent", "")
        if "am force-stop com.ttmuse.sentinel" in joined:
            self.running = False
            self.fg_pkg = "com.android.launcher"
            return pe.CommandResult(0, "", "")
        if "pidof com.ttmuse.sentinel" in joined:
            return pe.CommandResult(0, "4242\n", "") if self.running else pe.CommandResult(1, "", "")
        if "dumpsys activity activities" in joined:
            return pe.CommandResult(
                0, f"  topResumedActivity=ActivityRecord{{1 u0 {self.fg_pkg}/.MainActivity t1}}\n", ""
            )
        if "dumpsys notification --noredact" in joined:
            return pe.CommandResult(0, "\n".join(self.notifications), "")
        if cmd_list[0] == "mock-trigger":
            scenario = (env_overrides or {}).get("SENTINEL_E2E_SCENARIO", "unknown")
            event_id = f"ev-android-{scenario}"
            self.last_event_id = event_id
            if scenario == "foreground":
                if self.post_notif_in_foreground:
                    self._add_notif(event_id)
            elif self.post_notif_on_trigger:
                self._add_notif(event_id)
            return pe.CommandResult(0, json.dumps({"event_id": event_id}), "")
        if cmd_list[0] == "mock-audit":
            if self.fcm_audit_line is not None:
                line = self.fcm_audit_line.replace("{event_id}", self.last_event_id or "")
                return pe.CommandResult(0, line, "")
            return pe.CommandResult(
                0, f"auth-proxy: fcm wakeup sent event_id={self.last_event_id} status=200\n", ""
            )
        if "uiautomator dump" in joined:
            return pe.CommandResult(0, "UI hierchary dumped to: /sdcard/sentinel_e2e_notif_ui.xml", "")
        if "cat /sdcard/sentinel_e2e_notif_ui.xml" in joined:
            if self.shade_has_notification:
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<hierarchy rotation="0">'
                    '<node text="Sentinel" bounds="[40,160][1040,220]" />'
                    '<node text="New approval request" bounds="[40,200][1040,400]" />'
                    '</hierarchy>'
                )
                return pe.CommandResult(0, xml, "")
            return pe.CommandResult(
                0,
                '<?xml version="1.0" encoding="UTF-8"?><hierarchy rotation="0"><node text="Other" bounds="[0,0][100,100]" /></hierarchy>',
                "",
            )
        if "input tap " in joined:
            self.fg_pkg = pe.DEFAULT_ANDROID_PKG
            self.running = True
            return pe.CommandResult(0, "", "")
        if cmd_list[0] == "mock-android-tap":
            self.fg_pkg = pe.DEFAULT_ANDROID_PKG
            self.running = True
            return pe.CommandResult(0, "tapped", "")
        if cmd_list[0] == "mock-verify":
            return pe.CommandResult(0, "ok", "")
        return pe.CommandResult(0, "", "")


class MockIOSRunner(pe.CommandRunner):
    """Simulates xcrun devicectl + server APNs audit + trigger hooks for all 4 iOS scenarios."""

    def __init__(
        self,
        *,
        audit_outcome: str = "sent",
        audit_reason: Optional[str] = None,
        audit_stdout: Optional[str] = None,
        bg_running: bool = True,
        gate_http_status: int = 200,
    ) -> None:
        self.now = 0.0
        self.running = True
        self.bg_running = bg_running
        self.gate_http_status = gate_http_status
        self.audit_outcome = audit_outcome
        self.audit_reason = audit_reason
        self.audit_stdout = audit_stdout
        self.last_event_id: Optional[str] = None
        self.commands: list[list[str]] = []
        self.sleep_calls = 0
        self.audit_calls = 0

    def http_get_json(self, url: str, *, timeout: float = 10.0) -> tuple[int, Any]:
        if self.gate_http_status == 200:
            return 200, {"event_id": self.last_event_id or "ev-gate"}
        return self.gate_http_status, None

    def sleep(self, sec: float) -> None:
        self.sleep_calls += 1
        self.now += sec

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 30.0,
        env_overrides: Optional[dict[str, str]] = None,
    ) -> pe.CommandResult:
        cmd_list = list(argv)
        self.commands.append(cmd_list)
        joined = " ".join(cmd_list)

        if "info processes" in joined:
            procs: list[dict[str, Any]] = []
            if self.bg_running:
                procs.append(
                    {
                        "processIdentifier": 412,
                        "bundleIdentifier": "com.apple.Preferences",
                        "executable": "/Applications/Preferences.app/Preferences",
                    }
                )
            if self.running:
                procs.append(
                    {
                        "processIdentifier": 891,
                        "bundleIdentifier": "com.ttmuse.sentinel",
                        "executable": "/private/var/containers/Bundle/Application/UUID/Sentinel.app/Sentinel",
                    }
                )
            return pe.CommandResult(0, json.dumps({"result": {"runningProcesses": procs}}), "")
        if "process terminate" in joined:
            self.running = False
            return pe.CommandResult(0, "", "")
        if "process launch" in joined:
            if pe.DEFAULT_IOS_BUNDLE_ID in joined:
                self.running = True
            return pe.CommandResult(0, "Launched", "")
        if cmd_list[0] == "mock-trigger":
            scenario = (env_overrides or {}).get("SENTINEL_E2E_SCENARIO", "unknown")
            self.last_event_id = f"ev-ios-{scenario}"
            return pe.CommandResult(0, json.dumps({"event_id": self.last_event_id}), "")
        if cmd_list[0] == "mock-audit":
            self.audit_calls += 1
            if self.audit_stdout is not None:
                text = self.audit_stdout.replace("{event_id}", self.last_event_id or "")
                return pe.CommandResult(0, text, "")
            if self.audit_outcome == "timeout":
                return pe.CommandResult(0, "", "")
            row: dict[str, Any] = {
                "platform": "apns",
                "event_id": self.last_event_id,
                "device_id": "dev-ios-1",
                "outcome": self.audit_outcome,
            }
            if self.audit_reason:
                row["reason"] = self.audit_reason
            return pe.CommandResult(0, json.dumps(row) + "\n", "")
        if cmd_list[0] == "mock-ios-lock":
            return pe.CommandResult(0, "locked", "")
        if cmd_list[0] == "mock-ios-notify-check":
            return pe.CommandResult(0, "ok", "")
        if cmd_list[0] == "mock-verify":
            return pe.CommandResult(0, "ok", "")
        return pe.CommandResult(0, "", "")


class ParserTests(unittest.TestCase):
    def test_parse_android_notifications(self) -> None:
        records = pe.parse_android_notifications(SAMPLE_DUMPSYS_NOTIF, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec.package, "com.ttmuse.sentinel")
        self.assertEqual(rec.notification_id, 22401)
        self.assertEqual(rec.tag, "sentinel_event_9f8e7d6c")
        self.assertEqual(rec.channel_id, "sentinel_approval_requests")
        self.assertEqual(rec.title, "Sentinel")
        self.assertEqual(rec.text, "New approval request")
        self.assertEqual(rec.post_time, 1735400012345)

    def test_parse_android_foreground_package(self) -> None:
        out = "  mResumedActivity: ActivityRecord{abc u0 com.ttmuse.sentinel/.ui.MainActivity t42}\n"
        self.assertEqual(pe.parse_android_foreground_package(out), "com.ttmuse.sentinel")
        win = "  mCurrentFocus=Window{def u0 com.android.settings/com.android.settings.Settings}\n"
        self.assertEqual(pe.parse_android_foreground_package(win), "com.android.settings")

    def test_parse_ios_processes_json(self) -> None:
        self.assertEqual(pe.parse_ios_processes_json(SAMPLE_IOS_PROCS_RUNNING, "com.ttmuse.sentinel"), [891])
        self.assertEqual(pe.parse_ios_processes_json(SAMPLE_IOS_PROCS_STOPPED, "com.ttmuse.sentinel"), [])
        self.assertEqual(pe.parse_ios_processes_json("not-json", "com.ttmuse.sentinel"), [])

    def test_parse_push_audit_records_jsonl_and_stderr(self) -> None:
        raw = "\n".join(
            [
                '{"platform":"apns","event_id":"ev-1","device_id":"d1","outcome":"sent"}',
                'sentinel-gate-core: fcm event_id=ev-1 device_id=d2 outcome=skipped_no_token reason=missing_fcm_token',
                'sentinel-gate-core: apns event_id=ev-2 device_id=d3 ApnsSendOutcome::Sent',
            ]
        )
        ev1 = pe.parse_push_audit_records(raw, event_id="ev-1")
        self.assertEqual(len(ev1), 2)
        self.assertEqual(ev1[0].platform, "apns")
        self.assertEqual(ev1[0].outcome, "sent")
        self.assertEqual(ev1[1].platform, "fcm")
        self.assertEqual(ev1[1].outcome, "skipped_no_token")
        self.assertEqual(ev1[1].reason, "missing_fcm_token")

        ev2 = pe.parse_push_audit_records(raw, event_id="ev-2")
        self.assertEqual(len(ev2), 1)
        self.assertEqual(ev2[0].outcome, "sent")


class RedactionTests(unittest.TestCase):
    def test_redacts_tokens_hosts_ips_emails_and_device_ids(self) -> None:
        raw = (
            "Authorization: Bearer super_secret_jwt_12345 "
            "X-Sentinel-Key: caller_secret_xyz "
            "apns_token=a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 "
            "fcm_token=fcmPrefix12345:APA91bFakeRegistrationToken9876543210 "
            "url=https://box1.tail99999.ts.net:8444/api ip=100.100.10.5 "
            "email=tester@example.org serial=PIX10A_SERIAL udid=00008110-FAKEUDID"
        )
        scrubbed = pe.redact_sensitive(raw, extra_literals=("PIX10A_SERIAL", "00008110-FAKEUDID"))
        for secret in (
            "super_secret_jwt_12345",
            "caller_secret_xyz",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "APA91bFakeRegistrationToken9876543210",
            "box1.tail99999.ts.net",
            "100.100.10.5",
            "tester@example.org",
            "PIX10A_SERIAL",
            "00008110-FAKEUDID",
        ):
            self.assertNotIn(secret, scrubbed)


class ScenarioOrchestrationTests(unittest.TestCase):
    def test_android_all_four_scenarios_pass(self) -> None:
        mock = MockAndroidRunner()
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=pe.ALL_SCENARIOS,
            android_serial="FAKE_SERIAL_01",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=3.0,
            poll_interval_secs=0.5,
            foreground_settle_secs=0.5,
            force_idle=True,
        )
        results = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(len(results), 4)
        for res in results:
            self.assertEqual(res.status, "PASS", f"{res.scenario} failed: {res.detail}")
        # Verify Doze was both forced and unforced
        joined_cmds = [" ".join(c) for c in mock.commands]
        self.assertTrue(any("deviceidle force-idle" in c for c in joined_cmds))
        self.assertTrue(any("deviceidle unforce" in c for c in joined_cmds))

    def test_android_background_timeout_fails(self) -> None:
        mock = MockAndroidRunner(post_notif_on_trigger=False)
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        results = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(results[0].status, "FAIL")
        self.assertIn("timed out", results[0].detail)

    def test_android_foreground_duplicate_spam_fails(self) -> None:
        mock = MockAndroidRunner(post_notif_in_foreground=True)
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("foreground",),
            trigger_cmd="mock-trigger",
            foreground_settle_secs=0.5,
        )
        results = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(results[0].status, "FAIL")
        self.assertIn("duplicate notification spam", results[0].detail)

    def test_android_privacy_leak_fails(self) -> None:
        mock = MockAndroidRunner(leak_event_id_in_notif=True)
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        results = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(results[0].status, "FAIL")
        self.assertIn("privacy violation", results[0].detail)

    def test_ios_all_four_scenarios_pass(self) -> None:
        mock = MockIOSRunner(audit_outcome="sent")
        cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=pe.ALL_SCENARIOS,
            ios_udid="FAKE-IOS-UDID-0001",
            ios_device_id="dev-ios-1",
            ios_lock_cmd="mock-ios-lock",
            ios_notify_check_cmd="mock-ios-notify-check",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=3.0,
            poll_interval_secs=0.5,
            foreground_settle_secs=0.5,
        )
        results = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(len(results), 4)
        for res in results:
            self.assertEqual(res.status, "PASS", f"{res.scenario} failed: {res.detail}")

    def test_ios_skipped_no_token_fails_fast(self) -> None:
        mock = MockIOSRunner(audit_outcome="skipped_no_token", audit_reason="missing_apns_token")
        cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            timeout_secs=5.0,
            poll_interval_secs=0.5,
        )
        results = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(results[0].status, "FAIL")
        self.assertIn("skipped_no_token", results[0].detail)


class PushAuditParser465Tests(unittest.TestCase):
    """F1: Validate exact #465 server stderr/journalctl & audit.jsonl parsing with zero false positives."""

    def test_parse_live_465_apns_and_fcm_journalctl_lines(self) -> None:
        raw = "\n".join(
            [
                "Dec 28 19:00:01 host auth-proxy[1234]: auth-proxy: apns wakeup sent event_id=ev-465 device_id=dev-ios-1 status=200",
                "sentinel-gate-core: apns wakeup skipped_no_token event_id=ev-465 device_id=dev-ios-2 reason=missing_apns_token",
                'auth-proxy: apns wakeup skipped_env_mismatch event_id=ev-465 device_id=dev-ios-3 configured=production device_env=Some("sandbox")',
                "auth-proxy: apns wakeup unregistered event_id=ev-465 device_id=dev-ios-4 status=410",
                "auth-proxy: apns wakeup failed_permanent event_id=ev-465 device_id=dev-ios-5 status=400",
                "auth-proxy: apns wakeup failed_transient event_id=ev-465 device_id=dev-ios-6 status=Some(503)",
                "auth-proxy: apns wakeup dispatch timed out event_id=ev-465 timeout_ms=5000",
                "auth-proxy: fcm wakeup sent event_id=ev-465 status=200",
                "sentinel-gate-core: fcm wakeup skipped_no_token event_id=ev-465 device_id=dev-and-2 reason=missing_fcm_token",
                "auth-proxy: fcm wakeup invalid_token event_id=ev-465 status=404",
                "auth-proxy: fcm wakeup failed_permanent event_id=ev-465 status=403",
                "auth-proxy: fcm wakeup failed_transient event_id=ev-465 status=Some(500)",
                "auth-proxy: fcm wakeup dispatch timed out event_id=ev-465 timeout_ms=4000",
            ]
        )
        recs = pe.parse_push_audit_records(raw, event_id="ev-465")
        self.assertEqual(len(recs), 13)

        apns_by_outcome = {r.outcome: r for r in recs if r.platform == "apns"}
        self.assertEqual(apns_by_outcome["sent"].status, 200)
        self.assertEqual(apns_by_outcome["sent"].device_id, "dev-ios-1")
        self.assertTrue(pe.is_push_audit_sent_ok(apns_by_outcome["sent"]))

        self.assertEqual(apns_by_outcome["skipped_no_token"].reason, "missing_apns_token")
        self.assertIn("configured=production", apns_by_outcome["skipped_env_mismatch"].reason or "")
        self.assertEqual(apns_by_outcome["unregistered"].status, 410)
        self.assertEqual(apns_by_outcome["failed_permanent"].status, 400)
        self.assertEqual(apns_by_outcome["failed_transient"].status, 503)
        self.assertEqual(apns_by_outcome["failed_timeout"].reason, "timeout_ms=5000")

        fcm_by_outcome = {r.outcome: r for r in recs if r.platform == "fcm"}
        self.assertEqual(fcm_by_outcome["sent"].status, 200)
        self.assertTrue(pe.is_push_audit_sent_ok(fcm_by_outcome["sent"]))
        self.assertEqual(fcm_by_outcome["skipped_no_token"].reason, "missing_fcm_token")
        self.assertEqual(fcm_by_outcome["invalid_token"].status, 404)
        self.assertEqual(fcm_by_outcome["failed_permanent"].status, 403)
        self.assertEqual(fcm_by_outcome["failed_transient"].status, 500)
        self.assertEqual(fcm_by_outcome["failed_timeout"].reason, "timeout_ms=4000")

    def test_parse_real_audit_jsonl_and_ignore_non_push_records(self) -> None:
        raw = "\n".join(
            [
                '{"timestamp":"2026-12-28T19:00:00Z","kind":"device_enroll","device_id":"dev-1","event_id":"ev-j1","outcome":"sent","reason":null}',
                '{"timestamp":"2026-12-28T19:00:01Z","kind":"apns_push","device_id":"dev-1","event_id":"ev-j1","outcome":"sent","reason":null}',
                '{"timestamp":"2026-12-28T19:00:02Z","kind":"fcm_push","device_id":"dev-2","event_id":"ev-j1","outcome":"invalid_token","reason":"UNREGISTERED"}',
            ]
        )
        recs = pe.parse_push_audit_records(raw, event_id="ev-j1")
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0].platform, "apns")
        self.assertTrue(pe.is_push_audit_sent_ok(recs[0]))
        self.assertEqual(recs[1].platform, "fcm")
        self.assertEqual(recs[1].outcome, "invalid_token")
        self.assertTrue(pe.is_push_audit_terminal_failure(recs[1]))

    def test_no_false_positives_on_non_2xx_prose_or_missing_event_id(self) -> None:
        raw = "\n".join(
            [
                "auth-proxy: apns wakeup sent event_id=ev-fp device_id=dev-1 status=500",
                "info: apns certificate was sent to key store event_id=ev-fp",
                "auth-proxy: apns wakeup sent device_id=dev-other status=200",
            ]
        )
        recs = pe.parse_push_audit_records(raw, event_id="ev-fp")
        # Only the status=500 line matches ev-fp, and it MUST NOT be treated as sent_ok.
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].status, 500)
        self.assertFalse(pe.is_push_audit_sent_ok(recs[0]))
        self.assertTrue(pe.is_push_audit_terminal_failure(recs[0]))


class FailClosedAndFailFastTests(unittest.TestCase):
    """F2 & F3: Verify zero fail-open paths and immediate fail-fast on terminal audit failures."""

    def test_missing_trigger_cmd_fails_closed(self) -> None:
        and_mock = MockAndroidRunner()
        and_cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
        )
        and_res = pe.PushE2ERunner(and_cfg, cmd=and_mock, clock=lambda: and_mock.now, sleeper=and_mock.sleep).run_all()
        self.assertEqual(and_res[0].status, "FAIL")
        self.assertIn("trigger", and_res[0].detail.lower())

        ios_mock = MockIOSRunner()
        ios_cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
        )
        ios_res = pe.PushE2ERunner(ios_cfg, cmd=ios_mock, clock=lambda: ios_mock.now, sleeper=ios_mock.sleep).run_all()
        self.assertEqual(ios_res[0].status, "FAIL")
        self.assertIn("trigger", ios_res[0].detail.lower())

    def test_missing_verify_card_and_gate_url_fails_closed(self) -> None:
        and_mock = MockAndroidRunner()
        and_cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        and_res = pe.PushE2ERunner(and_cfg, cmd=and_mock, clock=lambda: and_mock.now, sleeper=and_mock.sleep).run_all()
        self.assertEqual(and_res[0].status, "FAIL")
        self.assertIn("verify-card-cmd", and_res[0].detail)

        ios_mock = MockIOSRunner()
        ios_cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            ios_notify_check_cmd="mock-ios-notify-check",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        ios_res = pe.PushE2ERunner(ios_cfg, cmd=ios_mock, clock=lambda: ios_mock.now, sleeper=ios_mock.sleep).run_all()
        self.assertEqual(ios_res[0].status, "FAIL")
        self.assertIn("verify-card-cmd", ios_res[0].detail)

    def test_android_background_and_locked_require_fcm_server_audit(self) -> None:
        for scenario in ("background", "locked"):
            mock = MockAndroidRunner()
            cfg = pe.RunConfig(
                platforms=("android",),
                scenarios=(scenario,),
                trigger_cmd="mock-trigger",
                verify_card_cmd="mock-verify",
                timeout_secs=2.0,
                poll_interval_secs=0.5,
            )
            res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
            self.assertEqual(res[0].status, "FAIL", f"{scenario} must fail closed without server_audit_cmd")
            self.assertIn("server-audit-cmd", res[0].detail)

            mock_skip = MockAndroidRunner(
                fcm_audit_line="sentinel-gate-core: fcm wakeup skipped_no_token event_id={event_id} device_id=dev-1 reason=missing_fcm_token\n"
            )
            cfg_skip = pe.RunConfig(
                platforms=("android",),
                scenarios=(scenario,),
                trigger_cmd="mock-trigger",
                server_audit_cmd="mock-audit",
                verify_card_cmd="mock-verify",
                timeout_secs=5.0,
                poll_interval_secs=0.5,
            )
            res_skip = pe.PushE2ERunner(cfg_skip, cmd=mock_skip, clock=lambda: mock_skip.now, sleeper=mock_skip.sleep).run_all()
            self.assertEqual(res_skip[0].status, "FAIL", f"{scenario} must fail when FCM audit is skipped")
            self.assertIn("skipped_no_token", res_skip[0].detail)

    def test_ios_foreground_fails_closed_without_notify_check(self) -> None:
        mock = MockIOSRunner()
        cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("foreground",),
            ios_udid="FAKE-IOS-UDID-0001",
            trigger_cmd="mock-trigger",
            verify_card_cmd="mock-verify",
            foreground_settle_secs=0.5,
        )
        res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(res[0].status, "FAIL")
        self.assertIn("ios-notify-check-cmd", res[0].detail)

    def test_poll_server_push_audit_fails_fast_on_attempt_1(self) -> None:
        cases = [
            (
                "unregistered",
                "auth-proxy: apns wakeup unregistered event_id={event_id} device_id=dev-1 status=410\n",
                ("unregistered", "410"),
            ),
            (
                "failed_permanent",
                "auth-proxy: apns wakeup failed_permanent event_id={event_id} device_id=dev-1 status=400\n",
                ("failed_permanent", "400"),
            ),
            (
                "failed_transient",
                "auth-proxy: apns wakeup failed_transient event_id={event_id} device_id=dev-1 status=Some(503)\n",
                ("failed_transient", "503"),
            ),
            (
                "non_2xx_sent",
                "auth-proxy: apns wakeup sent event_id={event_id} device_id=dev-1 status=500\n",
                ("sent", "500"),
            ),
            (
                "dispatch_timeout",
                "auth-proxy: apns wakeup dispatch timed out event_id={event_id} timeout_ms=5000\n",
                ("failed_timeout", "timeout_ms=5000"),
            ),
        ]
        for label, line, expected_tokens in cases:
            with self.subTest(case=label):
                mock = MockIOSRunner(audit_stdout=line)
                cfg = pe.RunConfig(
                    platforms=("ios",),
                    scenarios=("background",),
                    ios_udid="FAKE-IOS-UDID-0001",
                    trigger_cmd="mock-trigger",
                    server_audit_cmd="mock-audit",
                    verify_card_cmd="mock-verify",
                    timeout_secs=30.0,
                    poll_interval_secs=1.0,
                )
                res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
                self.assertEqual(res[0].status, "FAIL")
                self.assertEqual(mock.audit_calls, 1, f"{label} must fail fast on attempt 1")
                self.assertEqual(mock.sleep_calls, 0, f"{label} must not sleep before failing")
                self.assertEqual(mock.now, 0.0, f"{label} must not loop to timeout")
                for tok in expected_tokens:
                    self.assertIn(tok, res[0].detail)

    def test_fcm_invalid_token_fails_fast_on_attempt_1(self) -> None:
        class _CountingAndroidMock(MockAndroidRunner):
            def __init__(self) -> None:
                super().__init__(
                    fcm_audit_line="auth-proxy: fcm wakeup invalid_token event_id={event_id} status=404\n"
                )
                self.audit_calls = 0
                self.sleep_calls = 0

            def sleep(self, sec: float) -> None:
                self.sleep_calls += 1
                super().sleep(sec)

            def run(self, argv: Sequence[str], *, timeout: float = 30.0, env_overrides=None) -> pe.CommandResult:
                if argv and argv[0] == "mock-audit":
                    self.audit_calls += 1
                return super().run(argv, timeout=timeout, env_overrides=env_overrides)

        mock = _CountingAndroidMock()
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=30.0,
            poll_interval_secs=1.0,
        )
        res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(res[0].status, "FAIL")
        self.assertEqual(mock.audit_calls, 1)
        self.assertEqual(mock.sleep_calls, 0)
        self.assertIn("invalid_token", res[0].detail)
        self.assertIn("404", res[0].detail)


class Round2FailClosedRegressionTests(unittest.TestCase):
    """B11-F1..F4 regression tests from PR #479 Round 1 review."""

    def test_b11_f1_gate_url_200_without_verify_card_cmd_fails_closed(self) -> None:
        # Android: gate_url returns HTTP 200, but --verify-card-cmd is absent -> MUST FAIL
        and_mock = MockAndroidRunner(gate_http_status=200)
        and_cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            gate_url="http://127.0.0.1:8444",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd=None,
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        and_res = pe.PushE2ERunner(
            and_cfg, cmd=and_mock, clock=lambda: and_mock.now, sleeper=and_mock.sleep
        ).run_all()
        self.assertEqual(and_res[0].status, "FAIL")
        self.assertTrue(and_res[0].checks.get("server_card_exists"))
        self.assertFalse(and_res[0].checks.get("card_verified"))
        self.assertIn("verify-card-cmd", and_res[0].detail)

        # iOS: gate_url returns HTTP 200, APNs sent + device notify ok, but --verify-card-cmd absent -> MUST FAIL
        ios_mock = MockIOSRunner(
            audit_stdout="auth-proxy: apns wakeup sent event_id={event_id} device_id=dev-ios-1 status=200\n",
            gate_http_status=200,
        )
        ios_cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            ios_notify_check_cmd="mock-ios-notify-check",
            gate_url="http://127.0.0.1:8444",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd=None,
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        ios_res = pe.PushE2ERunner(
            ios_cfg, cmd=ios_mock, clock=lambda: ios_mock.now, sleeper=ios_mock.sleep
        ).run_all()
        self.assertEqual(ios_res[0].status, "FAIL")
        self.assertTrue(ios_res[0].checks.get("server_card_exists"))
        self.assertFalse(ios_res[0].checks.get("card_verified"))
        self.assertIn("verify-card-cmd", ios_res[0].detail)

    def test_b11_f2_ios_delivery_scenarios_fail_without_notify_check_even_on_apns_sent_200(self) -> None:
        for scenario in ("background", "locked", "killed"):
            with self.subTest(scenario=scenario):
                mock = MockIOSRunner(
                    audit_stdout="auth-proxy: apns wakeup sent event_id={event_id} device_id=dev-ios-1 status=200\n"
                )
                cfg = pe.RunConfig(
                    platforms=("ios",),
                    scenarios=(scenario,),
                    ios_udid="FAKE-IOS-UDID-0001",
                    ios_lock_cmd="mock-ios-lock",
                    ios_notify_check_cmd=None,
                    trigger_cmd="mock-trigger",
                    server_audit_cmd="mock-audit",
                    verify_card_cmd="mock-verify",
                    timeout_secs=2.0,
                    poll_interval_secs=0.5,
                )
                res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
                self.assertEqual(res[0].status, "FAIL", f"ios/{scenario} must never PASS without device notify check")
                self.assertTrue(res[0].checks.get("apns_audit_ok"))
                self.assertFalse(res[0].checks.get("device_notify_check_ok"))
                self.assertIn("ios-notify-check-cmd", res[0].detail)

    def test_b11_f3_arrangement_state_proof_fails_closed(self) -> None:
        # Android locked fails if dumpsys power shows Awake
        and_mock = MockAndroidRunner(prove_screen_locked=False)
        and_cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("locked",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
        )
        and_res = pe.PushE2ERunner(
            and_cfg, cmd=and_mock, clock=lambda: and_mock.now, sleeper=and_mock.sleep
        ).run_all()
        self.assertEqual(and_res[0].status, "FAIL")
        self.assertIs(and_res[0].checks.get("screen_locked_proven"), False)
        self.assertIn("locked/asleep", and_res[0].detail)

        # iOS locked fails if ios_lock_cmd is missing
        ios_lock_mock = MockIOSRunner()
        ios_lock_cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("locked",),
            ios_udid="FAKE-IOS-UDID-0001",
            ios_lock_cmd=None,
            ios_notify_check_cmd="mock-ios-notify-check",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
        )
        ios_lock_res = pe.PushE2ERunner(
            ios_lock_cfg, cmd=ios_lock_mock, clock=lambda: ios_lock_mock.now, sleeper=ios_lock_mock.sleep
        ).run_all()
        self.assertEqual(ios_lock_res[0].status, "FAIL")
        self.assertIn("ios-lock-cmd", ios_lock_res[0].detail)

        # iOS background fails if backgrounding app is not observed running
        ios_bg_mock = MockIOSRunner(bg_running=False)
        ios_bg_cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            ios_notify_check_cmd="mock-ios-notify-check",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
        )
        ios_bg_res = pe.PushE2ERunner(
            ios_bg_cfg, cmd=ios_bg_mock, clock=lambda: ios_bg_mock.now, sleeper=ios_bg_mock.sleep
        ).run_all()
        self.assertEqual(ios_bg_res[0].status, "FAIL")
        self.assertIn("backgrounding app", ios_bg_res[0].detail)

    def test_b11_f4_audit_device_id_filter_rejects_other_device_sent(self) -> None:
        # Another device's sent=200 must NOT satisfy target device; target device unregistered fails fast
        multi_dev_log = (
            "auth-proxy: apns wakeup sent event_id={event_id} device_id=dev-ios-other status=200\n"
            "auth-proxy: apns wakeup unregistered event_id={event_id} device_id=dev-ios-target status=410\n"
        )
        mock = MockIOSRunner(audit_stdout=multi_dev_log)
        cfg = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            ios_device_id="dev-ios-target",
            ios_notify_check_cmd="mock-ios-notify-check",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=10.0,
            poll_interval_secs=1.0,
        )
        res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(res[0].status, "FAIL")
        self.assertTrue(res[0].checks.get("apns_audit_device_id_filtered"))
        self.assertEqual(mock.audit_calls, 1)
        self.assertEqual(mock.sleep_calls, 0)
        self.assertIn("unregistered", res[0].detail)

        # Only other device sent -> target device times out and FAILS
        other_only_log = "auth-proxy: apns wakeup sent event_id={event_id} device_id=dev-ios-other status=200\n"
        mock2 = MockIOSRunner(audit_stdout=other_only_log)
        cfg2 = pe.RunConfig(
            platforms=("ios",),
            scenarios=("background",),
            ios_udid="FAKE-IOS-UDID-0001",
            ios_device_id="dev-ios-target",
            ios_notify_check_cmd="mock-ios-notify-check",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=2.0,
            poll_interval_secs=1.0,
        )
        res2 = pe.PushE2ERunner(cfg2, cmd=mock2, clock=lambda: mock2.now, sleeper=mock2.sleep).run_all()
        self.assertEqual(res2[0].status, "FAIL")
        self.assertIn("timed out", res2[0].detail)

        # Android FCM audit.jsonl with android_device_id set ignores other device's sent
        and_mock = MockAndroidRunner(
            fcm_audit_line='{"kind":"fcm_push","event_id":"{event_id}","device_id":"dev-and-other","outcome":"sent"}\n'
        )
        and_cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            android_device_id="dev-and-target",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=2.0,
            poll_interval_secs=1.0,
        )
        and_res = pe.PushE2ERunner(
            and_cfg, cmd=and_mock, clock=lambda: and_mock.now, sleeper=and_mock.sleep
        ).run_all()
        self.assertEqual(and_res[0].status, "FAIL")
        self.assertTrue(and_res[0].checks.get("fcm_audit_device_id_filtered"))
        self.assertIn("timed out", and_res[0].detail)


class Round3UnparseableStatusFailClosedTests(unittest.TestCase):
    """R3 regression tests: present-but-unparseable JSON status values must fail closed."""

    def test_unparseable_wrapper_and_non_numeric_json_status_fails_closed(self) -> None:
        invalid_statuses = [
            "Some(503)",
            "Some(200)",
            "Ok(200)",
            "abc",
            "",
            "   ",
            "-200",
            "200ms",
            True,
            False,
            200.0,
            {"code": 200},
            [200],
        ]
        for bad_status in invalid_statuses:
            with self.subTest(status=bad_status):
                raw = json.dumps(
                    {
                        "kind": "apns_push",
                        "event_id": "ev-r3",
                        "device_id": "dev-1",
                        "outcome": "sent",
                        "status": bad_status,
                    }
                )
                recs = pe.parse_push_audit_records(raw, event_id="ev-r3")
                self.assertEqual(len(recs), 1)
                self.assertIsNone(recs[0].status)
                self.assertTrue(recs[0].status_invalid)
                self.assertFalse(pe.is_push_audit_sent_ok(recs[0]))
                self.assertTrue(pe.is_push_audit_terminal_failure(recs[0]))
                self.assertIn("status=invalid", pe._format_audit_failure(recs[0]))

    def test_absent_null_and_valid_numeric_json_status_preserved(self) -> None:
        ok_cases = [
            {"kind": "apns_push", "event_id": "ev-r3-ok", "outcome": "sent"},
            {"kind": "apns_push", "event_id": "ev-r3-ok", "outcome": "sent", "status": None},
            {"kind": "apns_push", "event_id": "ev-r3-ok", "outcome": "sent", "status": 200},
            {"kind": "apns_push", "event_id": "ev-r3-ok", "outcome": "sent", "status": "200"},
        ]
        for payload in ok_cases:
            with self.subTest(payload=payload):
                recs = pe.parse_push_audit_records(json.dumps(payload), event_id="ev-r3-ok")
                self.assertEqual(len(recs), 1)
                self.assertFalse(recs[0].status_invalid)
                self.assertTrue(pe.is_push_audit_sent_ok(recs[0]))
                self.assertFalse(pe.is_push_audit_terminal_failure(recs[0]))

        for bad_code in (503, "503"):
            with self.subTest(status=bad_code):
                payload = {"kind": "fcm_push", "event_id": "ev-r3-err", "outcome": "sent", "status": bad_code}
                recs = pe.parse_push_audit_records(json.dumps(payload), event_id="ev-r3-err")
                self.assertEqual(len(recs), 1)
                self.assertEqual(recs[0].status, 503)
                self.assertFalse(recs[0].status_invalid)
                self.assertFalse(pe.is_push_audit_sent_ok(recs[0]))
                self.assertTrue(pe.is_push_audit_terminal_failure(recs[0]))

    def test_poll_server_push_audit_fails_fast_on_unparseable_status(self) -> None:
        and_mock = MockAndroidRunner(
            fcm_audit_line='{"kind":"fcm_push","event_id":"{event_id}","outcome":"sent","status":"Some(503)"}\n'
        )
        and_cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=30.0,
            poll_interval_secs=1.0,
        )
        res = pe.PushE2ERunner(
            and_cfg, cmd=and_mock, clock=lambda: and_mock.now, sleeper=and_mock.sleep
        ).run_all()
        self.assertEqual(res[0].status, "FAIL")
        self.assertIn("status=invalid", res[0].detail)
        self.assertLess(res[0].duration_secs, 5.0)


class F4PairingPrivacyTapTests(unittest.TestCase):
    """F4: Exact event_id tag/digest matching, expanded privacy scan, and honest notification tap."""

    def test_expected_android_notification_tag_matches_fnv1a_scheme(self) -> None:
        self.assertEqual(pe.expected_android_notification_tag(""), pe.DEFAULT_ANDROID_FALLBACK_TAG)
        self.assertEqual(pe.expected_android_notification_tag(None), pe.DEFAULT_ANDROID_FALLBACK_TAG)

        tag_a = pe.expected_android_notification_tag("ev-123")
        tag_b = pe.expected_android_notification_tag("ev-124")
        self.assertTrue(tag_a.startswith("sentinel_event_ev-123_"))
        self.assertEqual(len(tag_a.rsplit("_", 1)[-1]), 8)
        self.assertNotEqual(tag_a, tag_b)

        # Punctuation sanitized to underscore, distinct digests preserved
        tag_slash = pe.expected_android_notification_tag("ev/1")
        tag_colon = pe.expected_android_notification_tag("ev:1")
        self.assertTrue(tag_slash.startswith("sentinel_event_ev_1_"))
        self.assertTrue(tag_colon.startswith("sentinel_event_ev_1_"))
        self.assertNotEqual(tag_slash, tag_colon)

    def test_android_poll_rejects_unrelated_event_tag(self) -> None:
        mock = MockAndroidRunner(override_notif_tag=pe.expected_android_notification_tag("ev-unrelated-999"))
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=1.5,
            poll_interval_secs=0.5,
        )
        res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(res[0].status, "FAIL")
        self.assertIn("timed out", res[0].detail)

    def test_expanded_privacy_scan_catches_all_notification_fields(self) -> None:
        tag = pe.expected_android_notification_tag("ev-priv-1")
        cases = [
            ("subText_repo", "android.subText=String (acme/secret-repo)"),
            ("bigText_url", "android.bigText=String (See https://example.invalid/pull/12)"),
            ("summaryText_pr", "android.summaryText=String (Merge PR #99)"),
            ("infoText_token", "android.infoText=String (ghp_1234567890abcdef1234567890abcdef)"),
            ("ticker_event_id", "tickerText=Approve ev-priv-1"),
            ("raw_extra_secret", "custom.payload=String (secret=supersecret123)"),
        ]
        for label, extra_line in cases:
            with self.subTest(case=label):
                dump = (
                    f"NotificationRecord(0x1 pkg=com.ttmuse.sentinel id=22401 tag={tag} "
                    f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
                    f"  channel=sentinel_approval_requests\n"
                    f"  android.title=String (Sentinel)\n"
                    f"  android.text=String (New approval request)\n"
                    f"  {extra_line}\n"
                )
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                leak = pe.check_notification_privacy(recs[0], "ev-priv-1")
                self.assertIsNotNone(leak, f"expected privacy violation for {label}")

        # Clean generic notification passes privacy check
        clean_dump = (
            f"NotificationRecord(0x2 pkg=com.ttmuse.sentinel id=22401 tag={tag} "
            f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
            f"  channel=sentinel_approval_requests\n"
            f"  android.title=String (Sentinel)\n"
            f"  android.text=String (New approval request)\n"
        )
        clean_recs = pe.parse_android_notifications(clean_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(clean_recs), 1)
        self.assertIsNone(pe.check_notification_privacy(clean_recs[0], "ev-priv-1"))

    def test_android_notification_tap_uiautomator_and_fail_closed(self) -> None:
        # 1. Built-in uiautomator shade tap taps exact center (540, 300) without faking am start
        mock = MockAndroidRunner(shade_has_notification=True)
        cfg = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        res = pe.PushE2ERunner(cfg, cmd=mock, clock=lambda: mock.now, sleeper=mock.sleep).run_all()
        self.assertEqual(res[0].status, "PASS", res[0].detail)
        self.assertTrue(res[0].checks.get("notification_tapped"))
        self.assertEqual(res[0].checks.get("notification_tap_mode"), "uiautomator_shade_tap")
        joined = [" ".join(c) for c in mock.commands]
        self.assertTrue(any("input tap 540 300" in c for c in joined))
        self.assertFalse(any("am start -n com.ttmuse.sentinel" in c for c in joined))

        # 2. Notification missing from shade -> fails closed, refuses to fake tap with am start
        mock_missing = MockAndroidRunner(shade_has_notification=False)
        res_missing = pe.PushE2ERunner(
            cfg, cmd=mock_missing, clock=lambda: mock_missing.now, sleeper=mock_missing.sleep
        ).run_all()
        self.assertEqual(res_missing[0].status, "FAIL")
        self.assertFalse(res_missing[0].checks.get("notification_tapped"))
        self.assertIn("tap failed", res_missing[0].detail)

        # 3. Explicit --android-tap-cmd hook succeeds
        mock_hook = MockAndroidRunner(shade_has_notification=False)
        cfg_hook = pe.RunConfig(
            platforms=("android",),
            scenarios=("background",),
            android_tap_cmd="mock-android-tap",
            trigger_cmd="mock-trigger",
            server_audit_cmd="mock-audit",
            verify_card_cmd="mock-verify",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        res_hook = pe.PushE2ERunner(
            cfg_hook, cmd=mock_hook, clock=lambda: mock_hook.now, sleeper=mock_hook.sleep
        ).run_all()
        self.assertEqual(res_hook[0].status, "PASS", res_hook[0].detail)
        self.assertEqual(res_hook[0].checks.get("notification_tap_mode"), "hook")


class F5AdaptersAndSelfTestTests(unittest.TestCase):
    """F5: Built-in gh-gate trigger & SSH journalctl/audit-jsonl server-audit adapters."""

    def test_gh_gate_trigger_adapter_invokes_expected_argv_and_fails_closed(self) -> None:
        class _AdapterMock(pe.CommandRunner):
            def __init__(self) -> None:
                self.calls: list[list[str]] = []

            def run(self, argv: Sequence[str], *, timeout: float = 30.0, env_overrides=None) -> pe.CommandResult:
                self.calls.append(list(argv))
                return pe.CommandResult(0, "", "held for approval event_id=ev-ghgate-77\n")

        mock = _AdapterMock()
        cfg = pe.RunConfig(
            trigger_adapter="gh-gate",
            gh_gate_bin="gh-gate",
            test_repo="example-org/example-repo",
            test_issue="42",
        )
        runner = pe.PushE2ERunner(cfg, cmd=mock)
        event_id, err = runner._trigger_card("ios", "background")
        self.assertIsNone(err)
        self.assertEqual(event_id, "ev-ghgate-77")
        self.assertEqual(len(mock.calls), 1)
        self.assertEqual(mock.calls[0][0], "gh-gate")
        self.assertIn("/repos/example-org/example-repo/issues/42/comments", mock.calls[0])

        # Missing required gh-gate fields fail closed
        cfg_bad = pe.RunConfig(trigger_adapter="gh-gate", gh_gate_bin="gh-gate")
        ev_bad, err_bad = pe.PushE2ERunner(cfg_bad, cmd=mock)._trigger_card("ios", "background")
        self.assertIsNone(ev_bad)
        self.assertIn("SENTINEL_TEST_REPO", err_bad or "")

    def test_ssh_journalctl_and_audit_jsonl_adapters(self) -> None:
        class _SshAuditMock(pe.CommandRunner):
            def __init__(self, stdout: str) -> None:
                self.stdout = stdout
                self.calls: list[list[str]] = []

            def run(self, argv: Sequence[str], *, timeout: float = 30.0, env_overrides=None) -> pe.CommandResult:
                self.calls.append(list(argv))
                return pe.CommandResult(0, self.stdout, "")

        # 1. journalctl-ssh adapter
        jmock = _SshAuditMock("auth-proxy: apns wakeup sent event_id=ev-ssh-1 device_id=dev-1 status=200\n")
        jcfg = pe.RunConfig(
            server_audit_adapter="journalctl-ssh",
            server_ssh_host="mock-gate-host",
            server_service="openab-auth-proxy",
            server_audit_since="5 minutes ago",
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        ok, detail, recs = pe.PushE2ERunner(jcfg, cmd=jmock, clock=lambda: 0.0)._poll_server_push_audit(
            "apns", "ev-ssh-1", device_id="dev-1"
        )
        self.assertTrue(ok, detail)
        self.assertEqual(len(recs), 1)
        self.assertEqual(jmock.calls[0][:4], ["ssh", "-o", "BatchMode=yes", "mock-gate-host"])
        # ssh concatenates argv[4:] with spaces before passing to the remote shell; verify the flattened remote string
        flattened_jcmd = " ".join(jmock.calls[0][4:])
        self.assertIn("'5 minutes ago'", flattened_jcmd)
        self.assertEqual(
            shlex.split(flattened_jcmd),
            [
                "journalctl",
                "-u",
                "openab-auth-proxy",
                "--since",
                "5 minutes ago",
                "--no-pager",
                "-o",
                "cat",
            ],
        )
        self.assertIn("mock-gate-host", jcfg.extra_redactions())

        # 2. audit-jsonl-ssh adapter (including path with spaces to verify shlex.join quoting)
        amock = _SshAuditMock(
            '{"kind":"fcm_push","event_id":"ev-ssh-2","device_id":"dev-and-1","outcome":"sent"}\n'
        )
        acfg = pe.RunConfig(
            server_audit_adapter="audit-jsonl-ssh",
            server_ssh_host="mock-gate-host",
            server_audit_path="/var/lib/sentinel logs/audit.jsonl",
            server_audit_tail_lines=150,
            timeout_secs=2.0,
            poll_interval_secs=0.5,
        )
        ok2, detail2, recs2 = pe.PushE2ERunner(acfg, cmd=amock, clock=lambda: 0.0)._poll_server_push_audit(
            "fcm", "ev-ssh-2", device_id="dev-and-1"
        )
        self.assertTrue(ok2, detail2)
        self.assertEqual(len(recs2), 1)
        self.assertEqual(amock.calls[0][:4], ["ssh", "-o", "BatchMode=yes", "mock-gate-host"])
        flattened_acmd = " ".join(amock.calls[0][4:])
        self.assertEqual(
            shlex.split(flattened_acmd),
            [
                "tail",
                "-n",
                "150",
                "--",
                "/var/lib/sentinel logs/audit.jsonl",
            ],
        )

        # 3. Missing SSH host or audit path fails closed
        bad_cfg = pe.RunConfig(server_audit_adapter="audit-jsonl-ssh", server_ssh_host="mock-gate-host")
        ok3, detail3, _ = pe.PushE2ERunner(bad_cfg, cmd=amock, clock=lambda: 0.0)._poll_server_push_audit(
            "fcm", "ev-ssh-2"
        )
        self.assertFalse(ok3)
        self.assertIn("SENTINEL_SERVER_AUDIT_PATH", detail3)



class Round2ReviewRegressionTests(unittest.TestCase):
    """PR #485 R2 regression tests covering all 6 review findings with AOSP-shaped fixtures."""

    @staticmethod
    def _aosp_dump(
        *,
        tag: str,
        channel_line: str = (
            "      effectiveNotificationChannel=NotificationChannel{"
            "mId='sentinel_approval_requests', mName=Approval Requests, mImportance=4}"
        ),
        private_extras: str = (
            "            android.title=String (Sentinel)\n"
            "            android.text=String (New approval request)\n"
            "            android.appInfo=ApplicationInfo{1234567 com.ttmuse.sentinel}\n"
            "            android.template=String (android.app.Notification$BigTextStyle)"
        ),
        private_ticker: str = "null",
        public_extras: str = (
            "                android.title=String (Sentinel)\n"
            "                android.text=String (New approval request)"
        ),
        public_ticker: str = "null",
    ) -> str:
        return (
            f"    NotificationRecord(0x9a1b2c3 pkg=com.ttmuse.sentinel user=UserHandle{{0}} "
            f"id=22401 tag={tag} key=0|com.ttmuse.sentinel|22401|{tag}|10342: "
            f"Notification(channel=sentinel_approval_requests vis=PRIVATE))\n"
            f"      uid=10342 userId=0\n"
            f"      opPkg=com.ttmuse.sentinel\n"
            f"      icon=Icon(typ=RESOURCE pkg=com.ttmuse.sentinel id=0x7f080012)\n"
            f"      key=0|com.ttmuse.sentinel|22401|{tag}|10342\n"
            f"      notification=\n"
            f"        Notification(shortcut=null contentView=null flags=0x10 vis=PRIVATE)\n"
            f"          tickerText={private_ticker}\n"
            f"          extras={{\n"
            f"{private_extras}\n"
            f"          }}\n"
            f"          publicVersion=\n"
            f"            Notification(shortcut=null contentView=null flags=0x0 vis=PUBLIC)\n"
            f"              tickerText={public_ticker}\n"
            f"              extras={{\n"
            f"{public_extras}\n"
            f"              }}\n"
            f"{channel_line}\n"
            f"      postTime=1710000000000\n"
        )

    def test_r2_1_public_version_leaks_caught_when_private_values_clean(self) -> None:
        event_id = "ev-pub-leak-1"
        tag = pe.expected_android_notification_tag(event_id)

        # Clean AOSP notification with clean publicVersion passes
        clean_dump = self._aosp_dump(tag=tag)
        clean_recs = pe.parse_android_notifications(clean_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(clean_recs), 1)
        self.assertEqual(clean_recs[0].channel_id, "sentinel_approval_requests")
        self.assertIsNone(pe.check_notification_privacy(clean_recs[0], event_id))

        cases = [
            ("public_title_event_id", "                android.title=String (Approve ev-pub-leak-1)", "null"),
            ("public_text_repo", "                android.text=String (Merge acme/private-repo)", "null"),
            ("public_subText_url", "                android.subText=String (https://example.invalid/pr/42)", "null"),
            ("public_bigText_secret", "                android.bigText=String (secret=supersecret123)", "null"),
            ("public_ticker_event_id", "                android.title=String (Sentinel)", "Approve ev-pub-leak-1"),
        ]
        for label, pub_extras, pub_ticker in cases:
            with self.subTest(case=label):
                dump = self._aosp_dump(tag=tag, public_extras=pub_extras, public_ticker=pub_ticker)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected privacy violation for {label}")

    def test_r2_2_parenthesis_truncation_array_and_non_string_extras_scanned(self) -> None:
        event_id = "ev-shape-2"
        tag = pe.expected_android_notification_tag(event_id)
        cases = [
            (
                "text_after_closing_paren",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (Approval (urgent) ev-shape-2)",
            ),
            (
                "title_after_closing_paren_url",
                "            android.title=String (Sentinel (prod) https://example.invalid/pull/7)\n"
                "            android.text=String (New approval request)",
            ),
            (
                "raw_extra_after_closing_paren",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            custom.note=String (meta (v2) secret=topsecret99)",
            ),
            (
                "array_charsequence_textLines",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            android.textLines=CharSequence[] ([Clean line, Approve (now) ev-shape-2])",
            ),
            (
                "array_jvm_descriptor_textLines",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            android.textLines=[Ljava.lang.CharSequence; ([Line 1, acme/secret-repo])",
            ),
            (
                "untyped_textLines",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            android.textLines=[Line 1, https://example.invalid/leak]",
            ),
            (
                "non_string_uri_extra",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            custom.uri=Uri (https://example.invalid/secret)",
            ),
            (
                "non_string_arraylist_extra",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            custom.items=ArrayList ([ok, secret=hiddenvalue123])",
            ),
            (
                "spannable_string_with_parens",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            android.subText=SpannableString (prefix (tag) ev-shape-2)",
            ),
        ]
        for label, priv_extras in cases:
            with self.subTest(case=label):
                dump = self._aosp_dump(tag=tag, private_extras=priv_extras)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected privacy violation for {label}")

    def test_r2_4_effective_channel_mid_parsed_and_equality_required(self) -> None:
        event_id = "ev-chan-4"
        tag = pe.expected_android_notification_tag(event_id)
        cfg = pe.RunConfig()

        # 1. Modern AOSP effectiveNotificationChannel=...mId='...' matches
        modern_dump = (
            f"NotificationRecord(0x1 pkg=com.ttmuse.sentinel id=22401 tag={tag} "
            f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
            f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
            f"  android.title=String (Sentinel)\n"
            f"  android.text=String (New approval request)\n"
        )
        recs = pe.parse_android_notifications(modern_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].channel_id, "sentinel_approval_requests")
        self.assertTrue(pe.is_matching_sentinel_notification(recs[0], cfg, event_id=event_id))

        # 2. Missing channel_id (None) MUST be rejected even when tag matches exactly
        missing_ch_dump = (
            f"NotificationRecord(0x2 pkg=com.ttmuse.sentinel id=22401 tag={tag} "
            f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
            f"  android.title=String (Sentinel)\n"
            f"  android.text=String (New approval request)\n"
        )
        recs_missing = pe.parse_android_notifications(missing_ch_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(recs_missing), 1)
        self.assertIsNone(recs_missing[0].channel_id)
        self.assertFalse(pe.is_matching_sentinel_notification(recs_missing[0], cfg, event_id=event_id))

        # 3. Wrong effectiveNotificationChannel mId MUST be rejected even when tag matches
        wrong_ch_dump = (
            f"NotificationRecord(0x3 pkg=com.ttmuse.sentinel id=22401 tag={tag} "
            f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
            f"  effectiveNotificationChannel=NotificationChannel{{mId='other_channel', mImportance=3}}\n"
            f"  android.title=String (Sentinel)\n"
            f"  android.text=String (New approval request)\n"
        )
        recs_wrong = pe.parse_android_notifications(wrong_ch_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(recs_wrong), 1)
        self.assertEqual(recs_wrong[0].channel_id, "other_channel")
        self.assertFalse(pe.is_matching_sentinel_notification(recs_wrong[0], cfg, event_id=event_id))

    def test_r2_5_extra_redactions_scrubs_test_repo_audit_path_and_gate_url(self) -> None:
        cfg = pe.RunConfig(
            test_repo="private-org/secret-repo",
            server_audit_path="/srv/private/sentinel/audit.jsonl",
            gate_url="https://gate.internal.example:8444/",
            server_ssh_host="ops-bastion-01",
        )
        extras = cfg.extra_redactions()
        self.assertIn("private-org/secret-repo", extras)
        self.assertIn("/srv/private/sentinel/audit.jsonl", extras)
        self.assertIn("https://gate.internal.example:8444/", extras)
        self.assertIn("https://gate.internal.example:8444", extras)

        # Simulate a gh-gate failure embedding private repo, audit path, and gate URL in stderr/detail
        res = pe.ScenarioResult(
            platform="android",
            scenario="background",
            status="FAIL",
            duration_secs=1.2,
            event_id=None,
            detail=(
                "gh-gate failed for repo private-org/secret-repo at https://gate.internal.example:8444 "
                "while checking /srv/private/sentinel/audit.jsonl on ops-bastion-01"
            ),
            checks={"stderr": "error: permission denied on private-org/secret-repo"},
        )
        report = pe.build_report([res], cfg)
        serialized = json.dumps(report)
        self.assertNotIn("private-org/secret-repo", serialized)
        self.assertNotIn("/srv/private/sentinel/audit.jsonl", serialized)
        self.assertNotIn("https://gate.internal.example:8444", serialized)
        self.assertNotIn("ops-bastion-01", serialized)

    def test_r2_6_fnv1a_golden_vectors_and_over_48_char_truncation(self) -> None:
        # Cross-checked against Kotlin ApprovalNotifier.fnv1a32 & notificationTagForEvent
        self.assertEqual(pe.fnv1a_32(""), 0x811C9DC5)
        self.assertEqual(pe.fnv1a_32("a"), 0xE40C292C)
        self.assertEqual(pe.fnv1a_32("foobar"), 0xBF9CF968)
        self.assertEqual(pe.fnv1a_32("ev-123"), 0xF267F7E3)
        self.assertEqual(pe.fnv1a_32("evt/1:a"), 0x25C32DBB)

        self.assertEqual(pe.expected_android_notification_tag("foobar"), "sentinel_event_foobar_bf9cf968")
        self.assertEqual(pe.expected_android_notification_tag("ev-123"), "sentinel_event_ev-123_f267f7e3")
        self.assertEqual(pe.expected_android_notification_tag("  ev-123  "), "sentinel_event_ev-123_f267f7e3")
        self.assertEqual(pe.expected_android_notification_tag("evt/1:a"), "sentinel_event_evt_1_a_25c32dbb")

        # >48-char truncation: prefix truncated to exactly 48 chars, digest hashed over full untruncated ID
        long_id_1 = ("a" * 60) + "-1"
        long_id_2 = ("a" * 60) + "-2"
        tag_1 = pe.expected_android_notification_tag(long_id_1)
        tag_2 = pe.expected_android_notification_tag(long_id_2)
        self.assertEqual(tag_1, f"sentinel_event_{'a' * 48}_3f0baf9f")
        self.assertEqual(tag_2, f"sentinel_event_{'a' * 48}_400bb132")
        self.assertNotEqual(tag_1, tag_2)
        self.assertEqual(len(tag_1), len(pe.DEFAULT_ANDROID_TAG_PREFIX) + 48 + 1 + 8)

    def test_495_hyphenated_and_colon_bundle_keys_scanned(self) -> None:
        event_id = "ev-hyphen-495"
        tag = pe.expected_android_notification_tag(event_id)

        # Clean benign hyphenated & colon-namespaced keys must not trigger false positives
        clean_dump = self._aosp_dump(
            tag=tag,
            private_extras=(
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            custom-note=String (generic)\n"
                "            x-sentinel:meta=ok"
            ),
        )
        clean_recs = pe.parse_android_notifications(clean_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(clean_recs), 1)
        self.assertIsNone(pe.check_notification_privacy(clean_recs[0], event_id))

        # 1. Leaks inside extras={...} with hyphenated/colon Bundle keys
        block_cases = [
            (
                "typed_hyphenated_key",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            custom-note=String (Approve ev-hyphen-495)",
            ),
            (
                "typed_colon_hyphenated_key",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            sentinel:custom-note=String (https://example.invalid/pr/495)",
            ),
            (
                "untyped_hyphenated_key",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            x-custom-note=Merge acme/private-repo",
            ),
        ]
        for label, priv_extras in block_cases:
            with self.subTest(case=label):
                dump = self._aosp_dump(tag=tag, private_extras=priv_extras)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected privacy violation for {label}")

        # 2. Compact dumps without extras={...} (proves typed-line and android.* fallbacks handle hyphens)
        compact_cases = [
            (
                "compact_typed_hyphenated_key",
                "  custom-note=String (Merge acme/private-repo)\n",
            ),
            (
                "compact_untyped_android_hyphenated_key",
                "  android.custom-lines=[Line 1, secret=topsecret495]\n",
            ),
        ]
        for label, extra_line in compact_cases:
            with self.subTest(case=label):
                compact_dump = (
                    f"NotificationRecord(0x495 pkg=com.ttmuse.sentinel id=22401 tag={tag} "
                    f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
                    f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
                    f"  android.title=String (Sentinel)\n"
                    f"  android.text=String (New approval request)\n"
                    f"{extra_line}"
                )
                recs = pe.parse_android_notifications(compact_dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected privacy violation for {label}")

    def test_495_brace_aware_extras_block_parser_catches_block_only_leaks(self) -> None:
        event_id = "ev-block-495"
        tag = pe.expected_android_notification_tag(event_id)

        # Each leaking line is an untyped, non-android.* key=value so NEITHER
        # _ANY_EXTRA_TYPED_RE nor _ANDROID_EXTRA_LINE_RE can match it; ONLY the
        # brace-aware extras={...} block parser can surface the leak.
        cases = [
            (
                "untyped_custom_key_in_extras_block",
                "            custom.payload=[Line 1, Approve ev-block-495]",
                (
                    "            android.title=String (Sentinel)\n"
                    "            android.text=String (New approval request)\n"
                    "            custom.payload=[Line 1, Approve ev-block-495]"
                ),
                None,
            ),
            (
                "untyped_custom_key_after_nested_braces",
                "            custom-after-nested=https://example.invalid/pr/495",
                (
                    "            android.title=String (Sentinel)\n"
                    "            android.text=String (New approval request)\n"
                    "            android.appInfo=ApplicationInfo{1234567 com.ttmuse.sentinel}\n"
                    "            custom.nested={\n"
                    "              inner=ok\n"
                    "            }\n"
                    "            custom-after-nested=https://example.invalid/pr/495"
                ),
                None,
            ),
            (
                "untyped_custom_key_in_public_version_after_nested_braces",
                "                public-custom-note=Merge acme/private-repo",
                None,
                (
                    "                android.title=String (Sentinel)\n"
                    "                android.text=String (New approval request)\n"
                    "                custom.nested={\n"
                    "                  inner=ok\n"
                    "                }\n"
                    "                public-custom-note=Merge acme/private-repo"
                ),
            ),
        ]

        for label, leak_line, priv_extras, pub_extras in cases:
            with self.subTest(case=label):
                # Prove fallbacks cannot catch this line on their own
                self.assertIsNone(
                    pe._ANY_EXTRA_TYPED_RE.search(leak_line),
                    f"{label} should not match _ANY_EXTRA_TYPED_RE",
                )
                self.assertIsNone(
                    pe._ANDROID_EXTRA_LINE_RE.search(leak_line),
                    f"{label} should not match _ANDROID_EXTRA_LINE_RE",
                )

                kwargs: dict[str, str] = {"tag": tag}
                if priv_extras is not None:
                    kwargs["private_extras"] = priv_extras
                if pub_extras is not None:
                    kwargs["public_extras"] = pub_extras
                dump = self._aosp_dump(**kwargs)

                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected block parser to catch {label}")

        # Boundary check: untyped non-android.* line AFTER extras={...} closes is NOT collected
        boundary_dump = (
            self._aosp_dump(tag=tag)
            + "      outside-record-meta=not_an_extra_value\n"
        )
        block_keys = [k for k, _ in pe._extract_extras_block_entries(boundary_dump)]
        self.assertNotIn("outside-record-meta", block_keys)

    def test_503_unbalanced_closing_brace_in_extra_value_fails_closed(self) -> None:
        event_id = "ev-503-unbal"
        tag = pe.expected_android_notification_tag(event_id)

        # Benign control: balanced braces in values + nested block + empty public extras stay green
        clean_dump = self._aosp_dump(
            tag=tag,
            private_extras=(
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            android.appInfo=ApplicationInfo{1234567 com.ttmuse.sentinel}\n"
                "            custom.pair=Pair{a=1} Box{b=2}\n"
                "            custom.nested={\n"
                "              inner=ok\n"
                "            }"
            ),
            public_extras=(
                "                android.title=String (Sentinel)\n"
                "                android.text=String (New approval request)"
            ),
        )
        pe._extract_extras_block_entries(clean_dump)
        clean_recs = pe.parse_android_notifications(clean_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(clean_recs), 1)
        self.assertIsNone(clean_recs[0].extras_parse_error)
        self.assertIsNone(pe.check_notification_privacy(clean_recs[0], event_id))

        # Empty single-line extras={} is also valid
        empty_extras_dump = (
            f"NotificationRecord(0x503a pkg=com.ttmuse.sentinel id=22401 tag={tag} "
            f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
            f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
            f"  extras={{}}\n"
        )
        self.assertEqual(pe._extract_extras_block_entries(empty_extras_dump), [])

        cases = [
            (
                "typed_value_unbalanced_close_brace",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.note=String (a } b)\n"
                        "            custom.after=Approve ev-503-unbal"
                    ),
                ),
            ),
            (
                "untyped_value_unbalanced_close_brace",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.note=foo } bar\n"
                        "            custom.after=Approve ev-503-unbal"
                    ),
                ),
            ),
            (
                "close_before_open_brace_in_value",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.note=String (a } { b)"
                    ),
                ),
            ),
            (
                "unbalanced_close_brace_inside_nested_block",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.nested={\n"
                        "              inner=String (a } b)\n"
                        "            }\n"
                        "            custom.after=Approve ev-503-unbal"
                    ),
                ),
            ),
            (
                "extra_close_brace_on_extras_start_line",
                (
                    f"NotificationRecord(0x503b pkg=com.ttmuse.sentinel id=22401 tag={tag} "
                    f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
                    f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
                    f"  android.title=String (Sentinel)\n"
                    f"  android.text=String (New approval request)\n"
                    f"  extras={{}}}}\n"
                ),
            ),
        ]

        for label, dump in cases:
            with self.subTest(case=label):
                with self.assertRaises(pe.ExtrasParseError):
                    pe._extract_extras_block_entries(dump)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                self.assertIsNotNone(recs[0].extras_parse_error)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected fail-closed privacy error for {label}")
                self.assertIn("malformed notification extras", leak)

    def test_503_unclosed_extras_block_at_chunk_end_fails_closed(self) -> None:
        event_id = "ev-503-unclosed"
        tag = pe.expected_android_notification_tag(event_id)

        cases = [
            (
                "truncated_main_extras_missing_closing_brace",
                (
                    f"NotificationRecord(0x503c pkg=com.ttmuse.sentinel id=22401 tag={tag} "
                    f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
                    f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
                    f"  extras={{\n"
                    f"    android.title=String (Sentinel)\n"
                    f"    android.text=String (New approval request)\n"
                ),
            ),
            (
                "truncated_public_version_extras_missing_closing_brace",
                (
                    f"NotificationRecord(0x503d pkg=com.ttmuse.sentinel id=22401 tag={tag} "
                    f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
                    f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
                    f"  extras={{\n"
                    f"    android.title=String (Sentinel)\n"
                    f"    android.text=String (New approval request)\n"
                    f"  }}\n"
                    f"  publicVersion=\n"
                    f"    Notification(vis=PUBLIC)\n"
                    f"      extras={{\n"
                    f"        android.title=String (Sentinel)\n"
                ),
            ),
            (
                "unbalanced_open_brace_in_value_leaves_block_unclosed",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.note=String (a { b)"
                    ),
                ),
            ),
        ]

        for label, dump in cases:
            with self.subTest(case=label):
                with self.assertRaises(pe.ExtrasParseError):
                    pe._extract_extras_block_entries(dump)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                self.assertIsNotNone(recs[0].extras_parse_error)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected fail-closed privacy error for {label}")
                self.assertIn("malformed notification extras", leak)

    def test_505_multiline_nested_bracket_and_paren_closings_accepted_and_scanned(self) -> None:
        event_id = "ev-505-nested"
        tag = pe.expected_android_notification_tag(event_id)

        # 1. Benign multi-line nested closings (`}]`, `})`, content-before-`}`, double nested) must pass
        benign_cases = [
            (
                "bundle_bracket_closing_line",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            k=Bundle[{\n"
                "              a=1\n"
                "            }]\n"
                "            custom.after=ok",
            ),
            (
                "content_before_closing_brace_bracket",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            k=Bundle[{\n"
                "              a=1}]\n"
                "            custom.after=ok",
            ),
            (
                "paren_closing_line_and_inline",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            k1=Parcelable({\n"
                "              a=1\n"
                "            })\n"
                "            k2=Parcelable({\n"
                "              b=2})\n"
                "            custom.after=ok",
            ),
            (
                "double_nested_bracket_closing",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            k=Outer[{\n"
                "              inner=Inner[{\n"
                "                a=1}]}]\n"
                "            custom.after=ok",
            ),
        ]
        for label, priv_extras in benign_cases:
            with self.subTest(benign=label):
                dump = self._aosp_dump(tag=tag, private_extras=priv_extras)
                entries = pe._extract_extras_block_entries(dump)
                self.assertTrue(any(k == "custom.after" and v == "ok" for k, v in entries))
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                self.assertIsNone(recs[0].extras_parse_error)
                self.assertIsNone(pe.check_notification_privacy(recs[0], event_id))

        # 2. Leaks inside content-before-`}` or after `}]` are parsed cleanly and caught by privacy scan
        leak_cases = [
            (
                "leak_on_content_before_closing_brace_line",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            k=Bundle[{\n"
                "              custom.secret=Approve ev-505-nested}]",
            ),
            (
                "leak_after_bracket_closing_line",
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            k=Bundle[{\n"
                "              a=1\n"
                "            }]\n"
                "            custom.after=Merge acme/private-repo",
            ),
        ]
        for label, priv_extras in leak_cases:
            with self.subTest(leak=label):
                dump = self._aosp_dump(tag=tag, private_extras=priv_extras)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                self.assertIsNone(recs[0].extras_parse_error)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected privacy violation for {label}")
                self.assertNotIn("malformed notification extras", leak)

        # 3. Malformed over-closing / outer-closing / unclosed boundaries still fail closed
        malformed_cases = [
            (
                "over_closing_double_brace_in_bracket_suffix",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            k=Bundle[{\n"
                        "              a=1\n"
                        "            }}]"
                    ),
                ),
            ),
            (
                "top_level_value_closing_outer_extras_with_paren",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.note=String (a })"
                    ),
                ),
            ),
            (
                "nested_bracket_closed_but_outer_extras_unclosed",
                (
                    f"NotificationRecord(0x505e pkg=com.ttmuse.sentinel id=22401 tag={tag} "
                    f"key=0|com.ttmuse.sentinel|22401|{tag}|1000)\n"
                    f"  effectiveNotificationChannel=NotificationChannel{{mId='sentinel_approval_requests', mImportance=4}}\n"
                    f"  extras={{\n"
                    f"    android.title=String (Sentinel)\n"
                    f"    android.text=String (New approval request)\n"
                    f"    k=Bundle[{{\n"
                    f"      a=1\n"
                    f"    }}]\n"
                ),
            ),
        ]
        for label, dump in malformed_cases:
            with self.subTest(malformed=label):
                with self.assertRaises(pe.ExtrasParseError):
                    pe._extract_extras_block_entries(dump)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                self.assertIsNotNone(recs[0].extras_parse_error)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected fail-closed privacy error for {label}")
                self.assertIn("malformed notification extras", leak)

    def test_508_nested_typed_unbalanced_brace_and_orphan_closing_brace_fail_closed(self) -> None:
        event_id = "ev-508-nested"
        tag = pe.expected_android_notification_tag(event_id)

        # Benign controls: balanced braces inside nested typed values + smileys/parens stay green
        benign_dump = self._aosp_dump(
            tag=tag,
            private_extras=(
                "            android.title=String (Sentinel)\n"
                "            android.text=String (New approval request)\n"
                "            custom.nested={\n"
                "              inner=String (ok {balanced})\n"
                "              note=SpannableString (smile :))\n"
                "            }\n"
                "            k=Bundle[{\n"
                "              a=1\n"
                "            }]\n"
                "            custom.after=ok"
            ),
        )
        entries = pe._extract_extras_block_entries(benign_dump)
        self.assertTrue(any(k == "custom.after" and v == "ok" for k, v in entries))
        benign_recs = pe.parse_android_notifications(benign_dump, pe.DEFAULT_ANDROID_PKG)
        self.assertEqual(len(benign_recs), 1)
        self.assertIsNone(benign_recs[0].extras_parse_error)
        self.assertIsNone(pe.check_notification_privacy(benign_recs[0], event_id))

        # Malformed cases that previously ended the extras block early and hid trailing leaks
        malformed_cases = [
            (
                "nested_typed_string_unbalanced_close_brace_and_bare_close",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.nested={\n"
                        "              inner=String (a })\n"
                        "            }\n"
                        "            custom.after=Approve ev-508-nested"
                    ),
                ),
            ),
            (
                "nested_typed_charsequence_unbalanced_close_brace",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.nested={\n"
                        "              inner=CharSequence[] ([a }])\n"
                        "            }\n"
                        "            custom.after=Approve ev-508-nested"
                    ),
                ),
            ),
            (
                "nested_typed_string_unbalanced_open_brace",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.nested={\n"
                        "              inner=String (a {)\n"
                        "            }"
                    ),
                ),
            ),
            (
                "untyped_early_close_leaves_orphan_outer_closing_brace",
                self._aosp_dump(
                    tag=tag,
                    private_extras=(
                        "            android.title=String (Sentinel)\n"
                        "            android.text=String (New approval request)\n"
                        "            custom.nested={\n"
                        "              inner=a }\n"
                        "            }\n"
                        "            custom.after=Approve ev-508-nested"
                    ),
                ),
            ),
        ]

        for label, dump in malformed_cases:
            with self.subTest(case=label):
                with self.assertRaises(pe.ExtrasParseError):
                    pe._extract_extras_block_entries(dump)
                recs = pe.parse_android_notifications(dump, pe.DEFAULT_ANDROID_PKG)
                self.assertEqual(len(recs), 1)
                self.assertIsNotNone(recs[0].extras_parse_error)
                leak = pe.check_notification_privacy(recs[0], event_id)
                self.assertIsNotNone(leak, f"expected fail-closed privacy error for {label}")
                self.assertIn("malformed notification extras", leak)


class CLITests(unittest.TestCase):
    def test_cli_self_test_and_dry_run(self) -> None:
        script = os.path.join(HERE, "push_e2e.py")

        st = subprocess.run([sys.executable, script, "--self-test"], capture_output=True, text=True)
        self.assertEqual(st.returncode, 0, st.stderr)
        self.assertIn("SELF-TEST PASS", st.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            json_out = os.path.join(tmp, "report.json")
            md_out = os.path.join(tmp, "report.md")
            dr = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--dry-run",
                    "--platform",
                    "both",
                    "--scenario",
                    "all",
                    "--format",
                    "markdown",
                    "--json-out",
                    json_out,
                    "--markdown-out",
                    md_out,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(dr.returncode, 0, dr.stderr)
            self.assertIn("Sentinel Push E2E Verification Report", dr.stdout)
            with open(json_out, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertTrue(data["summary"]["ok"])
            self.assertEqual(data["summary"]["total"], 8)
            self.assertEqual(data["summary"]["dry_run"], 8)


if __name__ == "__main__":
    unittest.main()
