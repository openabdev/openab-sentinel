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
    ) -> None:
        self.now = 0.0
        self.fg_pkg = pe.DEFAULT_ANDROID_PKG
        self.running = True
        self.notifications: list[str] = []
        self.commands: list[list[str]] = []
        self.post_notif_on_trigger = post_notif_on_trigger
        self.post_notif_in_foreground = post_notif_in_foreground
        self.leak_event_id_in_notif = leak_event_id_in_notif
        self.fcm_audit_line = fcm_audit_line
        self.last_event_id: Optional[str] = None
        self._seq = 0

    def sleep(self, sec: float) -> None:
        self.now += sec

    def _add_notif(self, event_id: str) -> None:
        self._seq += 1
        text = f"Approve {event_id}" if self.leak_event_id_in_notif else "New approval request"
        self.notifications.append(
            f"NotificationRecord(0x{self._seq:04x} pkg=com.ttmuse.sentinel user=UserHandle{{0}} "
            f"id=22401 tag=sentinel_event_{self._seq:08x} "
            f"key=0|com.ttmuse.sentinel|22401|sentinel_event_{self._seq:08x}|10342)\n"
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
    ) -> None:
        self.now = 0.0
        self.running = True
        self.audit_outcome = audit_outcome
        self.audit_reason = audit_reason
        self.audit_stdout = audit_stdout
        self.last_event_id: Optional[str] = None
        self.commands: list[list[str]] = []
        self.sleep_calls = 0
        self.audit_calls = 0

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
            return pe.CommandResult(
                0, SAMPLE_IOS_PROCS_RUNNING if self.running else SAMPLE_IOS_PROCS_STOPPED, ""
            )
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
