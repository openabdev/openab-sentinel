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
    ) -> None:
        self.now = 0.0
        self.fg_pkg = pe.DEFAULT_ANDROID_PKG
        self.running = True
        self.notifications: list[str] = []
        self.commands: list[list[str]] = []
        self.post_notif_on_trigger = post_notif_on_trigger
        self.post_notif_in_foreground = post_notif_in_foreground
        self.leak_event_id_in_notif = leak_event_id_in_notif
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
            if scenario == "foreground":
                if self.post_notif_in_foreground:
                    self._add_notif(event_id)
            elif self.post_notif_on_trigger:
                self._add_notif(event_id)
            return pe.CommandResult(0, json.dumps({"event_id": event_id}), "")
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
    ) -> None:
        self.now = 0.0
        self.running = True
        self.audit_outcome = audit_outcome
        self.audit_reason = audit_reason
        self.last_event_id: Optional[str] = None
        self.commands: list[list[str]] = []

    def sleep(self, sec: float) -> None:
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
