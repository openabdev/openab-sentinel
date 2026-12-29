#!/usr/bin/env python3
"""Automated real-device E2E regression test for Sentinel push notifications (#462).

Covers Android (FCM via `adb`) and iOS (APNs via `xcrun devicectl` + server audit check)
across 4 scenarios:
  1. background  - Sentinel backgrounded with another app in foreground
  2. locked      - Screen off / locked (with optional Android Doze via --force-idle)
  3. killed      - Sentinel process force-stopped / terminated
  4. foreground  - Control: Sentinel in foreground (card appears in-app, no duplicate spam)

Zero real IPs, hostnames, credentials, tokens, or device IDs are hardcoded. Supply runtime
values via CLI flags or environment variables:
  ANDROID_SERIAL, IOS_UDID, SENTINEL_GATE_URL, SENTINEL_TRIGGER_CMD,
  SENTINEL_AUDIT_CMD, SENTINEL_VERIFY_CARD_CMD

Examples:
  # Offline self-test (no physical devices required):
  python3 tests/device/push_e2e.py --self-test

  # Dry-run plan for both platforms and all 4 scenarios:
  python3 tests/device/push_e2e.py --dry-run --platform both --scenario all

  # Live Android run:
  ANDROID_SERIAL=<serial> SENTINEL_TRIGGER_CMD="./trigger_test_card.sh" \
    python3 tests/device/push_e2e.py --platform android --scenario all --format markdown
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import re
import shlex
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable, Iterable, Optional, Sequence

ALL_PLATFORMS = ("android", "ios")
ALL_SCENARIOS = ("background", "locked", "killed", "foreground")

DEFAULT_ANDROID_PKG = "com.ttmuse.sentinel"
DEFAULT_ANDROID_ACTIVITY = "com.ttmuse.sentinel/.ui.MainActivity"
DEFAULT_ANDROID_BG_PKG = "com.android.settings"
DEFAULT_ANDROID_CHANNEL = "sentinel_approval_requests"
DEFAULT_ANDROID_NOTIFICATION_ID = 22401
DEFAULT_ANDROID_TAG_PREFIX = "sentinel_event_"
DEFAULT_ANDROID_FALLBACK_TAG = "sentinel_event_generic"
DEFAULT_ANDROID_TITLE = "Sentinel"
DEFAULT_ANDROID_TEXT = "New approval request"
MAX_SANITIZED_TAG_LENGTH = 48

TRIGGER_ADAPTERS = ("cmd", "gh-gate")
SERVER_AUDIT_ADAPTERS = ("cmd", "journalctl-ssh", "audit-jsonl-ssh")
DEFAULT_SERVER_SERVICE = "openab-auth-proxy"
DEFAULT_SERVER_AUDIT_SINCE = "2 minutes ago"
DEFAULT_SERVER_AUDIT_TAIL_LINES = 200

DEFAULT_IOS_BUNDLE_ID = "com.ttmuse.sentinel"
DEFAULT_IOS_BG_BUNDLE_ID = "com.apple.Preferences"


# ---------------------------------------------------------------------------
# Strict sanitization / redaction
# ---------------------------------------------------------------------------

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Authorization headers & Bearer tokens
    (
        re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
        r"\1[REDACTED]",
    ),
    # Sentinel / API / caller key headers
    (
        re.compile(r"(?i)(x-(?:sentinel|api|caller|auth)[a-z0-9-]*\s*:\s*)[^\s,;\"']+"),
        r"\1[REDACTED]",
    ),
    # Key=value or JSON "key": "value" secret fields
    (
        re.compile(
            r'(?i)(["\']?(?:apns_token|fcm_token|device_token|access_token|refresh_token|'
            r'auth_token|caller_key|api_key|secret|password|token)["\']?\s*[:=]\s*["\']?)'
            r'([A-Za-z0-9._~+/:-]{6,})(["\']?)'
        ),
        r"\1[REDACTED]\3",
    ),
    # FCM registration tokens (e.g. <id>:APA91b...)
    (
        re.compile(r"\b[A-Za-z0-9_-]{8,}:APA91b[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED_FCM_TOKEN]",
    ),
    # 64-hex-character APNs device tokens
    (
        re.compile(r"\b[0-9a-fA-F]{64}\b"),
        "[REDACTED_HEX_TOKEN]",
    ),
    # Tailnet hostnames
    (
        re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.ts\.net\b", re.IGNORECASE),
        "[REDACTED_TAILNET_HOST]",
    ),
    # Email addresses
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
]

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SAFE_IPS = {"127.0.0.1", "0.0.0.0"}


def redact_sensitive(
    text: str, extra_literals: Optional[Iterable[str]] = None
) -> str:
    """Scrub tokens, credentials, hostnames, emails, IPs, and runtime IDs from text."""
    if not text:
        return text
    out = text
    for pattern, repl in _REDACTION_PATTERNS:
        out = pattern.sub(repl, out)

    def _scrub_ip(match: re.Match[str]) -> str:
        ip = match.group(0)
        if ip in _SAFE_IPS:
            return ip
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return "[REDACTED_IP]"
        return ip

    out = _IPV4_RE.sub(_scrub_ip, out)

    if extra_literals:
        for literal in extra_literals:
            if literal and len(literal) >= 4:
                out = out.replace(literal, "[REDACTED_ID]")
    return out


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class NotificationRecord:
    key: str
    package: str
    notification_id: Optional[int] = None
    tag: Optional[str] = None
    channel_id: Optional[str] = None
    title: Optional[str] = None
    text: Optional[str] = None
    sub_text: Optional[str] = None
    big_text: Optional[str] = None
    summary_text: Optional[str] = None
    info_text: Optional[str] = None
    ticker: Optional[str] = None
    extra_strings: tuple[str, ...] = ()
    post_time: Optional[int] = None
    extras_parse_error: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class PushAuditRecord:
    platform: str  # "apns" | "fcm" | "unknown"
    outcome: str  # e.g. "sent", "skipped_no_token", "unregistered", "invalid_token", "failed_permanent"
    event_id: Optional[str] = None
    device_id: Optional[str] = None
    reason: Optional[str] = None
    status: Optional[int] = None
    status_invalid: bool = False


@dataclasses.dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclasses.dataclass
class ScenarioResult:
    platform: str
    scenario: str
    status: str  # "PASS" | "FAIL" | "DRY_RUN" | "SKIP"
    duration_secs: float
    event_id: Optional[str]
    detail: str
    checks: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self, extra_redactions: Sequence[str] = ()) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "scenario": self.scenario,
            "status": self.status,
            "duration_secs": round(self.duration_secs, 3),
            "event_id": self.event_id,
            "detail": redact_sensitive(self.detail, extra_redactions),
            "checks": _redact_obj(self.checks, extra_redactions),
        }


def _redact_obj(obj: Any, extra_redactions: Sequence[str]) -> Any:
    if isinstance(obj, str):
        return redact_sensitive(obj, extra_redactions)
    if isinstance(obj, list):
        return [_redact_obj(item, extra_redactions) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v, extra_redactions) for k, v in obj.items()}
    return obj


@dataclasses.dataclass
class RunConfig:
    platforms: tuple[str, ...] = ALL_PLATFORMS
    scenarios: tuple[str, ...] = ALL_SCENARIOS
    dry_run: bool = False
    android_serial: Optional[str] = None
    android_device_id: Optional[str] = None
    android_pkg: str = DEFAULT_ANDROID_PKG
    android_activity: str = DEFAULT_ANDROID_ACTIVITY
    android_bg_pkg: str = DEFAULT_ANDROID_BG_PKG
    android_channel: str = DEFAULT_ANDROID_CHANNEL
    android_tap_cmd: Optional[str] = None
    ios_udid: Optional[str] = None
    ios_device_id: Optional[str] = None
    ios_bundle_id: str = DEFAULT_IOS_BUNDLE_ID
    ios_bg_bundle_id: str = DEFAULT_IOS_BG_BUNDLE_ID
    ios_lock_cmd: Optional[str] = None
    ios_notify_check_cmd: Optional[str] = None
    gate_url: Optional[str] = None
    trigger_adapter: str = "cmd"
    trigger_cmd: Optional[str] = None
    gh_gate_bin: Optional[str] = None
    test_repo: Optional[str] = None
    test_issue: Optional[str] = None
    server_audit_adapter: str = "cmd"
    server_audit_cmd: Optional[str] = None
    server_ssh_host: Optional[str] = None
    server_service: str = DEFAULT_SERVER_SERVICE
    server_audit_path: Optional[str] = None
    server_audit_since: str = DEFAULT_SERVER_AUDIT_SINCE
    server_audit_tail_lines: int = DEFAULT_SERVER_AUDIT_TAIL_LINES
    verify_card_cmd: Optional[str] = None
    timeout_secs: float = 15.0
    poll_interval_secs: float = 1.0
    foreground_settle_secs: float = 5.0
    force_idle: bool = False

    def extra_redactions(self) -> tuple[str, ...]:
        vals = []
        if self.android_serial:
            vals.append(self.android_serial)
        if self.android_device_id:
            vals.append(self.android_device_id)
        if self.ios_udid:
            vals.append(self.ios_udid)
        if self.ios_device_id:
            vals.append(self.ios_device_id)
        if self.server_ssh_host:
            vals.append(self.server_ssh_host)
        if self.test_repo:
            vals.append(self.test_repo)
        if self.server_audit_path:
            vals.append(self.server_audit_path)
        if self.gate_url:
            vals.append(self.gate_url)
            stripped_gate = self.gate_url.rstrip("/")
            if stripped_gate and stripped_gate != self.gate_url:
                vals.append(stripped_gate)
        return tuple(vals)


# ---------------------------------------------------------------------------
# Command runner abstraction
# ---------------------------------------------------------------------------


class CommandRunner:
    """Executes argv or hook commands. Mockable for unit tests and --self-test."""

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 30.0,
        env_overrides: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        env = os.environ.copy()
        if env_overrides:
            env.update(env_overrides)
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
            return CommandResult(proc.returncode, proc.stdout, proc.stderr)
        except FileNotFoundError as exc:
            return CommandResult(127, "", f"command not found: {exc.filename}")
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                124,
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or ""),
                f"command timed out after {timeout}s",
            )

    def run_hook(
        self,
        command: str,
        *,
        timeout: float = 30.0,
        env_overrides: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        argv = shlex.split(command)
        if not argv:
            return CommandResult(2, "", "empty hook command")
        return self.run(argv, timeout=timeout, env_overrides=env_overrides)

    def http_get_json(self, url: str, *, timeout: float = 10.0) -> tuple[int, Any]:
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as exc:
            return exc.code, None
        except (urllib.error.URLError, ValueError, OSError):
            return 0, None


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

_NOTIF_HEADER_RE = re.compile(
    r"NotificationRecord\([^)]*\bpkg=(?P<pkg>[^\s)]+)"
    r"(?:[^)]*\bid=(?P<id>-?\d+))?"
    r"(?:[^)]*\btag=(?P<tag>[^\s)]+))?"
    r"(?:[^)]*\bkey=(?P<key>[^\s)]+))?"
)
_EFFECTIVE_CHANNEL_RE = re.compile(
    r"""effectiveNotificationChannel\s*=\s*NotificationChannel\{[^}]*\bmId\s*=\s*(?:'([^']+)'|"([^"]+)"|([^\s,}]+))"""
)
_CHANNEL_RE = re.compile(
    r"""\b(?:channel|mChannelId|channelId)\s*=\s*(?:'([^']+)'|"([^"]+)"|([^\s,)}]+))"""
)
_POST_TIME_RE = re.compile(r"postTime\s*=\s*(\d+)")
_TYPED_EXTRA_VALUE_RE = re.compile(
    r"^(?:[A-Za-z0-9_.$;\[]+(?:\[[^\]]*\])?)\s*\((?P<paren>[^\n]*)\)\s*$"
)


def _compile_extra_field_re(key: str) -> re.Pattern[str]:
    return re.compile(
        rf"^\s*{re.escape(key)}\s*=\s*"
        r"(?:"
        r"(?:[A-Za-z0-9_.$;\[]+(?:\[[^\]]*\])?)\s*\((?P<paren>[^\n]*)\)\s*$|"
        r"(?P<plain>[^\n]+)$"
        r")",
        re.MULTILINE,
    )


_TITLE_RE = _compile_extra_field_re("android.title")
_TEXT_RE = _compile_extra_field_re("android.text")
_SUB_TEXT_RE = _compile_extra_field_re("android.subText")
_BIG_TEXT_RE = _compile_extra_field_re("android.bigText")
_SUMMARY_TEXT_RE = _compile_extra_field_re("android.summaryText")
_INFO_TEXT_RE = _compile_extra_field_re("android.infoText")
_TICKER_RE = re.compile(r"\btickerText\s*=\s*([^\n]+)")
_EXTRA_KEY_CHARS = r"[A-Za-z0-9_.$:-]+"
_ANY_EXTRA_TYPED_RE = re.compile(
    rf"^\s*({_EXTRA_KEY_CHARS})\s*=\s*(?:[A-Za-z0-9_.$;\[]+(?:\[[^\]]*\])?)\s*\(([^\n]*)\)\s*$",
    re.MULTILINE,
)
_ANDROID_EXTRA_LINE_RE = re.compile(
    rf"^\s*(android\.{_EXTRA_KEY_CHARS})\s*=\s*([^\n]+?)\s*$",
    re.MULTILINE,
)
_EXTRAS_BLOCK_START_RE = re.compile(r"\bextras\s*=\s*\{")
_RAW_KV_LINE_RE = re.compile(rf"^\s*({_EXTRA_KEY_CHARS})\s*=\s*([^\n]+?)\s*$")
_NON_EXTRA_RECORD_KEYS = frozenset(
    {
        "icon",
        "smallIcon",
        "largeIcon",
        "notification",
        "publicVersion",
        "key",
        "groupKey",
        "opPkg",
        "pkg",
        "contentIntent",
        "deleteIntent",
        "fullScreenIntent",
        "effectiveNotificationChannel",
        "channel",
        "mChannelId",
        "channelId",
        "postTime",
    }
)
_TAG_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._-]")
_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")


def fnv1a_32(value: str) -> int:
    """Compute unsigned 32-bit FNV-1a hash matching Android ApprovalNotifier.fnv1a32."""
    h = 0x811C9DC5
    for byte in value.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def expected_android_notification_tag(event_id: Optional[str]) -> str:
    """Return exact deterministic Android notification tag matching ApprovalNotifier.notificationTagForEvent."""
    trimmed = (event_id or "").strip()
    if not trimmed:
        return DEFAULT_ANDROID_FALLBACK_TAG
    sanitized = _TAG_SANITIZE_RE.sub("_", trimmed)[:MAX_SANITIZED_TAG_LENGTH]
    digest = f"{fnv1a_32(trimmed):08x}"
    return f"{DEFAULT_ANDROID_TAG_PREFIX}{sanitized}_{digest}"


def parse_android_notification_tap_bounds(
    xml_text: str,
    *,
    title: str = DEFAULT_ANDROID_TITLE,
    text: str = DEFAULT_ANDROID_TEXT,
) -> Optional[tuple[int, int]]:
    """Find center (x, y) of a matching Sentinel notification in an Android uiautomator XML dump."""
    if not xml_text or not xml_text.strip():
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    # Prefer matching the notification text ("New approval request"), fallback to title ("Sentinel")
    for target in (text, title):
        if not target:
            continue
        for node in root.iter("node"):
            node_text = (node.attrib.get("text") or "").strip()
            node_desc = (node.attrib.get("content-desc") or "").strip()
            if node_text == target or target in node_desc:
                bounds = node.attrib.get("bounds") or ""
                m = _BOUNDS_RE.search(bounds)
                if m:
                    x1, y1, x2, y2 = (int(m.group(i)) for i in range(1, 5))
                    if x2 > x1 and y2 > y1:
                        return (x1 + x2) // 2, (y1 + y2) // 2
    return None


def _extract_bundle_str(match: Optional[re.Match[str]]) -> Optional[str]:
    if not match:
        return None
    for group in ("paren", "plain"):
        val = match.group(group)
        if val is not None:
            val = val.strip()
            if val and val != "null":
                return val
    return None


def _unwrap_extra_value(raw_val: str) -> Optional[str]:
    val = raw_val.strip()
    if not val or val == "null":
        return None
    typed = _TYPED_EXTRA_VALUE_RE.match(val)
    if typed:
        inner = typed.group("paren").strip()
        if not inner or inner == "null":
            return None
        return inner
    return val


def _extract_channel_id(chunk: str) -> Optional[str]:
    for pat in (_EFFECTIVE_CHANNEL_RE, _CHANNEL_RE):
        m = pat.search(chunk)
        if m:
            raw = next((g for g in m.groups() if g is not None), "").strip().strip("'\"")
            if raw and raw != "null":
                return raw
    return None


class ExtrasParseError(ValueError):
    """Raised when a notification `extras={ ... }` block has unbalanced or unclosed braces."""


_CLOSING_BRACE_LINE_RE = re.compile(r"^\}+[,;]?$")
_TRAILING_CLOSERS_RE = re.compile(r"^[\}\]\),;\s]+$")


def _extract_extras_block_entries(chunk: str) -> list[tuple[str, str]]:
    """Extract all key=value entries inside every `extras={ ... }` block (including publicVersion).

    Tracks cumulative brace depth across each `extras={ ... }` block so valid multi-line nested
    closings such as `}]`, `})`, and `a=1}]` are accepted while failing closed (`ExtrasParseError`)
    on unbalanced braces inside typed values, unbalanced `}` inside values, orphan closing `}`
    outside extras blocks, over-closed blocks, or unclosed `extras={` at chunk end.
    """
    entries: list[tuple[str, str]] = []
    depth = 0
    seen_extras_block = False
    for line in chunk.splitlines():
        if depth == 0:
            start_match = _EXTRAS_BLOCK_START_RE.search(line)
            if start_match:
                seen_extras_block = True
                balance = 0
                for ch in line[start_match.end() - 1 :]:
                    if ch == "{":
                        balance += 1
                    elif ch == "}":
                        balance -= 1
                        if balance < 0:
                            raise ExtrasParseError("unbalanced '}' on extras block start line")
                depth = balance
            elif seen_extras_block and _CLOSING_BRACE_LINE_RE.match(line.strip()):
                raise ExtrasParseError("unbalanced '}' outside extras block")
            continue

        stripped = line.strip()
        if _CLOSING_BRACE_LINE_RE.match(stripped):
            closes = stripped.count("}")
            if closes > depth:
                raise ExtrasParseError("unbalanced '}' closing extras block")
            depth -= closes
            continue

        kv = _RAW_KV_LINE_RE.match(line) if stripped else None
        raw_val = kv.group(2).strip() if kv else ""
        typed_match = _TYPED_EXTRA_VALUE_RE.match(raw_val) if raw_val else None

        if typed_match:
            inner_balance = 0
            for ch in typed_match.group("paren"):
                if ch == "{":
                    inner_balance += 1
                elif ch == "}":
                    inner_balance -= 1
                    if inner_balance < 0:
                        raise ExtrasParseError("unbalanced '}' inside typed extras value")
            if inner_balance != 0:
                raise ExtrasParseError("unbalanced '{' inside typed extras value")
        else:
            line_balance = 0
            running = depth
            for idx, ch in enumerate(line):
                if ch == "{":
                    line_balance += 1
                    running += 1
                elif ch == "}":
                    line_balance -= 1
                    running -= 1
                    if running < 1:
                        raise ExtrasParseError("unbalanced '}' inside extras value")
                    if line_balance < 0:
                        rest = line[idx + 1 :].strip()
                        if rest and not _TRAILING_CLOSERS_RE.fullmatch(rest):
                            raise ExtrasParseError("unbalanced '}' inside extras value")
            depth = running

        if kv:
            ekey = kv.group(1)
            eval_str = _unwrap_extra_value(kv.group(2))
            if eval_str is not None:
                entries.append((ekey, eval_str))

    if depth != 0:
        raise ExtrasParseError(
            f"unclosed extras block at end of notification record (remaining brace depth={depth})"
        )
    return entries


def parse_android_notifications(
    dumpsys_output: str, package: str
) -> list[NotificationRecord]:
    """Parse `adb shell dumpsys notification --noredact` for records belonging to `package`."""
    records: list[NotificationRecord] = []
    if not dumpsys_output:
        return records

    starts = [m.start() for m in re.finditer(r"NotificationRecord\(", dumpsys_output)]
    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else len(dumpsys_output)
        chunk = dumpsys_output[start:end]
        header = _NOTIF_HEADER_RE.search(chunk)
        if not header or header.group("pkg") != package:
            continue

        raw_id = header.group("id")
        notif_id = int(raw_id) if raw_id is not None else None
        raw_tag = header.group("tag")
        tag = None if (raw_tag is None or raw_tag == "null") else raw_tag
        key = header.group("key") or f"{package}|{notif_id}|{tag}"

        channel_id = _extract_channel_id(chunk)

        pt_match = _POST_TIME_RE.search(chunk)
        post_time = int(pt_match.group(1)) if pt_match else None

        extra_strings: list[str] = []
        seen_extras: set[str] = set()

        def _add_extra(ekey: str, eval_str: str) -> None:
            entry = f"{ekey}={eval_str}"
            if entry not in seen_extras:
                seen_extras.add(entry)
                extra_strings.append(entry)

        def _extract_all_field(pattern: re.Pattern[str], field_key: str) -> Optional[str]:
            primary: Optional[str] = None
            for m in pattern.finditer(chunk):
                val = _extract_bundle_str(m)
                if val is None:
                    continue
                if primary is None:
                    primary = val
                elif val != primary:
                    # Capture duplicate/publicVersion values so privacy scan inspects them too.
                    _add_extra(field_key, val)
            return primary

        title = _extract_all_field(_TITLE_RE, "android.title")
        text = _extract_all_field(_TEXT_RE, "android.text")
        sub_text = _extract_all_field(_SUB_TEXT_RE, "android.subText")
        big_text = _extract_all_field(_BIG_TEXT_RE, "android.bigText")
        summary_text = _extract_all_field(_SUMMARY_TEXT_RE, "android.summaryText")
        info_text = _extract_all_field(_INFO_TEXT_RE, "android.infoText")

        ticker: Optional[str] = None
        for tm in _TICKER_RE.finditer(chunk):
            raw_ticker = tm.group(1).strip()
            if not raw_ticker or raw_ticker == "null":
                continue
            if ticker is None:
                ticker = raw_ticker
            elif raw_ticker != ticker:
                _add_extra("tickerText", raw_ticker)

        primary_values: dict[str, Optional[str]] = {
            "android.title": title,
            "android.text": text,
            "android.subText": sub_text,
            "android.bigText": big_text,
            "android.summaryText": summary_text,
            "android.infoText": info_text,
            "tickerText": ticker,
        }

        extras_parse_error: Optional[str] = None
        # 1. All entries inside every `extras={ ... }` block (main + publicVersion, any type/array)
        try:
            block_entries = _extract_extras_block_entries(chunk)
        except ExtrasParseError as exc:
            extras_parse_error = str(exc)
            block_entries = []
        for ekey, eval_str in block_entries:
            if ekey in _NON_EXTRA_RECORD_KEYS:
                continue
            if ekey in primary_values and eval_str == primary_values[ekey]:
                continue
            _add_extra(ekey, eval_str)

        # 2. Typed extra lines anywhere in the chunk (covers compact fixtures without extras={...})
        for em in _ANY_EXTRA_TYPED_RE.finditer(chunk):
            ekey = em.group(1)
            eval_str = em.group(2).strip()
            if not eval_str or eval_str == "null" or ekey in _NON_EXTRA_RECORD_KEYS:
                continue
            if ekey in primary_values and eval_str == primary_values[ekey]:
                continue
            _add_extra(ekey, eval_str)

        # 3. Untyped `android.*=...` lines (e.g. android.textLines=[...]) outside extras={...}
        for am in _ANDROID_EXTRA_LINE_RE.finditer(chunk):
            ekey = am.group(1)
            eval_str = _unwrap_extra_value(am.group(2))
            if eval_str is None:
                continue
            if ekey in primary_values and eval_str == primary_values[ekey]:
                continue
            _add_extra(ekey, eval_str)

        records.append(
            NotificationRecord(
                key=key,
                package=package,
                notification_id=notif_id,
                tag=tag,
                channel_id=channel_id,
                title=title,
                text=text,
                sub_text=sub_text,
                big_text=big_text,
                summary_text=summary_text,
                info_text=info_text,
                ticker=ticker,
                extra_strings=tuple(extra_strings),
                post_time=post_time,
                extras_parse_error=extras_parse_error,
            )
        )
    return records


_FG_PATTERNS = (
    re.compile(r"topResumedActivity=ActivityRecord\{[^}]*\s([A-Za-z0-9_.$]+)/"),
    re.compile(r"mResumedActivity:\s*ActivityRecord\{[^}]*\s([A-Za-z0-9_.$]+)/"),
    re.compile(r"ResumedActivity:\s*ActivityRecord\{[^}]*\s([A-Za-z0-9_.$]+)/"),
    re.compile(r"mCurrentFocus=Window\{[^}]*\s([A-Za-z0-9_.$]+)/"),
)


def parse_android_foreground_package(dumpsys_output: str) -> Optional[str]:
    """Extract the currently resumed foreground package from `dumpsys activity`/`dumpsys window`."""
    if not dumpsys_output:
        return None
    for pat in _FG_PATTERNS:
        m = pat.search(dumpsys_output)
        if m:
            return m.group(1)
    return None


_ANDROID_LOCKED_RE = re.compile(
    r"(?:mWakefulness=(?:Asleep|Dozing)|Display Power:\s*state=OFF|"
    r"mShowingLockscreen=true|isStatusBarKeyguard=true|mDreamingLockscreen=true)",
    re.IGNORECASE,
)
_ANDROID_UNLOCKED_RE = re.compile(
    r"(?:mWakefulness=Awake|Display Power:\s*state=ON)",
    re.IGNORECASE,
)


def parse_android_screen_locked(dumpsys_output: str) -> Optional[bool]:
    """Parse `dumpsys power` / `dumpsys window` to prove whether Android screen is off or locked."""
    if not dumpsys_output:
        return None
    if _ANDROID_LOCKED_RE.search(dumpsys_output):
        return True
    if _ANDROID_UNLOCKED_RE.search(dumpsys_output):
        return False
    return None


def parse_ios_processes_json(raw_json: str, bundle_id: str) -> list[int]:
    """Parse `xcrun devicectl device info processes --json-output -` for matching PIDs."""
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except ValueError:
        return []

    procs = (
        data.get("result", {}).get("runningProcesses")
        if isinstance(data, dict)
        else None
    )
    if not isinstance(procs, list):
        return []

    pids: list[int] = []
    short_name = bundle_id.rsplit(".", 1)[-1].lower()
    for proc in procs:
        if not isinstance(proc, dict):
            continue
        pid = proc.get("processIdentifier")
        if not isinstance(pid, int):
            continue
        proc_bundle = str(proc.get("bundleIdentifier") or "")
        executable = str(proc.get("executable") or "")
        if proc_bundle == bundle_id or (
            short_name and f"/{short_name}.app/" in executable.lower()
        ):
            pids.append(pid)
    return pids


_LOG_EVENT_ID_RE = re.compile(r"\bevent_id\s*[:=]\s*\"?([A-Za-z0-9_.:-]+)\"?")
_LOG_DEVICE_ID_RE = re.compile(r"\bdevice_id\s*[:=]\s*\"?([A-Za-z0-9_.:-]+)\"?")
_LOG_OUTCOME_RE = re.compile(r"\boutcome\s*[:=]\s*\"?([A-Za-z0-9_-]+)\"?")
_LOG_REASON_RE = re.compile(r"\breason\s*[:=]\s*\"?([A-Za-z0-9_.:-]+)\"?")
_LOG_STATUS_RE = re.compile(r"\bstatus\s*[:=]\s*(?:Some\((\d{3})\)|(\d{3})\b)")
_LOG_TIMEOUT_MS_RE = re.compile(r"\btimeout_ms\s*[:=]\s*(\d+)\b")
_LOG_CONFIGURED_RE = re.compile(r"\bconfigured\s*[:=]\s*([A-Za-z0-9_-]+)\b")
_LOG_DEVICE_ENV_RE = re.compile(r"\bdevice_env\s*[:=]\s*([^\s]+)")
_WAKEUP_OUTCOME_RE = re.compile(
    r"\b(?P<platform>apns|fcm)\s+wakeup\s+"
    r"(?P<outcome>sent|skipped_no_token|skipped_env_mismatch|unregistered|"
    r"invalid_token|failed_permanent|failed_transient|dispatch\s+timed\s+out)\b",
    re.IGNORECASE,
)


def _parse_optional_status(value: Any) -> tuple[Optional[int], bool]:
    """Parse an optional JSON status field into (status_code, status_invalid).

    Absent/None status returns (None, False). Any present value that is not an
    integer (excluding bool) or ASCII decimal digit string returns (None, True)
    so callers fail closed instead of treating unparseable values as absent.
    """
    if value is None:
        return None, False
    if isinstance(value, bool):
        return None, True
    if isinstance(value, int):
        return value, False
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit():
            return int(text), False
        return None, True
    return None, True


def is_push_audit_sent_ok(record: PushAuditRecord) -> bool:
    """Return True iff the record confirms a successful push send (sent + 2xx or unset status)."""
    if record.outcome != "sent":
        return False
    if record.status_invalid:
        return False
    if record.status is not None and not (200 <= record.status < 300):
        return False
    return True


def is_push_audit_terminal_failure(record: PushAuditRecord) -> bool:
    """Return True iff the record represents a terminal push failure that must fail fast."""
    if record.status_invalid:
        return True
    if record.status is not None and not (200 <= record.status < 300):
        return True
    outcome = record.outcome.lower()
    if outcome in ("unregistered", "invalid_token"):
        return True
    if outcome.startswith(("skipped", "failed", "error")):
        return True
    return False


def _format_audit_failure(record: PushAuditRecord) -> str:
    details: list[str] = []
    if record.status_invalid:
        details.append("status=invalid")
    elif record.status is not None:
        details.append(f"status={record.status}")
    if record.reason:
        details.append(f"reason={record.reason}")
    if not details:
        return record.outcome
    return f"{record.outcome}({','.join(details)})"


def parse_push_audit_records(
    raw_text: str,
    event_id: Optional[str] = None,
    device_id: Optional[str] = None,
) -> list[PushAuditRecord]:
    """Parse JSONL `audit.jsonl` rows or `auth-proxy` / `sentinel-gate-core` push log lines."""
    records: list[PushAuditRecord] = []
    if not raw_text:
        return records

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        parsed: Optional[PushAuditRecord] = None
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict) and "outcome" in obj:
                    plat = str(obj.get("platform") or obj.get("channel") or "").lower()
                    if plat not in ("apns", "fcm"):
                        kind = str(obj.get("kind") or "").lower()
                        if "apns" in kind:
                            plat = "apns"
                        elif "fcm" in kind:
                            plat = "fcm"
                        else:
                            plat = ""
                    if plat in ("apns", "fcm"):
                        status_val, status_invalid = _parse_optional_status(obj.get("status"))
                        parsed = PushAuditRecord(
                            platform=plat,
                            outcome=str(obj["outcome"]).lower(),
                            event_id=obj.get("event_id"),
                            device_id=obj.get("device_id"),
                            reason=obj.get("reason"),
                            status=status_val,
                            status_invalid=status_invalid,
                        )
            except ValueError:
                parsed = None

        if parsed is None:
            lower = line.lower()
            wakeup_m = _WAKEUP_OUTCOME_RE.search(line)
            plat = wakeup_m.group("platform").lower() if wakeup_m else "unknown"
            if plat == "unknown":
                if "apns" in lower:
                    plat = "apns"
                elif "fcm" in lower:
                    plat = "fcm"

            ev_m = _LOG_EVENT_ID_RE.search(line)
            dev_m = _LOG_DEVICE_ID_RE.search(line)
            out_m = _LOG_OUTCOME_RE.search(line)
            reason_m = _LOG_REASON_RE.search(line)
            status_m = _LOG_STATUS_RE.search(line)
            status_val: Optional[int] = None
            if status_m:
                raw_status = status_m.group(1) or status_m.group(2)
                if raw_status:
                    status_val = int(raw_status)

            outcome: Optional[str] = None
            reason: Optional[str] = reason_m.group(1) if reason_m else None

            if wakeup_m:
                raw_outcome = re.sub(r"\s+", "_", wakeup_m.group("outcome").lower())
                if raw_outcome == "dispatch_timed_out":
                    outcome = "failed_timeout"
                    if reason is None:
                        tm_m = _LOG_TIMEOUT_MS_RE.search(line)
                        if tm_m:
                            reason = f"timeout_ms={tm_m.group(1)}"
                else:
                    outcome = raw_outcome
                if outcome == "skipped_env_mismatch" and reason is None:
                    cfg_m = _LOG_CONFIGURED_RE.search(line)
                    dev_env_m = _LOG_DEVICE_ENV_RE.search(line)
                    env_parts: list[str] = []
                    if cfg_m:
                        env_parts.append(f"configured={cfg_m.group(1)}")
                    if dev_env_m:
                        env_parts.append(f"device_env={dev_env_m.group(1)}")
                    if env_parts:
                        reason = ",".join(env_parts)
            elif out_m:
                outcome = out_m.group(1).lower()
            else:
                if "apnssendoutcome::sent" in lower or "fcmsendoutcome::sent" in lower:
                    outcome = "sent"
                elif "apnssendoutcome::unregistered" in lower:
                    outcome = "unregistered"
                elif "fcmsendoutcome::invalidtoken" in lower:
                    outcome = "invalid_token"
                elif "skipped_no_token" in lower:
                    outcome = "skipped_no_token"
                elif "skipped_env_mismatch" in lower or "env_mismatch" in lower:
                    outcome = "skipped_env_mismatch"
                elif "invalid_token" in lower:
                    outcome = "invalid_token"
                elif "failed_transient" in lower:
                    outcome = "failed_transient"
                elif "failed_permanent" in lower:
                    outcome = "failed_permanent"
                elif "unregistered" in lower and plat in ("apns", "fcm"):
                    outcome = "unregistered"

            if outcome and plat in ("apns", "fcm"):
                parsed = PushAuditRecord(
                    platform=plat,
                    outcome=outcome,
                    event_id=ev_m.group(1) if ev_m else None,
                    device_id=dev_m.group(1) if dev_m else None,
                    reason=reason,
                    status=status_val,
                )

        if parsed is not None:
            if (event_id is None or parsed.event_id == event_id) and (
                device_id is None or parsed.device_id == device_id
            ):
                records.append(parsed)
    return records


def parse_trigger_event_id(stdout: str) -> Optional[str]:
    """Extract event_id from trigger output (JSON object, key=value line, or plain single token)."""
    text = (stdout or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for key in ("event_id", "eventId", "id"):
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
        except ValueError:
            pass
    ev_m = _LOG_EVENT_ID_RE.search(text)
    if ev_m:
        return ev_m.group(1)
    first_line = text.splitlines()[0].strip()
    if first_line and " " not in first_line:
        return first_line
    return None


_PRIVACY_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"https?://\S+", re.IGNORECASE)),
    ("github_pr_ref", re.compile(r"\b(?:PR\s*#\d+|pull/\d+|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+)\b", re.IGNORECASE)),
    ("repo_slug", re.compile(r"\b[A-Za-z0-9][A-Za-z0-9_.-]{1,38}/[A-Za-z0-9][A-Za-z0-9_.-]{1,99}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{16,}\b")),
    ("api_secret_kv", re.compile(r"(?i)\b(?:api_key|token|secret|password|caller_key)\s*[:=]\s*\S{4,}")),
    ("fcm_token", re.compile(r"\b[A-Za-z0-9_-]{8,}:APA91b[A-Za-z0-9_-]{16,}\b")),
    ("hex_token", re.compile(r"\b[0-9a-fA-F]{64}\b")),
    ("tailnet_host", re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.ts\.net\b", re.IGNORECASE)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


def check_notification_privacy(
    record: NotificationRecord,
    event_id: Optional[str],
    extra_prohibited: Iterable[str] = (),
) -> Optional[str]:
    """Verify Sentinel's privacy invariant across ALL parsed notification text & extras fields."""
    if record.extras_parse_error:
        return f"privacy violation: malformed notification extras ({record.extras_parse_error})"
    fields: list[tuple[str, Optional[str]]] = [
        ("title", record.title),
        ("text", record.text),
        ("sub_text", record.sub_text),
        ("big_text", record.big_text),
        ("summary_text", record.summary_text),
        ("info_text", record.info_text),
        ("ticker", record.ticker),
    ]
    for idx, extra_val in enumerate(record.extra_strings):
        fields.append((f"extra[{idx}]", extra_val))

    prohibited_literals = [s for s in extra_prohibited if s]
    for field_name, val in fields:
        if not val:
            continue
        if event_id and event_id in val:
            return f"privacy violation: event_id leaked in notification {field_name}"
        for lit in prohibited_literals:
            if lit in val:
                return f"privacy violation: prohibited content leaked in notification {field_name}"
        for pat_name, pat in _PRIVACY_SENSITIVE_PATTERNS:
            if pat.search(val):
                return f"privacy violation: sensitive {pat_name} leaked in notification {field_name}"
    return None


def is_matching_sentinel_notification(
    record: NotificationRecord,
    config: RunConfig,
    event_id: Optional[str] = None,
) -> bool:
    """Return True if a NotificationRecord matches Sentinel's approval notification contract.

    When `event_id` is provided, requires exact deterministic tag match against
    `expected_android_notification_tag(event_id)` (matching `ApprovalNotifier.notificationTagForEvent`)
    so notifications belonging to other events are rejected.
    """
    if record.package != config.android_pkg:
        return False
    if event_id is not None:
        expected_tag = expected_android_notification_tag(event_id)
        if record.tag != expected_tag:
            return False
        if record.channel_id != config.android_channel:
            return False
        return True
    if record.channel_id and record.channel_id == config.android_channel:
        return True
    if record.tag and record.tag.startswith(DEFAULT_ANDROID_TAG_PREFIX):
        return True
    if record.title == DEFAULT_ANDROID_TITLE or record.text == DEFAULT_ANDROID_TEXT:
        return True
    return False


# ---------------------------------------------------------------------------
# E2E Orchestrator
# ---------------------------------------------------------------------------


class PushE2ERunner:
    def __init__(
        self,
        config: RunConfig,
        cmd: Optional[CommandRunner] = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.cmd = cmd or CommandRunner()
        self.clock = clock
        self.sleeper = sleeper

    def _adb(self, *args: str) -> list[str]:
        base = ["adb"]
        if self.config.android_serial:
            base.extend(["-s", self.config.android_serial])
        base.extend(args)
        return base

    def _devicectl(self, *args: str) -> list[str]:
        base = ["xcrun", "devicectl"]
        base.extend(args)
        return base

    def _trigger_card(self, platform: str, scenario: str) -> tuple[Optional[str], Optional[str]]:
        adapter = self.config.trigger_adapter
        if adapter == "gh-gate":
            if not self.config.gh_gate_bin:
                return None, "missing --gh-gate-bin / SENTINEL_GH_GATE_BIN (required for --trigger-adapter gh-gate)"
            if not self.config.test_repo:
                return None, "missing --test-repo / SENTINEL_TEST_REPO (required for --trigger-adapter gh-gate)"
            if not self.config.test_issue:
                return None, "missing --test-issue / SENTINEL_TEST_ISSUE (required for --trigger-adapter gh-gate)"
            payload = json.dumps({"body": f"sentinel push_e2e trigger ({platform}/{scenario})"})
            argv = [
                self.config.gh_gate_bin,
                "--reason",
                f"sentinel push_e2e {platform}/{scenario}",
                "-X",
                "POST",
                f"/repos/{self.config.test_repo}/issues/{self.config.test_issue}/comments",
                "-d",
                payload,
            ]
            res = self.cmd.run(
                argv,
                env_overrides={
                    "SENTINEL_E2E_PLATFORM": platform,
                    "SENTINEL_E2E_SCENARIO": scenario,
                    **({"SENTINEL_GATE_URL": self.config.gate_url} if self.config.gate_url else {}),
                },
            )
            event_id = parse_trigger_event_id(res.stdout) or parse_trigger_event_id(res.stderr)
            if res.returncode != 0 and not event_id:
                return None, f"gh-gate trigger failed (rc={res.returncode}): {res.stderr.strip()}"
            if not event_id:
                return None, "gh-gate trigger returned no event_id"
            return event_id, None

        if adapter != "cmd":
            return None, f"unsupported --trigger-adapter: {adapter}"

        if not self.config.trigger_cmd:
            return None, (
                "missing --trigger-cmd / SENTINEL_TRIGGER_CMD "
                "(required to create a harmless test card server-side)"
            )
        res = self.cmd.run_hook(
            self.config.trigger_cmd,
            env_overrides={
                "SENTINEL_E2E_PLATFORM": platform,
                "SENTINEL_E2E_SCENARIO": scenario,
                **({"SENTINEL_GATE_URL": self.config.gate_url} if self.config.gate_url else {}),
            },
        )
        if res.returncode != 0:
            return None, f"trigger command failed (rc={res.returncode}): {res.stderr.strip()}"
        event_id = parse_trigger_event_id(res.stdout)
        if not event_id:
            return None, "trigger command succeeded but returned no event_id"
        return event_id, None

    def _check_server_card_exists(self, event_id: str) -> tuple[Optional[bool], str]:
        """Optional server-side existence check via --gate-url. Never satisfies device-side card_ok."""
        if not self.config.gate_url:
            return None, "gate-url not configured"
        url = f"{self.config.gate_url.rstrip('/')}/api/v1/events/{event_id}"
        status, body = self.cmd.http_get_json(url)
        if status == 200 and isinstance(body, dict):
            return True, f"gate event {event_id} exists server-side (http=200)"
        return False, f"gate event lookup failed (http={status})"

    def _verify_card_in_app(
        self,
        platform: str,
        scenario: str,
        event_id: str,
        checks: Optional[dict[str, Any]] = None,
    ) -> tuple[bool, str]:
        if self.config.gate_url:
            server_ok, server_detail = self._check_server_card_exists(event_id)
            if checks is not None:
                checks["server_card_exists"] = bool(server_ok)
            if not server_ok:
                return False, server_detail

        if not self.config.verify_card_cmd:
            return (
                False,
                "missing --verify-card-cmd / SENTINEL_VERIFY_CARD_CMD "
                "(fail-closed: device/app-side card verification is required; "
                "--gate-url only checks server persistence)",
            )

        res = self.cmd.run_hook(
            self.config.verify_card_cmd,
            env_overrides={
                "SENTINEL_E2E_PLATFORM": platform,
                "SENTINEL_E2E_SCENARIO": scenario,
                "SENTINEL_E2E_EVENT_ID": event_id,
            },
        )
        if res.returncode != 0:
            return False, f"verify-card hook failed (rc={res.returncode}): {res.stderr.strip()}"
        return True, "verify-card hook passed"

    def _fetch_server_audit_output(
        self, platform: str, event_id: str, device_id: Optional[str] = None
    ) -> tuple[Optional[CommandResult], Optional[str]]:
        adapter = self.config.server_audit_adapter
        env_overrides: dict[str, str] = {
            "SENTINEL_E2E_PLATFORM": platform,
            "SENTINEL_E2E_EVENT_ID": event_id,
        }
        if device_id:
            env_overrides["SENTINEL_E2E_DEVICE_ID"] = device_id

        if adapter == "journalctl-ssh":
            if not self.config.server_ssh_host:
                return None, "missing --server-ssh-host / SENTINEL_SERVER_SSH_HOST (required for journalctl-ssh)"
            if not self.config.server_service:
                return None, "missing --server-service / SENTINEL_SERVER_SERVICE (required for journalctl-ssh)"
            remote_cmd = shlex.join(
                [
                    "journalctl",
                    "-u",
                    self.config.server_service,
                    "--since",
                    self.config.server_audit_since,
                    "--no-pager",
                    "-o",
                    "cat",
                ]
            )
            argv = [
                "ssh",
                "-o",
                "BatchMode=yes",
                self.config.server_ssh_host,
                remote_cmd,
            ]
            return self.cmd.run(argv, env_overrides=env_overrides), None

        if adapter == "audit-jsonl-ssh":
            if not self.config.server_ssh_host:
                return None, "missing --server-ssh-host / SENTINEL_SERVER_SSH_HOST (required for audit-jsonl-ssh)"
            if not self.config.server_audit_path:
                return None, "missing --server-audit-path / SENTINEL_SERVER_AUDIT_PATH (required for audit-jsonl-ssh)"
            remote_cmd = shlex.join(
                [
                    "tail",
                    "-n",
                    str(self.config.server_audit_tail_lines),
                    "--",
                    self.config.server_audit_path,
                ]
            )
            argv = [
                "ssh",
                "-o",
                "BatchMode=yes",
                self.config.server_ssh_host,
                remote_cmd,
            ]
            return self.cmd.run(argv, env_overrides=env_overrides), None

        if adapter != "cmd":
            return None, f"unsupported --server-audit-adapter: {adapter}"

        if not self.config.server_audit_cmd:
            return None, "missing --server-audit-cmd / SENTINEL_AUDIT_CMD"
        return self.cmd.run_hook(self.config.server_audit_cmd, env_overrides=env_overrides), None

    def _poll_server_push_audit(
        self, platform: str, event_id: str, device_id: Optional[str] = None
    ) -> tuple[bool, str, list[PushAuditRecord]]:
        deadline = self.clock() + self.config.timeout_secs
        last_records: list[PushAuditRecord] = []
        while True:
            res, cfg_err = self._fetch_server_audit_output(platform, event_id, device_id=device_id)
            if cfg_err is not None or res is None:
                return False, cfg_err or "server audit adapter failed", []
            if res.returncode == 0:
                records = parse_push_audit_records(
                    res.stdout, event_id=event_id, device_id=device_id
                )
                plat_records = [r for r in records if r.platform == platform]
                if plat_records:
                    last_records = plat_records
                sent = [r for r in plat_records if is_push_audit_sent_ok(r)]
                if sent:
                    return True, f"{platform.upper()} dispatch confirmed (sent={len(sent)})", plat_records
                failures = [r for r in plat_records if is_push_audit_terminal_failure(r)]
                if failures:
                    reasons = ",".join(
                        sorted({_format_audit_failure(r) for r in failures})
                    )
                    return False, f"{platform.upper()} push failed ({reasons})", plat_records

            if self.clock() >= deadline:
                return (
                    False,
                    f"timed out after {self.config.timeout_secs:.1f}s waiting for {platform.upper()} sent audit record",
                    last_records,
                )
            self.sleeper(self.config.poll_interval_secs)

    # -- Android helpers --

    def _android_snapshot_notifications(self) -> tuple[Optional[list[NotificationRecord]], Optional[str]]:
        res = self.cmd.run(self._adb("shell", "dumpsys", "notification", "--noredact"))
        if res.returncode != 0:
            return None, f"adb dumpsys notification failed (rc={res.returncode}): {res.stderr.strip()}"
        return parse_android_notifications(res.stdout, self.config.android_pkg), None

    def _android_foreground_pkg(self) -> Optional[str]:
        res = self.cmd.run(self._adb("shell", "dumpsys", "activity", "activities"))
        if res.returncode == 0:
            pkg = parse_android_foreground_package(res.stdout)
            if pkg:
                return pkg
        res2 = self.cmd.run(self._adb("shell", "dumpsys", "window"))
        if res2.returncode == 0:
            return parse_android_foreground_package(res2.stdout)
        return None

    def _android_is_screen_locked(self) -> Optional[bool]:
        res = self.cmd.run(self._adb("shell", "dumpsys", "power"))
        if res.returncode == 0:
            locked = parse_android_screen_locked(res.stdout)
            if locked is not None:
                return locked
        res2 = self.cmd.run(self._adb("shell", "dumpsys", "window"))
        if res2.returncode == 0:
            return parse_android_screen_locked(res2.stdout)
        return None

    def _android_launch_app(self, pkg: str, activity: Optional[str] = None) -> CommandResult:
        if activity:
            res = self.cmd.run(self._adb("shell", "am", "start", "-n", activity))
            if res.returncode == 0:
                return res
        return self.cmd.run(
            self._adb(
                "shell",
                "monkey",
                "-p",
                pkg,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            )
        )

    def _android_poll_new_notification(
        self,
        baseline_keys: set[str],
        event_id: str,
    ) -> tuple[Optional[NotificationRecord], Optional[str]]:
        deadline = self.clock() + self.config.timeout_secs
        while True:
            records, err = self._android_snapshot_notifications()
            if err:
                return None, err
            assert records is not None
            for rec in records:
                if rec.key in baseline_keys:
                    continue
                if is_matching_sentinel_notification(rec, self.config, event_id=event_id):
                    prohibited = (self.config.test_repo,) if self.config.test_repo else ()
                    leak = check_notification_privacy(rec, event_id, extra_prohibited=prohibited)
                    if leak:
                        return rec, leak
                    return rec, None
            if self.clock() >= deadline:
                return (
                    None,
                    f"timed out after {self.config.timeout_secs:.1f}s with no Sentinel system notification",
                )
            self.sleeper(self.config.poll_interval_secs)

    def _android_tap_notification(
        self, notif: NotificationRecord, event_id: str
    ) -> tuple[bool, str, str]:
        """Tap the posted Android notification via explicit hook or uiautomator shade tap (fail-closed)."""
        if self.config.android_tap_cmd:
            env_overrides = {
                "SENTINEL_E2E_EVENT_ID": event_id,
                "SENTINEL_E2E_NOTIFICATION_TAG": notif.tag or "",
                "SENTINEL_E2E_NOTIFICATION_KEY": notif.key,
            }
            if self.config.android_serial:
                env_overrides["ANDROID_SERIAL"] = self.config.android_serial
            res = self.cmd.run_hook(self.config.android_tap_cmd, env_overrides=env_overrides)
            if res.returncode != 0:
                return False, "hook", f"android-tap-cmd failed (rc={res.returncode}): {res.stderr.strip()}"
            return True, "hook", "android-tap-cmd succeeded"

        expand_res = self.cmd.run(self._adb("shell", "cmd", "statusbar", "expand-notifications"))
        if expand_res.returncode != 0:
            return (
                False,
                "uiautomator_shade_tap",
                f"failed to expand notification shade (rc={expand_res.returncode})",
            )

        dump_path = "/sdcard/sentinel_e2e_notif_ui.xml"
        dump_res = self.cmd.run(self._adb("shell", "uiautomator", "dump", dump_path))
        if dump_res.returncode != 0:
            self.cmd.run(self._adb("shell", "cmd", "statusbar", "collapse"))
            return (
                False,
                "uiautomator_shade_tap",
                f"uiautomator dump failed (rc={dump_res.returncode})",
            )

        cat_res = self.cmd.run(self._adb("shell", "cat", dump_path))
        if cat_res.returncode != 0 or not cat_res.stdout.strip():
            self.cmd.run(self._adb("shell", "cmd", "statusbar", "collapse"))
            return (
                False,
                "uiautomator_shade_tap",
                "uiautomator XML dump was empty; cannot locate notification to tap",
            )

        coords = parse_android_notification_tap_bounds(
            cat_res.stdout,
            title=notif.title or DEFAULT_ANDROID_TITLE,
            text=notif.text or DEFAULT_ANDROID_TEXT,
        )
        if coords is None:
            self.cmd.run(self._adb("shell", "cmd", "statusbar", "collapse"))
            return (
                False,
                "uiautomator_shade_tap",
                "Sentinel notification not found in notification shade UI dump (fail-closed: refusing to fake tap with app launch)",
            )

        cx, cy = coords
        tap_res = self.cmd.run(self._adb("shell", "input", "tap", str(cx), str(cy)))
        if tap_res.returncode != 0:
            return (
                False,
                "uiautomator_shade_tap",
                f"adb input tap ({cx},{cy}) failed (rc={tap_res.returncode})",
            )
        return True, "uiautomator_shade_tap", f"tapped notification at ({cx},{cy})"

    def _run_android_scenario(self, scenario: str) -> ScenarioResult:
        t0 = self.clock()
        if self.config.dry_run:
            return ScenarioResult(
                platform="android",
                scenario=scenario,
                status="DRY_RUN",
                duration_secs=0.0,
                event_id=None,
                detail=f"dry-run planned for android/{scenario} (pkg={self.config.android_pkg})",
                checks={"planned": True},
            )

        checks: dict[str, Any] = {}
        event_id: Optional[str] = None
        doze_forced = False

        try:
            # 1. Arrange app state
            if scenario == "background":
                self.cmd.run(self._adb("shell", "input", "keyevent", "KEYCODE_HOME"))
                self._android_launch_app(self.config.android_bg_pkg)
                fg = self._android_foreground_pkg()
                checks["arranged_foreground_pkg"] = fg
                if not fg or fg == self.config.android_pkg:
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        f"failed to move Sentinel to background (observed foreground={fg!r})",
                        checks,
                    )
            elif scenario == "locked":
                sleep_res = self.cmd.run(self._adb("shell", "input", "keyevent", "KEYCODE_SLEEP"))
                if sleep_res.returncode != 0:
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        f"failed to lock Android screen via KEYCODE_SLEEP (rc={sleep_res.returncode})",
                        checks,
                    )
                if self.config.force_idle:
                    idle_res = self.cmd.run(self._adb("shell", "dumpsys", "deviceidle", "force-idle"))
                    if idle_res.returncode != 0:
                        return ScenarioResult(
                            "android",
                            scenario,
                            "FAIL",
                            self.clock() - t0,
                            None,
                            f"failed to force Android Doze idle (rc={idle_res.returncode})",
                            checks,
                        )
                    doze_forced = True
                locked_proven = self._android_is_screen_locked()
                checks["screen_locked_proven"] = locked_proven
                checks["doze_forced"] = doze_forced
                if locked_proven is not True:
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        f"failed to prove Android screen locked/asleep state via dumpsys (observed={locked_proven!r})",
                        checks,
                    )
                checks["screen_locked"] = True
            elif scenario == "killed":
                res = self.cmd.run(self._adb("shell", "am", "force-stop", self.config.android_pkg))
                if res.returncode != 0:
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        f"am force-stop failed (rc={res.returncode})",
                        checks,
                    )
                pid_res = self.cmd.run(self._adb("shell", "pidof", self.config.android_pkg))
                if pid_res.returncode == 0 and pid_res.stdout.strip():
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        "Sentinel process still running after force-stop",
                        checks,
                    )
                checks["process_stopped"] = True
            elif scenario == "foreground":
                self._android_launch_app(self.config.android_pkg, self.config.android_activity)
                fg = self._android_foreground_pkg()
                checks["arranged_foreground_pkg"] = fg
                if fg != self.config.android_pkg:
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        f"expected Sentinel in foreground, observed {fg!r}",
                        checks,
                    )
            else:
                return ScenarioResult(
                    "android", scenario, "FAIL", self.clock() - t0, None, f"unknown scenario {scenario}", checks
                )

            # 2. Baseline notification snapshot
            baseline, snap_err = self._android_snapshot_notifications()
            if snap_err:
                return ScenarioResult(
                    "android", scenario, "FAIL", self.clock() - t0, None, snap_err, checks
                )
            baseline_keys = {r.key for r in (baseline or [])}
            checks["baseline_notification_count"] = len(baseline_keys)

            # 3. Trigger harmless card server-side
            event_id, trig_err = self._trigger_card("android", scenario)
            if trig_err or not event_id:
                return ScenarioResult(
                    "android",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    event_id,
                    trig_err or "trigger failed",
                    checks,
                )

            # 4. Assert expected notification & app behavior
            if scenario == "foreground":
                self.sleeper(self.config.foreground_settle_secs)
                after, after_err = self._android_snapshot_notifications()
                if after_err:
                    return ScenarioResult(
                        "android", scenario, "FAIL", self.clock() - t0, event_id, after_err, checks
                    )
                new_notifs = [
                    r
                    for r in (after or [])
                    if r.key not in baseline_keys and is_matching_sentinel_notification(r, self.config)
                ]
                checks["foreground_new_notifications"] = len(new_notifs)
                if new_notifs:
                    return ScenarioResult(
                        "android",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        event_id,
                        f"foreground duplicate notification spam: {len(new_notifs)} system notification(s) posted",
                        checks,
                    )
                card_ok, card_detail = self._verify_card_in_app("android", scenario, event_id, checks)
                checks["card_verified"] = card_ok
                if not card_ok:
                    return ScenarioResult(
                        "android", scenario, "FAIL", self.clock() - t0, event_id, card_detail, checks
                    )
                return ScenarioResult(
                    "android",
                    scenario,
                    "PASS",
                    self.clock() - t0,
                    event_id,
                    f"foreground control passed (0 duplicate notifications; {card_detail})",
                    checks,
                )

            # Background / Locked / Killed: require server FCM Sent audit confirmation (fail closed)
            audit_ok, audit_detail, audit_records = self._poll_server_push_audit(
                "fcm", event_id, device_id=self.config.android_device_id
            )
            checks["fcm_audit_ok"] = audit_ok
            checks["fcm_audit_device_id_filtered"] = bool(self.config.android_device_id)
            checks["fcm_audit_outcomes"] = [r.outcome for r in audit_records]
            if not audit_ok:
                return ScenarioResult(
                    "android", scenario, "FAIL", self.clock() - t0, event_id, audit_detail, checks
                )

            # Must also receive a system notification on device within timeout
            notif, notif_err = self._android_poll_new_notification(baseline_keys, event_id)
            if notif_err or notif is None:
                return ScenarioResult(
                    "android",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    event_id,
                    notif_err or "no system notification received",
                    checks,
                )
            checks["notification_received"] = True
            checks["notification_channel"] = notif.channel_id
            checks["notification_tag"] = notif.tag
            checks["privacy_ok"] = True

            # Wake/unlock if locked, then open Sentinel and verify card opens
            if scenario == "locked":
                if doze_forced:
                    self.cmd.run(self._adb("shell", "dumpsys", "deviceidle", "unforce"))
                    doze_forced = False
                self.cmd.run(self._adb("shell", "input", "keyevent", "KEYCODE_WAKEUP"))
                self.cmd.run(self._adb("shell", "wm", "dismiss-keyguard"))

            tap_ok, tap_mode, tap_detail = self._android_tap_notification(notif, event_id)
            checks["notification_tapped"] = tap_ok
            checks["notification_tap_mode"] = tap_mode
            if not tap_ok:
                return ScenarioResult(
                    "android",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    event_id,
                    f"notification received but tap failed ({tap_detail})",
                    checks,
                )

            fg_after = self._android_foreground_pkg()
            checks["opened_foreground_pkg"] = fg_after
            if fg_after != self.config.android_pkg:
                return ScenarioResult(
                    "android",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    event_id,
                    f"notification tapped ({tap_mode}) but Sentinel failed to open in foreground (observed {fg_after!r})",
                    checks,
                )

            card_ok, card_detail = self._verify_card_in_app("android", scenario, event_id, checks)
            checks["card_verified"] = card_ok
            if not card_ok:
                return ScenarioResult(
                    "android", scenario, "FAIL", self.clock() - t0, event_id, card_detail, checks
                )

            return ScenarioResult(
                "android",
                scenario,
                "PASS",
                self.clock() - t0,
                event_id,
                f"system notification posted (tag={notif.tag}), tapped ({tap_mode}), and card opened ({card_detail})",
                checks,
            )
        finally:
            if doze_forced:
                self.cmd.run(self._adb("shell", "dumpsys", "deviceidle", "unforce"))

    # -- iOS helpers --

    def _ios_running_pids(self, bundle_id: Optional[str] = None) -> tuple[list[int], Optional[str]]:
        if not self.config.ios_udid:
            return [], "missing --ios-udid / IOS_UDID"
        target_bundle = bundle_id or self.config.ios_bundle_id
        res = self.cmd.run(
            self._devicectl(
                "device",
                "info",
                "processes",
                "--device",
                self.config.ios_udid,
                "--json-output",
                "-",
            )
        )
        if res.returncode != 0:
            return [], f"devicectl info processes failed (rc={res.returncode}): {res.stderr.strip()}"
        return parse_ios_processes_json(res.stdout, target_bundle), None

    def _ios_launch(self, bundle_id: str) -> CommandResult:
        assert self.config.ios_udid
        return self.cmd.run(
            self._devicectl(
                "device",
                "process",
                "launch",
                "--device",
                self.config.ios_udid,
                bundle_id,
            )
        )

    def _run_ios_scenario(self, scenario: str) -> ScenarioResult:
        t0 = self.clock()
        if self.config.dry_run:
            return ScenarioResult(
                platform="ios",
                scenario=scenario,
                status="DRY_RUN",
                duration_secs=0.0,
                event_id=None,
                detail=f"dry-run planned for ios/{scenario} (bundle={self.config.ios_bundle_id})",
                checks={"planned": True},
            )

        checks: dict[str, Any] = {}
        if not self.config.ios_udid:
            return ScenarioResult(
                "ios", scenario, "FAIL", self.clock() - t0, None, "missing --ios-udid / IOS_UDID", checks
            )

        # 1. Arrange iOS app state
        if scenario == "background":
            bg_res = self._ios_launch(self.config.ios_bg_bundle_id)
            if bg_res.returncode != 0:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    None,
                    f"failed to launch backgrounding app {self.config.ios_bg_bundle_id} (rc={bg_res.returncode})",
                    checks,
                )
            bg_pids, bg_pid_err = self._ios_running_pids(bundle_id=self.config.ios_bg_bundle_id)
            checks["background_app_pids_count"] = len(bg_pids)
            if bg_pid_err or not bg_pids:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    None,
                    bg_pid_err
                    or f"failed to prove backgrounding app {self.config.ios_bg_bundle_id} is running",
                    checks,
                )
            checks["backgrounded_via"] = self.config.ios_bg_bundle_id
        elif scenario == "locked":
            if not self.config.ios_lock_cmd:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    None,
                    "missing --ios-lock-cmd / SENTINEL_IOS_LOCK_CMD "
                    "(fail-closed: cannot prove iOS device lock state without a lock/verify hook)",
                    checks,
                )
            lock_res = self.cmd.run_hook(
                self.config.ios_lock_cmd,
                env_overrides={"IOS_UDID": self.config.ios_udid},
            )
            if lock_res.returncode != 0:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    None,
                    f"ios-lock-cmd failed (rc={lock_res.returncode})",
                    checks,
                )
            checks["lock_mode"] = "automated_hook"
        elif scenario == "killed":
            pids, pid_err = self._ios_running_pids()
            if pid_err:
                return ScenarioResult(
                    "ios", scenario, "FAIL", self.clock() - t0, None, pid_err, checks
                )
            for pid in pids:
                term_res = self.cmd.run(
                    self._devicectl(
                        "device",
                        "process",
                        "terminate",
                        "--device",
                        self.config.ios_udid,
                        "--pid",
                        str(pid),
                    )
                )
                if term_res.returncode != 0:
                    return ScenarioResult(
                        "ios",
                        scenario,
                        "FAIL",
                        self.clock() - t0,
                        None,
                        f"devicectl process terminate failed for pid {pid} (rc={term_res.returncode})",
                        checks,
                    )
            pids_after, after_err = self._ios_running_pids()
            if after_err:
                return ScenarioResult(
                    "ios", scenario, "FAIL", self.clock() - t0, None, after_err, checks
                )
            if pids_after:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    None,
                    f"Sentinel still running after terminate (pids={pids_after})",
                    checks,
                )
            checks["process_terminated"] = True
        elif scenario == "foreground":
            fg_res = self._ios_launch(self.config.ios_bundle_id)
            if fg_res.returncode != 0:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    None,
                    f"failed to launch Sentinel in foreground (rc={fg_res.returncode})",
                    checks,
                )
            checks["foreground_launched"] = True
        else:
            return ScenarioResult(
                "ios", scenario, "FAIL", self.clock() - t0, None, f"unknown scenario {scenario}", checks
            )

        # 2. Trigger harmless card server-side
        event_id, trig_err = self._trigger_card("ios", scenario)
        if trig_err or not event_id:
            return ScenarioResult(
                "ios",
                scenario,
                "FAIL",
                self.clock() - t0,
                event_id,
                trig_err or "trigger failed",
                checks,
            )

        # 3. Assert delivery
        if scenario == "foreground":
            if not self.config.ios_notify_check_cmd:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    event_id,
                    "missing --ios-notify-check-cmd / SENTINEL_IOS_NOTIFY_CHECK_CMD "
                    "(fail-closed: required to verify iOS foreground notification/presentation dedup)",
                    checks,
                )
            self.sleeper(self.config.foreground_settle_secs)
            nres = self.cmd.run_hook(
                self.config.ios_notify_check_cmd,
                env_overrides={
                    "SENTINEL_E2E_SCENARIO": scenario,
                    "SENTINEL_E2E_EVENT_ID": event_id,
                },
            )
            checks["foreground_notify_check_ok"] = nres.returncode == 0
            if nres.returncode != 0:
                return ScenarioResult(
                    "ios",
                    scenario,
                    "FAIL",
                    self.clock() - t0,
                    event_id,
                    f"foreground notification dedup check failed: {nres.stderr.strip()}",
                    checks,
                )
            card_ok, card_detail = self._verify_card_in_app("ios", scenario, event_id, checks)
            checks["card_verified"] = card_ok
            if not card_ok:
                return ScenarioResult(
                    "ios", scenario, "FAIL", self.clock() - t0, event_id, card_detail, checks
                )
            return ScenarioResult(
                "ios",
                scenario,
                "PASS",
                self.clock() - t0,
                event_id,
                f"foreground control passed ({card_detail})",
                checks,
            )

        # Background / Locked / Killed: require APNs Sent audit record AND device-side push evidence
        audit_ok, audit_detail, audit_records = self._poll_server_push_audit(
            "apns", event_id, device_id=self.config.ios_device_id
        )
        checks["apns_audit_ok"] = audit_ok
        checks["apns_audit_device_id_filtered"] = bool(self.config.ios_device_id)
        checks["apns_audit_outcomes"] = [r.outcome for r in audit_records]
        if not audit_ok:
            return ScenarioResult(
                "ios", scenario, "FAIL", self.clock() - t0, event_id, audit_detail, checks
            )

        if not self.config.ios_notify_check_cmd:
            checks["device_notify_check_ok"] = False
            return ScenarioResult(
                "ios",
                scenario,
                "FAIL",
                self.clock() - t0,
                event_id,
                "missing --ios-notify-check-cmd / SENTINEL_IOS_NOTIFY_CHECK_CMD "
                "(fail-closed: device-side push evidence is required for all iOS delivery scenarios)",
                checks,
            )

        nres = self.cmd.run_hook(
            self.config.ios_notify_check_cmd,
            env_overrides={
                "SENTINEL_E2E_SCENARIO": scenario,
                "SENTINEL_E2E_EVENT_ID": event_id,
            },
        )
        checks["device_notify_check_ok"] = nres.returncode == 0
        if nres.returncode != 0:
            return ScenarioResult(
                "ios",
                scenario,
                "FAIL",
                self.clock() - t0,
                event_id,
                f"iOS notification check failed: {nres.stderr.strip()}",
                checks,
            )

        # Launch Sentinel and verify process + card
        open_res = self._ios_launch(self.config.ios_bundle_id)
        if open_res.returncode != 0:
            return ScenarioResult(
                "ios",
                scenario,
                "FAIL",
                self.clock() - t0,
                event_id,
                f"APNs sent but Sentinel launch failed (rc={open_res.returncode})",
                checks,
            )
        pids_open, pid_err = self._ios_running_pids()
        checks["opened_pids_count"] = len(pids_open)
        if pid_err or not pids_open:
            return ScenarioResult(
                "ios",
                scenario,
                "FAIL",
                self.clock() - t0,
                event_id,
                pid_err or "Sentinel process not running after launch",
                checks,
            )

        card_ok, card_detail = self._verify_card_in_app("ios", scenario, event_id, checks)
        checks["card_verified"] = card_ok
        if not card_ok:
            return ScenarioResult(
                "ios", scenario, "FAIL", self.clock() - t0, event_id, card_detail, checks
            )

        return ScenarioResult(
            "ios",
            scenario,
            "PASS",
            self.clock() - t0,
            event_id,
            f"{audit_detail}; Sentinel opened ({card_detail})",
            checks,
        )

    def run_all(self) -> list[ScenarioResult]:
        results: list[ScenarioResult] = []
        for platform in self.config.platforms:
            for scenario in self.config.scenarios:
                if platform == "android":
                    results.append(self._run_android_scenario(scenario))
                elif platform == "ios":
                    results.append(self._run_ios_scenario(scenario))
                else:
                    results.append(
                        ScenarioResult(
                            platform,
                            scenario,
                            "FAIL",
                            0.0,
                            None,
                            f"unsupported platform: {platform}",
                        )
                    )
        return results


# ---------------------------------------------------------------------------
# Report formatting
# ---------------------------------------------------------------------------


def build_report(
    results: Sequence[ScenarioResult], config: RunConfig
) -> dict[str, Any]:
    extra = config.extra_redactions()
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status == "FAIL")
    dry_run = sum(1 for r in results if r.status == "DRY_RUN")
    return {
        "schema_version": 1,
        "suite": "sentinel-push-e2e-462",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": config.dry_run,
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
            "dry_run": dry_run,
            "ok": failed == 0,
        },
        "results": [r.to_dict(extra) for r in results],
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "### Sentinel Push E2E Verification Report (`#462`)",
        "",
        f"- **Timestamp (UTC)**: `{report['timestamp_utc']}`",
        f"- **Mode**: `{'dry-run' if report['dry_run'] else 'live'}`",
        (
            f"- **Summary**: {report['summary']['passed']} PASS / "
            f"{report['summary']['failed']} FAIL / "
            f"{report['summary']['dry_run']} DRY_RUN "
            f"(total {report['summary']['total']})"
        ),
        "",
        "| Platform | Scenario | Status | Duration | Event ID | Detail |",
        "| --- | --- | --- | ---: | --- | --- |",
    ]
    for row in report["results"]:
        ev = f"`{row['event_id']}`" if row.get("event_id") else "-"
        detail = str(row.get("detail") or "").replace("|", "\\|")
        lines.append(
            f"| {row['platform']} | {row['scenario']} | **{row['status']}** "
            f"| {row['duration_secs']:.2f}s | {ev} | {detail} |"
        )
    return "\n".join(lines) + "\n"


def format_text(report: dict[str, Any]) -> str:
    lines = [
        f"Sentinel Push E2E (#462) @ {report['timestamp_utc']}",
        f"{'PLATFORM':<10} {'SCENARIO':<12} {'STATUS':<8} {'TIME':>7}  DETAIL",
        "-" * 78,
    ]
    for row in report["results"]:
        lines.append(
            f"{row['platform']:<10} {row['scenario']:<12} {row['status']:<8} "
            f"{row['duration_secs']:>6.2f}s  {row['detail']}"
        )
    s = report["summary"]
    lines.append("-" * 78)
    lines.append(
        f"TOTAL={s['total']} PASS={s['passed']} FAIL={s['failed']} DRY_RUN={s['dry_run']}"
    )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Built-in offline --self-test
# ---------------------------------------------------------------------------


def run_self_test() -> int:
    """Thin offline self-test delegating to sibling `test_push_e2e.py` (no duplicated test logic)."""
    here = os.path.dirname(os.path.abspath(__file__))
    sibling_tests = os.path.join(here, "test_push_e2e.py")
    if os.path.isfile(sibling_tests):
        if here not in sys.path:
            sys.path.insert(0, here)
        loader = unittest.TestLoader()
        discovered = loader.discover(start_dir=here, pattern="test_push_e2e.py")
        filtered = unittest.TestSuite()

        def _collect(suite: unittest.TestSuite) -> None:
            for item in suite:
                if isinstance(item, unittest.TestSuite):
                    _collect(item)
                elif item.__class__.__name__ != "CLITests":
                    filtered.addTest(item)

        _collect(discovered)
        runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=0)
        result = runner.run(filtered)
        if not result.wasSuccessful():
            print(
                f"SELF-TEST FAIL: {len(result.failures)} failure(s), {len(result.errors)} error(s) "
                f"out of {result.testsRun} test(s).",
                file=sys.stderr,
            )
            return 1
        print(f"SELF-TEST PASS: {result.testsRun} offline unit tests verified via test_push_e2e.py.")
        return 0

    # Minimal standalone fallback if push_e2e.py is invoked without sibling test_push_e2e.py
    tag = expected_android_notification_tag("ev-smoke")
    if not tag.startswith(DEFAULT_ANDROID_TAG_PREFIX):
        print("SELF-TEST FAIL: unexpected Android notification tag", file=sys.stderr)
        return 1
    print("SELF-TEST PASS: standalone smoke check verified.")
    return 0

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Automated real-device E2E regression test for Sentinel push notifications (#462)."
    )
    p.add_argument(
        "--platform",
        choices=("android", "ios", "both"),
        default="both",
        help="Target platform(s) (default: both).",
    )
    p.add_argument(
        "--scenario",
        choices=("background", "locked", "killed", "foreground", "all"),
        default="all",
        help="Scenario(s) to execute (default: all).",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and print planned matrix without touching devices or server.",
    )
    p.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in offline verification (no physical devices required).",
    )
    p.add_argument(
        "--android-serial",
        default=os.environ.get("ANDROID_SERIAL"),
        help="Android device serial (default: $ANDROID_SERIAL).",
    )
    p.add_argument(
        "--android-device-id",
        default=os.environ.get("SENTINEL_ANDROID_DEVICE_ID"),
        help=(
            "Optional enrolled Sentinel device_id for Android FCM server-audit correlation "
            "(recommended for multi-device accounts; default: $SENTINEL_ANDROID_DEVICE_ID)."
        ),
    )
    p.add_argument(
        "--android-pkg",
        default=os.environ.get("SENTINEL_ANDROID_PKG", DEFAULT_ANDROID_PKG),
        help=f"Sentinel Android package name (default: {DEFAULT_ANDROID_PKG}).",
    )
    p.add_argument(
        "--android-activity",
        default=os.environ.get("SENTINEL_ANDROID_ACTIVITY", DEFAULT_ANDROID_ACTIVITY),
        help=f"Sentinel Android main activity (default: {DEFAULT_ANDROID_ACTIVITY}).",
    )
    p.add_argument(
        "--android-bg-pkg",
        default=os.environ.get("SENTINEL_ANDROID_BG_PKG", DEFAULT_ANDROID_BG_PKG),
        help=f"Foreground app used to background Sentinel on Android (default: {DEFAULT_ANDROID_BG_PKG}).",
    )
    p.add_argument(
        "--force-idle",
        action="store_true",
        help="Android locked scenario: also force Doze via `dumpsys deviceidle force-idle`.",
    )
    p.add_argument(
        "--android-tap-cmd",
        default=os.environ.get("SENTINEL_ANDROID_TAP_CMD"),
        help="Optional command hook to tap the Android notification (default: built-in uiautomator shade tap).",
    )
    p.add_argument(
        "--ios-udid",
        default=os.environ.get("IOS_UDID"),
        help="iOS device UDID for `xcrun devicectl` (default: $IOS_UDID).",
    )
    p.add_argument(
        "--ios-device-id",
        default=os.environ.get("SENTINEL_IOS_DEVICE_ID"),
        help=(
            "Optional enrolled Sentinel device_id for iOS APNs server-audit correlation "
            "(recommended for multi-device accounts; default: $SENTINEL_IOS_DEVICE_ID)."
        ),
    )
    p.add_argument(
        "--ios-bundle-id",
        default=os.environ.get("SENTINEL_IOS_BUNDLE_ID", DEFAULT_IOS_BUNDLE_ID),
        help=f"Sentinel iOS bundle identifier (default: {DEFAULT_IOS_BUNDLE_ID}).",
    )
    p.add_argument(
        "--ios-bg-bundle-id",
        default=os.environ.get("SENTINEL_IOS_BG_BUNDLE_ID", DEFAULT_IOS_BG_BUNDLE_ID),
        help=f"App bundle ID used to background Sentinel on iOS (default: {DEFAULT_IOS_BG_BUNDLE_ID}).",
    )
    p.add_argument(
        "--ios-lock-cmd",
        default=os.environ.get("SENTINEL_IOS_LOCK_CMD"),
        help="Optional command hook to lock the iOS device before the locked scenario.",
    )
    p.add_argument(
        "--ios-notify-check-cmd",
        default=os.environ.get("SENTINEL_IOS_NOTIFY_CHECK_CMD"),
        help="Optional command hook to verify iOS notification banner/dedup state.",
    )
    p.add_argument(
        "--gate-url",
        default=os.environ.get("SENTINEL_GATE_URL"),
        help="Optional Sentinel Gate base URL (default: $SENTINEL_GATE_URL).",
    )
    p.add_argument(
        "--trigger-adapter",
        choices=TRIGGER_ADAPTERS,
        default=os.environ.get("SENTINEL_TRIGGER_ADAPTER", "cmd"),
        help="Trigger adapter mode: 'cmd' (default) or built-in 'gh-gate'.",
    )
    p.add_argument(
        "--trigger-cmd",
        default=os.environ.get("SENTINEL_TRIGGER_CMD"),
        help="Command hook that creates a harmless test card and prints event_id (JSON or plain text).",
    )
    p.add_argument(
        "--gh-gate-bin",
        default=os.environ.get("SENTINEL_GH_GATE_BIN"),
        help="Path to gh-gate binary when --trigger-adapter=gh-gate (default: $SENTINEL_GH_GATE_BIN).",
    )
    p.add_argument(
        "--test-repo",
        default=os.environ.get("SENTINEL_TEST_REPO"),
        help="Target owner/repo for --trigger-adapter=gh-gate (default: $SENTINEL_TEST_REPO).",
    )
    p.add_argument(
        "--test-issue",
        default=os.environ.get("SENTINEL_TEST_ISSUE"),
        help="Target issue number for --trigger-adapter=gh-gate (default: $SENTINEL_TEST_ISSUE).",
    )
    p.add_argument(
        "--server-audit-adapter",
        choices=SERVER_AUDIT_ADAPTERS,
        default=os.environ.get("SENTINEL_AUDIT_ADAPTER", "cmd"),
        help="Server audit adapter mode: 'cmd' (default), 'journalctl-ssh', or 'audit-jsonl-ssh'.",
    )
    p.add_argument(
        "--server-audit-cmd",
        default=os.environ.get("SENTINEL_AUDIT_CMD"),
        help="Command hook that prints recent server APNs/FCM push audit/log lines.",
    )
    p.add_argument(
        "--server-ssh-host",
        default=os.environ.get("SENTINEL_SERVER_SSH_HOST"),
        help="SSH host alias for journalctl-ssh / audit-jsonl-ssh adapters (default: $SENTINEL_SERVER_SSH_HOST).",
    )
    p.add_argument(
        "--server-service",
        default=os.environ.get("SENTINEL_SERVER_SERVICE", DEFAULT_SERVER_SERVICE),
        help=f"Systemd service unit for journalctl-ssh adapter (default: {DEFAULT_SERVER_SERVICE}).",
    )
    p.add_argument(
        "--server-audit-path",
        default=os.environ.get("SENTINEL_SERVER_AUDIT_PATH"),
        help="Remote audit.jsonl path for audit-jsonl-ssh adapter (default: $SENTINEL_SERVER_AUDIT_PATH).",
    )
    p.add_argument(
        "--server-audit-since",
        default=os.environ.get("SENTINEL_SERVER_AUDIT_SINCE", DEFAULT_SERVER_AUDIT_SINCE),
        help=f"journalctl --since window for journalctl-ssh adapter (default: {DEFAULT_SERVER_AUDIT_SINCE!r}).",
    )
    p.add_argument(
        "--server-audit-tail-lines",
        type=int,
        default=int(os.environ.get("SENTINEL_SERVER_AUDIT_TAIL_LINES", str(DEFAULT_SERVER_AUDIT_TAIL_LINES))),
        help=f"tail -n line count for audit-jsonl-ssh adapter (default: {DEFAULT_SERVER_AUDIT_TAIL_LINES}).",
    )
    p.add_argument(
        "--verify-card-cmd",
        default=os.environ.get("SENTINEL_VERIFY_CARD_CMD"),
        help="Optional command hook that asserts the triggered card is open/visible in-app.",
    )
    p.add_argument(
        "--timeout-secs",
        type=float,
        default=15.0,
        help="Timeout in seconds waiting for push notification delivery (default: 15).",
    )
    p.add_argument(
        "--poll-interval-secs",
        type=float,
        default=1.0,
        help="Polling interval in seconds (default: 1.0).",
    )
    p.add_argument(
        "--foreground-settle-secs",
        type=float,
        default=5.0,
        help="Settle window in seconds for the foreground control scenario (default: 5.0).",
    )
    p.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Stdout report format (default: text).",
    )
    p.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write the redacted JSON report.",
    )
    p.add_argument(
        "--markdown-out",
        default=None,
        help="Optional path to write the redacted Markdown report.",
    )
    return p


def config_from_args(args: argparse.Namespace) -> RunConfig:
    platforms = ALL_PLATFORMS if args.platform == "both" else (args.platform,)
    scenarios = ALL_SCENARIOS if args.scenario == "all" else (args.scenario,)
    return RunConfig(
        platforms=platforms,
        scenarios=scenarios,
        dry_run=args.dry_run,
        android_serial=args.android_serial,
        android_device_id=args.android_device_id,
        android_pkg=args.android_pkg,
        android_activity=args.android_activity,
        android_bg_pkg=args.android_bg_pkg,
        android_tap_cmd=args.android_tap_cmd,
        ios_udid=args.ios_udid,
        ios_device_id=args.ios_device_id,
        ios_bundle_id=args.ios_bundle_id,
        ios_bg_bundle_id=args.ios_bg_bundle_id,
        ios_lock_cmd=args.ios_lock_cmd,
        ios_notify_check_cmd=args.ios_notify_check_cmd,
        gate_url=args.gate_url,
        trigger_adapter=args.trigger_adapter,
        trigger_cmd=args.trigger_cmd,
        gh_gate_bin=args.gh_gate_bin,
        test_repo=args.test_repo,
        test_issue=args.test_issue,
        server_audit_adapter=args.server_audit_adapter,
        server_audit_cmd=args.server_audit_cmd,
        server_ssh_host=args.server_ssh_host,
        server_service=args.server_service,
        server_audit_path=args.server_audit_path,
        server_audit_since=args.server_audit_since,
        server_audit_tail_lines=args.server_audit_tail_lines,
        verify_card_cmd=args.verify_card_cmd,
        timeout_secs=args.timeout_secs,
        poll_interval_secs=args.poll_interval_secs,
        foreground_settle_secs=args.foreground_settle_secs,
        force_idle=args.force_idle,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    cfg = config_from_args(args)
    results = PushE2ERunner(cfg).run_all()
    report = build_report(results, cfg)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")

    if args.markdown_out:
        with open(args.markdown_out, "w", encoding="utf-8") as fh:
            fh.write(format_markdown(report))

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(format_markdown(report), end="")
    else:
        print(format_text(report), end="")

    return 0 if report["summary"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
