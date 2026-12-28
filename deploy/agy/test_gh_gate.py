#!/usr/bin/env python3
"""Unit tests for deploy/agy/gh-gate X-Sentinel-Reason UTF-8 percent-encoding."""

import importlib.machinery
import importlib.util
import io
import os
import sys
import unittest
import urllib.parse
from unittest import mock

GH_GATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gh-gate")


def _load_gh_gate():
    loader = importlib.machinery.SourceFileLoader("gh_gate_mod", GH_GATE_PATH)
    spec = importlib.util.spec_from_loader("gh_gate_mod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


gh_gate = _load_gh_gate()


class TestSentinelReasonEncoding(unittest.TestCase):
    def test_zh_tw_utf8_percent_encoding_is_ascii_safe_and_reversible(self):
        reason = "修復 CI 逾時：支援 UTF-8 繁體中文（100% 通過）"
        encoded = gh_gate.encode_sentinel_reason(reason)

        # Must be strictly ASCII so Python http.client never raises UnicodeEncodeError.
        encoded.encode("ascii")
        self.assertEqual(
            encoded,
            "%E4%BF%AE%E5%BE%A9 CI %E9%80%BE%E6%99%82%EF%BC%9A%E6%94%AF%E6%8F%B4 UTF-8 %E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%EF%BC%88100%25 %E9%80%9A%E9%81%8E%EF%BC%89",
        )
        self.assertEqual(urllib.parse.unquote(encoded, encoding="utf-8"), reason)

    def test_pure_ascii_stays_readable_and_preserves_plus(self):
        reason = "Fix retry backoff: a+b=c (PR #485)"
        self.assertEqual(gh_gate.encode_sentinel_reason(reason), reason)

    def test_literal_percent_is_escaped(self):
        self.assertEqual(gh_gate.encode_sentinel_reason("100% pass"), "100%25 pass")
        self.assertEqual(
            urllib.parse.unquote(gh_gate.encode_sentinel_reason("100% pass"), encoding="utf-8"),
            "100% pass",
        )

    def test_control_chars_are_percent_encoded(self):
        encoded = gh_gate.encode_sentinel_reason("line1\r\nline2\x00end")
        self.assertEqual(encoded, "line1%0D%0Aline2%00end")

    def test_main_sets_percent_encoded_sentinel_reason_header(self):
        captured = {}

        class _FakeResp:
            status = 200
            headers = {}

            def read(self):
                return b"{}"

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def _fake_urlopen(req, timeout=None):
            captured["req"] = req
            return _FakeResp()

        reason = "收錄 gh-gate（UTF-8 percent-encoding）並補測試"
        argv = ["gh-gate", "-X", "POST", "-r", reason, "/repos/openabdev/openab-sentinel/pulls"]
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(gh_gate, "read_gh_token", return_value="ghp_test_token"),
            mock.patch.object(gh_gate, "read_caller_key", return_value="caller_test_key"),
            mock.patch.object(gh_gate.urllib.request, "urlopen", side_effect=_fake_urlopen),
            mock.patch.object(sys, "stdout", new=io.TextIOWrapper(io.BytesIO())),
        ):
            rc = gh_gate.main()

        self.assertEqual(rc, 0)
        req = captured["req"]
        sent_reason = req.get_header("X-sentinel-reason")
        self.assertEqual(sent_reason, gh_gate.encode_sentinel_reason(reason))
        sent_reason.encode("ascii")
        self.assertEqual(urllib.parse.unquote(sent_reason, encoding="utf-8"), reason)


if __name__ == "__main__":
    unittest.main()
