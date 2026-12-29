"""Unit tests for deploy/muse/git-credential-sentinel (#476, PR #492 R2)."""

import http.server
import json
import os
import subprocess
import threading
import sys
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parent / "git-credential-sentinel"


class TestGitCredentialSentinel(unittest.TestCase):
    def _run_helper(self, action: str, stdin_text: str, env_overrides: dict) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env.pop("SENTINEL_GATE_URL", None)
        env.pop("SENTINEL_CALLER_KEY_FILE", None)
        env.pop("SENTINEL_VEND_PERMISSION", None)
        env.update(env_overrides)
        return subprocess.run(
            [sys.executable, str(HELPER), action],
            input=stdin_text,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

    def test_non_github_host_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "caller.key"
            key.write_text("dummy-caller-key\n", encoding="utf-8")
            os.chmod(key, 0o600)
            res = self._run_helper(
                "get",
                "protocol=https\nhost=evil.example.com\npath=openabdev/openab-sentinel.git\n\n",
                {
                    "SENTINEL_GATE_URL": "https://gate.example.test:8444",
                    "SENTINEL_CALLER_KEY_FILE": str(key),
                },
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout, "")

    def test_0644_key_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "caller.key"
            key.write_text("dummy-caller-key\n", encoding="utf-8")
            os.chmod(key, 0o644)
            res = self._run_helper(
                "get",
                "protocol=https\nhost=github.com\npath=openabdev/openab-sentinel.git\n\n",
                {
                    "SENTINEL_GATE_URL": "https://gate.example.test:8444",
                    "SENTINEL_CALLER_KEY_FILE": str(key),
                },
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout, "")
            self.assertIn("0600 or 0400", res.stderr)

    def test_store_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._run_helper(
                "store",
                "protocol=https\nhost=github.com\nusername=x-access-token\npassword=ghs_secret\n\n",
                {"HOME": td},
            )
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout, "")
            self.assertEqual(list(Path(td).iterdir()), [])

    def test_http_and_ssh_protocols_are_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "caller.key"
            key.write_text("dummy-caller-key\n", encoding="utf-8")
            os.chmod(key, 0o600)
            for stdin_text in (
                "protocol=http\nhost=github.com\npath=openabdev/openab-sentinel.git\n\n",
                "protocol=ssh\nhost=git@github.com\npath=openabdev/openab-sentinel.git\n\n",
            ):
                res = self._run_helper(
                    "get",
                    stdin_text,
                    {
                        "SENTINEL_GATE_URL": "https://gate.example.test:8444",
                        "SENTINEL_CALLER_KEY_FILE": str(key),
                    },
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(res.stdout, "")

    def test_non_loopback_http_gate_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "caller.key"
            key.write_text("dummy-caller-key\n", encoding="utf-8")
            os.chmod(key, 0o600)
            res = self._run_helper(
                "get",
                "protocol=https\nhost=github.com\npath=openabdev/openab-sentinel.git\n\n",
                {
                    "SENTINEL_GATE_URL": "http://gate.example.test:8444",
                    "SENTINEL_CALLER_KEY_FILE": str(key),
                },
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout, "")
            self.assertIn("https://", res.stderr)


    def test_default_permission_is_read(self):
        received = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8")
                received["path"] = self.path
                received["body"] = json.loads(body)
                resp = json.dumps({
                    "username": "x-access-token",
                    "password": "ghs_test_read_token",
                    "expires_at": "2026-12-28T23:59:59Z",
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                key = Path(td) / "caller.key"
                key.write_text("dummy-caller-key\n", encoding="utf-8")
                os.chmod(key, 0o600)
                res = self._run_helper(
                    "get",
                    "protocol=https\nhost=github.com\npath=openabdev/openab-sentinel.git\n\n",
                    {
                        "SENTINEL_GATE_URL": f"http://127.0.0.1:{port}",
                        "SENTINEL_CALLER_KEY_FILE": str(key),
                    },
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(received.get("path"), "/api/v1/vend/git")
                self.assertEqual(
                    received.get("body"),
                    {"repo": "openabdev/openab-sentinel", "permission": "read"},
                )
                self.assertIn("username=x-access-token\n", res.stdout)
                self.assertIn("password=ghs_test_read_token\n", res.stdout)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
