import contextlib
import http.client
import io
import os
import re
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from branchaudit import cli
from branchaudit.crosscheck import _model_cmd, run_crosscheck
from branchaudit.gates import GateResult
from branchaudit.server import run_server


def _make_repo(root: Path) -> None:
    run = lambda *a: subprocess.run(list(a), cwd=root, check=True, capture_output=True)
    run("git", "init", "-b", "main")
    run("git", "config", "user.email", "dev@example.com")
    run("git", "config", "user.name", "Dev")
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    run("git", "add", ".")
    run("git", "commit", "-m", "init")
    (root / "a.py").write_text("x = 2\n", encoding="utf-8")


class ExportGateExitCodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        _make_repo(self.repo)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _export(self, status: str, fmt: str) -> int:
        fake = [GateResult("tests", ["false"], status, 1 if status == "fail" else 0, 1, "")]
        with mock.patch.object(cli, "run_all_gates", return_value=fake), contextlib.redirect_stdout(io.StringIO()):
            return cli.main(["export", "--repo", str(self.repo), "--with-gates", "--format", fmt])

    def test_export_with_failing_gate_returns_1(self) -> None:
        for fmt in ("json", "md"):
            with self.subTest(fmt=fmt):
                self.assertEqual(self._export("fail", fmt), 1)

    def test_export_with_passing_gate_returns_0(self) -> None:
        self.assertEqual(self._export("pass", "json"), 0)


class ServerHeaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        _make_repo(self.repo)
        self.srv, _ = run_server(self.repo, "all", None, None, host="127.0.0.1", port=0)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _get(self, path: str, host: str):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest("GET", path, skip_host=True)
        conn.putheader("Host", host)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_index_sets_strict_nonce_csp(self) -> None:
        resp, body = self._get("/", f"127.0.0.1:{self.port}")
        self.assertEqual(resp.status, 200)
        csp = resp.getheader("Content-Security-Policy") or ""
        self.assertIn("default-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        m = re.search(r"script-src 'nonce-([A-Za-z0-9_-]+)'", csp)
        self.assertIsNotNone(m, csp)
        html = body.decode("utf-8")
        self.assertIn(f'<script nonce="{m.group(1)}">', html)
        self.assertNotIn("<script>", html)

    def test_json_responses_carry_csp(self) -> None:
        resp, _ = self._get("/api/review", f"127.0.0.1:{self.port}")
        self.assertIn("default-src 'none'", resp.getheader("Content-Security-Policy") or "")

    def test_host_without_port_or_wrong_port_rejected(self) -> None:
        for host in ("127.0.0.1", "localhost", "[::1]", f"127.0.0.1:{self.port + 1}"):
            with self.subTest(host=host):
                self.assertEqual(self._get("/", host)[0].status, 403)

    def test_host_exact_port_accepted(self) -> None:
        self.assertEqual(self._get("/", f"localhost:{self.port}")[0].status, 200)


class GeminiPresetTests(unittest.TestCase):
    def test_gemini_preset_disables_auto_approved_tools(self) -> None:
        cmd = _model_cmd("gemini")
        self.assertIn("--approval-mode", cmd)
        self.assertEqual(cmd[cmd.index("--approval-mode") + 1], "default")
        self.assertNotIn("--yolo", cmd)

    @unittest.skipIf(os.name == "nt", "fake gemini CLI is a POSIX shell script")
    def test_gemini_run_warns_it_is_not_read_only_sandboxed(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "gemini"
            fake.write_text("#!/bin/sh\ncat >/dev/null\necho looks fine\n", encoding="utf-8")
            fake.chmod(0o755)
            env = {"PATH": d + os.pathsep + os.environ.get("PATH", "")}
            env.pop("GEMINI_SANDBOX", None)
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("GEMINI_SANDBOX", None)
                res = run_crosscheck("gemini", "a.py", [], [], "+x = 2", [])
        self.assertTrue(res.executed)
        self.assertEqual(res.status, "warn")
        self.assertIn("not sandboxed", res.output)
        self.assertIn("looks fine", res.output)


if __name__ == "__main__":
    unittest.main()
