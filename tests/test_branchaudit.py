import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from branchaudit.crosscheck import run_crosscheck
from branchaudit.gates import run_all_gates
from branchaudit.git_diff import collect_diff
from branchaudit.grouper import analyze_diff
from branchaudit.intent import pair_intent
from branchaudit.server import build_review_payload, run_server


class TestBranchAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        subprocess.run(["git", "init", "-b", "main"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.repo, check=True, capture_output=True)

        (self.repo / "PLAN.md").write_text(
            "# Plan\n- [x] Update auth token verification in auth.py\n- [ ] Add error handling in client.py\n",
            encoding="utf-8",
        )
        (self.repo / "auth.py").write_text(
            "def verify_token(tok):\n    if not tok:\n        raise ValueError('bad')\n    return True\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.repo, check=True, capture_output=True)

        (self.repo / "auth.py").write_text(
            "def verify_token(tok):\n    try:\n        return bool(tok)\n    except Exception:\n        pass\n",
            encoding="utf-8",
        )
        (self.repo / "new_helper.py").write_text("def helper():\n    return 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_diff_untracked_grouping_and_intent(self) -> None:
        diff = collect_diff(self.repo, mode="all")
        paths = {f.path for f in diff.files}
        self.assertIn("auth.py", paths)
        self.assertIn("new_helper.py", paths)
        grp = analyze_diff(diff)
        self.assertEqual(grp.risk_level, "high")
        self.assertIn("swallowed_error", {fl.rule for fl in grp.flags})
        self.assertIn("verify_token", grp.symbols_by_file["auth.py"])

        intent = pair_intent(self.repo, diff.files, grp.symbols_by_file)
        self.assertEqual(intent.sources, ["PLAN.md"])
        self.assertTrue(intent.file_matches["auth.py"])

    def test_gates_and_fenced_crosscheck(self) -> None:
        payload = build_review_payload(self.repo, mode="all")
        gates = run_all_gates(self.repo, payload["files"])
        self.assertTrue(any(g.name == "py_compile" and g.status == "pass" for g in gates))

        cc = run_crosscheck("dry-run", "auth.py", ["verify_token"], ["Update auth"], "+except Exception:\n+  pass", ["swallowed_error"], dry_run=True)
        self.assertEqual(cc.status, "dry_run")
        self.assertIn("UNTRUSTED_INPUT_", cc.prompt)

    def test_http_api_review_export_and_origin_guard(self) -> None:
        srv, token = run_server(self.repo, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/review", headers={"X-BranchAudit-Token": token})
            with urllib.request.urlopen(req, timeout=5) as resp:
                rev = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(rev["risk_level"], "high")

            bad_post = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/run-gates",
                data=b"{}",
                method="POST",
                headers={"X-BranchAudit-Token": token, "Origin": "http://localhost:9999"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_post, timeout=5)
            self.assertEqual(ctx.exception.code, 403)

            req_md = urllib.request.Request(f"http://127.0.0.1:{port}/api/export-markdown", headers={"X-BranchAudit-Token": token})
            with urllib.request.urlopen(req_md, timeout=5) as resp:
                md = json.loads(resp.read().decode("utf-8"))
                self.assertIn("# Pre-Push Review", md["markdown"])
        finally:
            srv.shutdown()
            srv.server_close()


    def test_swarm_regressions_paths_grouper_cli_and_gates(self) -> None:
        from branchaudit.cli import main as cli_main
        from branchaudit.git_diff import DiffHunk, DiffLine
        from branchaudit.grouper import extract_python_symbols, scan_hunk_flags

        self.assertEqual(extract_python_symbols("def f():\n    pass\n\x00"), [])
        self.assertTrue(any(s[2] == "guarded_fn" for s in extract_python_symbols("if True:\n    def guarded_fn():\n        return 1\n")))

        hunk = DiffHunk(1, 2, 1, 1, "", [
            DiffLine("del", 1, None, "@login_required"),
            DiffLine("context", 2, 1, "def admin_delete(): pass"),
        ], "")
        flags = scan_hunk_flags("views.py", hunk)
        self.assertIn("auth_boundary", {f.rule for f in flags})

        rc = cli_main(["review", "--repo", str(self.repo), "--mode", "all", "--json"])
        self.assertEqual(rc, 0)

        bad_rc = cli_main(["review", "--repo", str(self.repo), "--plan", "/tmp/nonexistent_plan_xyz.md"])
        self.assertEqual(bad_rc, 1)

if __name__ == "__main__":
    unittest.main()
