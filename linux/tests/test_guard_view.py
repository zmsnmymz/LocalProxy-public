"""Exercise only the CLI integration. Never invoke a real guard or user service."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import localproxy as app


class GuardViewTests(unittest.TestCase):
    def setUp(self):
        self.info = dict(state="inactive", ready=False, endpoint="127.0.0.1:17890",
                         rules=84, memory_mib=None)
        self.status = self.enterContext(patch.object(app.native, "status", return_value=self.info))
        self.enterContext(patch.object(app.native, "load_source", return_value={"rules": ["stub"]}))
        self.installed = self.enterContext(patch.object(Path, "is_file", return_value=True))
        self.run = self.enterContext(patch.object(subprocess, "run"))
        self.run.return_value = subprocess.CompletedProcess([], 0, "10809 分流已生效\n", "")

    def invoke(self, *args):
        with patch.object(sys, "argv", ["localproxy", *args]), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(app.main(), 0)
            return out.getvalue()

    def verify(self, action):
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args[0], [
            sys.executable, "-I", "-B", str(app.GUARD), action,
        ])
        self.assertTrue(self.run.call_args.kwargs["check"])
        self.assertLess(self.run.call_args.kwargs["timeout"], 90)

    def test_guard_first_and_combined_json(self):
        lines = self.invoke("status").splitlines()
        self.assertEqual(lines[0], "10809 分流已生效")
        self.assertIn("17890", lines[1])
        main = {"ready":True, "state":"active", "memory_mib":31}
        with patch.object(app.control, "primary", return_value=main):
            data = json.loads(self.invoke("status", "--json"))
            self.assertEqual(data["primary"], main)
            self.assertTrue(data["ready"])
            self.assertEqual(data["secondary"], self.info)
        self.assertIn("无需启动 17890", self.invoke("explain", "chatgpt.com"))
        self.verify("status")

    def test_not_installed(self):
        self.installed.return_value = False
        self.assertIn("17890", self.invoke("status").splitlines()[0])
        with self.assertRaisesRegex(app.native.Failure, "未安装"):
            self.invoke("rollback")
        self.run.assert_not_called()

    def test_independent_status_failure_keeps_primary_line(self):
        self.status.side_effect = app.native.Failure("private")
        out = self.invoke("status")
        self.assertTrue(out.startswith("10809 分流已生效\n独立代理状态未知"))
        self.assertNotIn("private", out)

    def test_unavailable_or_invalid_guard(self):
        for error in (OSError("private"), subprocess.TimeoutExpired("private", 8),
                      subprocess.CalledProcessError(1, "private"), None):
            self.run.side_effect = error
            self.run.return_value.stdout = "10809 分流已生效\nprivate"
            out = self.invoke("status")
            self.assertTrue(out.startswith("10809 状态未知"))
            self.assertIn("17890", out)
            self.assertNotIn("private", out)

    def test_rollback_is_separate_from_status(self):
        self.run.return_value.stdout = "10809 已恢复\n"
        self.assertEqual(self.invoke("rollback").strip(), "10809 已恢复")
        self.verify("rollback")
        self.status.assert_not_called()

    def test_rollback_failure_never_claims_success(self):
        self.run.side_effect = subprocess.CalledProcessError(1, "private")
        with self.assertRaisesRegex(app.native.Failure, "未能确认"):
            self.invoke("rollback")
        self.verify("rollback")


if __name__ == "__main__":
    unittest.main()
