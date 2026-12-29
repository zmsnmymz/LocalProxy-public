import contextlib
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_panel


class PanelTests(unittest.TestCase):
    command = ["/usr/bin/python", "-B", "/path with spaces/localproxy.py"]

    def setUp(self):
        self.cli = []
        self.ui = []
        self.responses = {}
        self.dialogs = iter(())
        mock = patch.object(lp_panel.subprocess, "run", side_effect=self.run_process)
        mock.start()
        self.addCleanup(mock.stop)

    def run_process(self, argv, **kwargs):
        self.assertFalse(kwargs.get("shell"))
        if argv[0] == "kdialog":
            self.assertNotIn("timeout", kwargs)
            self.ui.append(argv)
            reply = next(self.dialogs)
            if isinstance(reply, Exception):
                raise reply
            return subprocess.CompletedProcess(argv, int(reply is None), reply or "", "")
        self.assertEqual(argv[:3], self.command)
        self.assertEqual(kwargs["timeout"], 135 if argv[3:] == ["resume"] else 90)
        key = tuple(argv[3:])
        self.cli.append(key)
        reply = self.responses.get(key, (0, "独立代理已停止", ""))
        if isinstance(reply, Exception):
            raise reply
        return subprocess.CompletedProcess(argv, *reply)

    def show(self, *answers):
        self.dialogs = iter(answers)
        code = lp_panel.panel(self.command.copy())
        self.assertEqual(list(self.dialogs), [])
        return code

    def test_close_is_read_only(self):
        self.assertEqual(self.show(None), 0)
        self.assertEqual(self.cli, [("status",)])
        self.assertIn("独立代理已停止", " ".join(self.ui[0]))
        self.assertIn("不更改系统代理", " ".join(self.ui[0]))
        self.assertNotIn("rollback", self.ui[0])

    def test_rollback_requires_explicit_confirmation(self):
        self.responses[("status",)] = (0, "10809 分流已生效\n独立代理已停止   127.0.0.1:17890", "")
        self.assertEqual(self.show("rollback", None, "rollback", "", "", None), 0)
        self.assertEqual(self.cli, [("status",), ("status",), ("rollback",), ("status",)])
        menu = self.ui[0]
        self.assertIn("10809 分流已生效\n独立代理已停止", menu[menu.index("--menu") + 1])
        self.assertEqual(sum("--warningyesno" in x for x in self.ui), 2)
        self.assertIn("本次切换前", self.ui[1][-1])

    def test_no_guard_cannot_dispatch_rollback(self):
        self.assertEqual(self.show("rollback"), 1)
        self.assertEqual(self.cli, [("status",)])

    def test_explain_then_refresh_even_after_cancel(self):
        self.assertEqual(self.show("explain", None, "explain", "chatgpt.com\n", "", None), 0)
        self.assertEqual(self.cli, [
            ("status",), ("status",), ("explain", "chatgpt.com"), ("status",),
        ])
        self.assertEqual(lp_panel._host("[::1]"), "::1")

    def test_confirm_resume_only_after_rollback(self):
        self.responses[("status",)] = (0, "10809 已回滚到原配置，代理已就绪", "")
        self.assertEqual(self.show("resume", None, "resume", "", "", None), 0)
        self.assertEqual([x for x in self.cli if x != ("status",)], [("resume",)])
        self.assertEqual(sum("--warningyesno" in a for a in self.ui), 2)

    def test_on_demand_uu_actions(self):
        self.assertEqual(self.show("identity", "", "uu", "", "uu-probe", "", "uu-steam", "", None), 0)
        self.assertEqual([x for x in self.cli if x != ("status",)], [
            ("process", "--test"), ("uu",), ("uu", "probe"), ("uu", "steam"),
        ])

    def test_invalid_host_never_forwarded(self):
        for host in ("", "--help", "test:80", "https://u:p@test", "a; ls", "x" * 255):
            with self.subTest(host=host):
                self.assertEqual(self.show("explain", host, "", None), 0)
                self.assertIn("--error", self.ui[-2])
        self.assertEqual(set(self.cli), {("status",)})

    def test_actions_and_stop_confirmation(self):
        self.assertEqual(self.show(
            "check", "", "start", "", "probe", "", "stop", None, "stop", "", "", None,
        ), 0)
        self.assertEqual([x for x in self.cli if x != ("status",)], [
            ("check",), ("start",), ("probe",), ("stop",),
        ])
        self.assertEqual(sum("--warningyesno" in a for a in self.ui), 2)

    def test_export_and_help_do_not_launch_service(self):
        self.assertEqual(self.show("help", "", "existing", "", "pac", "", None), 0)
        self.assertIn("没有独立下载组", self.ui[1][-1])
        self.assertEqual([x for x in self.cli if x != ("status",)], [
            ("pac", "--existing"), ("pac",),
        ])

    def test_failed_status_timeout_and_rich_text(self):
        self.responses[("status",)] = (1, "", "<img src='bad'>读取失败")
        self.responses[("check",)] = subprocess.TimeoutExpired("check", 90)
        self.assertEqual(self.show("status", "", "check", "", None), 0)
        self.assertIn("状态未知", " ".join(self.ui[0]))
        self.assertIn("--error", self.ui[1])
        self.assertNotIn("<img", self.ui[1][-1])
        self.assertIn("读取失败", self.ui[1][-1])
        self.assertIn("超时", self.ui[3][-1])

    def test_unknown_action_and_unavailable_desktop(self):
        self.assertEqual(self.show("run"), 1)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.show(FileNotFoundError()), 1)
        self.assertIn("kdialog", err.getvalue())
        self.assertEqual(set(self.cli), {("status",)})


if __name__ == "__main__":
    unittest.main()
