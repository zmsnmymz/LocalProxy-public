import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import localproxy
import lp_control as control
import managed as m
from lp_control import guard as g, Failure


def encode(profile):
    return (json.dumps(profile, ensure_ascii=False, indent=2) + "\n").encode()


class ResumeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.multiple(g, ROOT=self.root, FILE=self.root/"live", META=self.root/"state",
                                         BACKUP=self.root/"base"))
        self.enterContext(patch.object(control, "SOCK", self.root/"control.sock"))
        self.profile = {"allow-lan": False, "mode": "rule", "mixed-port": 10809,
                        "rules": ["MATCH,route-0"], "ipv6": True, "bind-address": "127.0.0.1",
                        "proxies": [{"type": "hysteria2", "name": "dummy", "server": "2606:4700:4700::1111",
                                     "port": 443, "password": "not-a-real-password"}]}
        self.enterContext(patch.object(m.native, "load_source", return_value=self.profile))
        self.base = encode(self.profile)
        g.atomic(g.FILE, self.base)
        g.atomic(g.BACKUP, self.base)
        from prepare import convert
        cfg = m.lp_process.apply_listeners(m.lp_process.apply_process(convert(self.profile)))
        self.blob = encode(control.selectors(cfg, control.SOCK))
        self.state = {"original": g.digest(self.base), "candidate": g.digest(self.blob)}
        g.put(self.state, "restored")

    def fake_service(self):
        def mock(obj, name, value=None):
            return self.enterContext(patch.object(obj, name, return_value=value))
        mock(m, "require_guard")
        mock(m.native, "validate")
        mock(g, "owner", 123)
        mock(g, "listening", True)
        mock(g, "ctl")
        mock(g, "reload_core", 123)
        mock(g, "verify", True)
        mock(g, "direct", True)
        mock(g.time, "sleep")
        mock(g, "service", ("active", 123, True))
        mock(m, "available")
        self.inspect = mock(m, "inspect", True)
        self.trial = mock(m, "trial")
        self.ctl = g.ctl
        self.ctl.side_effect = lambda action, *a, **kw: {"is-active": "active", "is-enabled": "enabled"}.get(action, "")

    def test_exact_profile_and_drift(self):
        _, blob = m.rebuild(g.read())
        self.assertEqual(blob, self.blob)
        for change in ({"stage": "active"}, {"stage": "pending"}, {"candidate": g.digest(b"other")}):
            with self.subTest(change=change), self.assertRaises(g.Failure):
                m.rebuild({**g.read(), **change})
        for path in (g.FILE, g.BACKUP):
            g.atomic(path, self.base + b" ")
            with self.assertRaises(g.Failure):
                m.rebuild(g.read())
            g.atomic(path, self.base)

    def test_only_reclaim_stale_private_socket(self):
        p = control.SOCK
        p.touch()
        with self.assertRaises(g.Failure):
            m.clear_stale_socket()
        self.assertTrue(p.is_file())
        p.unlink()
        p.symlink_to(g.BACKUP)
        with self.assertRaises(g.Failure):
            m.clear_stale_socket()
        self.assertTrue(p.is_symlink())
        p.unlink()
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(p))
            listener.listen(1)
            with self.assertRaises(g.Failure):
                m.clear_stale_socket()
            self.assertTrue(p.is_socket())
        self.root.chmod(0o755)
        with self.assertRaises(Failure):
            m.clear_stale_socket()
        self.root.chmod(0o700)
        m.clear_stale_socket()
        self.assertFalse(p.exists())

    def test_preflight_failure_and_external_edit(self):
        self.fake_service()
        self.trial.side_effect = Failure("trial")
        with self.assertRaises(Failure):
            m.resume()
        self.assertEqual(g.read(), self.state)
        self.assertEqual(g.private(g.FILE), self.base)
        self.trial.side_effect = lambda **kw: g.atomic(g.FILE, b"changed")
        with self.assertRaises(g.Failure):
            m.resume()
        self.assertEqual(g.private(g.FILE), b"changed")
        g.reload_core.assert_not_called()

    def test_activate_and_future_recovery(self):
        self.fake_service()
        self.inspect.side_effect = lambda *_: (control.SOCK.touch(mode=0o600) is None)
        m.resume()
        self.assertEqual(g.read()["stage"], "active")
        self.assertEqual(g.private(g.FILE), self.blob)
        self.assertEqual(g.private(g.BACKUP), self.base)
        self.assertEqual(g.verify.call_count, 3)
        g.restore(g.read())
        self.assertEqual(g.read()["stage"], "restored")
        self.assertEqual(g.private(g.FILE), self.base)

    def test_postflight_failure_restores(self):
        self.fake_service()
        self.inspect.return_value = False
        with self.assertRaises(g.Failure):
            m.resume()
        self.assertEqual(g.read()["stage"], "restored")
        self.assertEqual(g.private(g.FILE), self.base)

    def test_failed_live_connectivity_before_reload_keeps_original(self):
        self.fake_service()
        g.verify.return_value = False
        with self.assertRaises(g.Failure):
            m.resume()
        self.assertEqual(g.read(), self.state)
        self.assertEqual(g.private(g.FILE), self.base)
        g.reload_core.assert_not_called()

    def test_actual_rule_count_after_rollback(self):
        with patch.object(control, "primary", return_value={"stage": "restored", "ready": True,
                          "memory_mib": 0, "state": "active"}), patch.object(control.native, "status", return_value={}):
            self.assertEqual(control.status()["rules"], 1)

    def test_manual_action_requires_restore_and_separate_service(self):
        with patch.object(localproxy, "GUARD", g.META), patch.object(control, "primary") as read, \
             patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as launch:
            read.return_value = {"stage": "active"}
            with self.assertRaises(Failure):
                localproxy.resume()
            launch.assert_not_called()
            read.side_effect = [{"stage": "restored"}, {"stage": "active", "guarded": True}]
            self.assertIn("已重新启用", localproxy.resume())
            args = launch.call_args.args[0]
            self.assertEqual(args[0], "/usr/bin/systemd-run")
            self.assertIn("--user", args)
            self.assertEqual(args[-2:], ["--resume", "--apply"])
            self.assertNotIn("--pipe", args)


if __name__ == "__main__":
    unittest.main()
