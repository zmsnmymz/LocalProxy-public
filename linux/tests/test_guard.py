import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import guard as g


class GuardTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        files = patch.multiple(g, ROOT=root, BACKUP=root/"old", FILE=root/"live", META=root/"state")
        files.start()
        self.addCleanup(files.stop)
        self.state = {"original": g.digest(b"previous"), "candidate": g.digest(b"new")}
        g.atomic(g.BACKUP, b"previous")
        g.atomic(g.FILE, b"new")
        self.ctl = patch.object(g, "ctl").start()
        self.addCleanup(patch.stopall)
        patch.object(g, "owner", return_value=123).start()
        self.service = patch.object(g, "service", return_value=("active", 123, True)).start()
        self.listener = patch.object(g, "_socks", return_value=True).start()
        self.net = patch.object(g, "https", return_value=False).start()
        patch.object(g.time, "sleep").start()

    def test_offline(self):
        g.put(self.state, "active")
        g.tick(g.read())
        self.assertEqual(self.net.call_count, 6)
        self.assertEqual(g.private(g.FILE), b"previous")
        self.assertEqual(g.read()["stage"], "restored")
        g.tick(g.read())
        self.ctl.assert_called_once_with("try-restart", g.UNIT, timeout=20)

    def test_interrupted_activation_is_restored_even_if_online(self):
        g.put(self.state, "pending")
        g.tick(g.read())
        self.net.assert_not_called()
        self.assertEqual(g.private(g.FILE), b"previous")
        self.assertEqual(g.read()["stage"], "restored")

    def test_recovery_after_interrupted_restart(self):
        g.put(self.state, "restoring")
        g.atomic(g.FILE, b"previous")
        g.tick(g.read())
        self.assertEqual(g.read()["stage"], "restored")

    def test_brief_outage(self):
        self.net.side_effect = [False, False, True, True]
        g.put(self.state, "active")
        g.tick(g.read())
        self.ctl.assert_not_called()
        self.assertEqual(g.private(g.FILE), b"new")
        self.assertEqual(g.read()["stage"], "active")

    def test_partial_outages_are_visible_and_do_not_trigger_rollback(self):
        self.ctl.return_value = "active"
        g.put(self.state, "active")
        for target in (g.CHAT, g.API):
            self.net.reset_mock()
            self.net.side_effect = lambda port, site: site != target
            g.tick(g.read())
            self.assertCountEqual([c.args[1] for c in self.net.call_args_list], [g.CHAT, g.API])
            info = g.snapshot()
            self.assertEqual(info, dict(state="active", stage="active", ready=True, pid=123,
                             guarded=True, port=10809, healthy=False, chat=target != g.CHAT,
                             api=target != g.API))
            self.assertIn("上次探测异常", g.status())
            self.assertEqual(g.private(g.FILE), b"new")
        self.net.side_effect = None
        self.net.return_value = True
        g.tick(g.read())
        self.assertTrue(g.snapshot()["healthy"])
        self.assertTrue(all(c.args[0] == "is-active" for c in self.ctl.call_args_list))

    def test_manual_stop_is_preserved(self):
        self.service.return_value = ("inactive", 0, False)
        g.put(self.state, "active")
        g.tick(g.read())
        self.assertEqual(g.read()["stage"], "active")
        self.assertIn("已停止", g.status())
        self.assertEqual(g.private(g.FILE), b"new")
        for stage in ("active", "pending", "restoring"):
            g.atomic(g.FILE, b"new")
            g.put(self.state, stage)
            if stage == "active":
                g.main("rollback")
            else:
                g.tick(g.read())
            self.assertEqual(g.read()["stage"], "restored")
            self.assertEqual(g.private(g.FILE), b"previous")
            self.assertFalse(g.snapshot()["ready"])
        self.ctl.assert_not_called()
        self.listener.assert_not_called()
        self.net.assert_not_called()

    def test_stop_during_last_probe_prevents_recovery(self):
        self.service.side_effect = [("active", 123, True)] * 3 + [("inactive", 0, False)]
        g.put(self.state, "active")
        g.tick(g.read())
        self.ctl.assert_not_called()
        self.assertEqual(g.private(g.FILE), b"new")

    def test_foreign_listener_is_never_contacted_or_restarted(self):
        self.service.return_value = ("foreign", 0, False)
        g.put(self.state, "active")
        with self.assertRaises(g.Failure):
            g.tick(g.read())
        self.assertEqual(g.private(g.FILE), b"new")
        self.assertFalse(g.snapshot()["ready"])
        self.assertIn("未接管", g.status())
        g.put(self.state, "pending")
        with self.assertRaises(g.Failure):
            g.tick(g.read())
        self.assertEqual(g.private(g.FILE), b"previous")
        self.assertEqual(g.read()["stage"], "restoring")
        self.ctl.assert_not_called()
        self.listener.assert_not_called()
        self.net.assert_not_called()

    def test_change_to_foreign_during_recovery(self):
        self.service.side_effect = [("active", 123, True)] + [("foreign", 0, False)] * 30
        g.put(self.state, "restoring")
        with self.assertRaises(g.Failure):
            g.tick(g.read())
        self.assertEqual(g.read()["stage"], "restoring")
        self.ctl.assert_called_once_with("try-restart", g.UNIT, timeout=20)
        self.listener.assert_not_called()

    def test_failed_service_still_recovers(self):
        self.service.side_effect = [("failed", 0, False)] * 2 + [("active", 123, True)]
        g.put(self.state, "pending")
        g.tick(g.read())
        self.assertEqual([c.args[0] for c in self.ctl.call_args_list], ["reset-failed", "start"])
        self.assertEqual(g.read()["stage"], "restored")

    def test_listener_matches_inode_and_address(self):
        def check(address="0100007F", inode=333, pid=123, extra=""):
            row = f"0: {address}:{g.PORT:04X} . 0A . . . . . {inode}\n"
            with patch.object(Path, "open", side_effect=[io.StringIO(row + extra), io.StringIO()]), \
                    patch.object(Path, "iterdir", return_value=["fd"]), \
                    patch.object(g.os, "readlink", return_value="socket:[333]"):
                return g.listener_owner(pid)
        self.assertEqual(check(), "owned")
        self.assertEqual(check(pid=0), "foreign")
        self.assertEqual(check(inode=444), "foreign")
        self.assertEqual(check(address="00000000"), "foreign")
        self.assertEqual(check(address="0100000A"), "closed")
        self.assertEqual(check(extra=f"1: 0100007F:{g.PORT:04X} . 0A . . . . . 444\n"), "foreign")

    def test_config_edited_during_failure_is_preserved(self):
        g.put(self.state, "active")
        def offline(_):
            g.atomic(g.FILE, b"manual changes")
            return False
        with patch.object(g, "healthy", side_effect=offline), self.assertRaises(g.Failure):
            g.tick(g.read())
        self.assertEqual(g.private(g.FILE), b"manual changes")
        self.assertEqual(g.snapshot()["stage"], "superseded")
        self.ctl.assert_not_called()

    def test_snapshot_without_state_reveals_nothing(self):
        self.assertEqual(g.snapshot()["stage"], "unknown")
        self.assertFalse(g.snapshot()["ready"])
        self.assertFalse(g.META.exists())
        self.net.assert_not_called()

    def test_newer_edits_are_never_overwritten(self):
        g.put(self.state, "active")
        g.atomic(g.FILE, b"other update")
        with self.assertRaises(g.Failure):
            g.tick(g.read())
        self.assertEqual(g.read()["stage"], "superseded")
        self.assertEqual(g.private(g.FILE), b"other update")
        self.ctl.assert_not_called()

    def test_backup_hash(self):
        g.atomic(g.BACKUP, b"other update")
        with self.assertRaises(g.Failure):
            g.restore(self.state)
        self.assertEqual(g.private(g.FILE), b"new")
        self.ctl.assert_not_called()

    def test_switch_requires_timer_and_reverts_failed_reload(self):
        g.put(self.state, "prepared")
        g.atomic(g.FILE, b"previous")
        self.ctl.return_value = "inactive"
        with self.assertRaises(g.Failure):
            g.activate(g.read(), b"new")
        self.assertEqual(g.read()["stage"], "prepared")
        self.ctl.side_effect = ["active", "enabled", ""]
        with patch.object(g, "verify", return_value=True), patch.object(g, "reload_core", return_value=123), \
             patch.object(g, "direct", return_value=False), self.assertRaises(g.Failure):
            g.activate(g.read(), b"new")
        self.assertEqual(g.private(g.FILE), b"previous")
        self.assertEqual(g.read()["stage"], "restored")


class OwnershipTests(unittest.TestCase):
    def test_service_identity_and_port_must_match(self):
        with patch.object(g, "ctl", return_value="MainPID=123\nActiveState=active"), \
                patch.object(g, "owner", return_value=123) as owner, \
                patch.object(g, "listener_owner", return_value="owned") as listener:
            self.assertEqual(g.service(), ("active", 123, True))
            owner.assert_called_once_with(123)
            listener.assert_called_once_with(123)
            listener.return_value = "closed"
            self.assertEqual(g.service(), ("active", 123, False))
            listener.return_value = "foreign"
            self.assertEqual(g.service(), ("foreign", 0, False))
            owner.side_effect = g.Failure("unexpected program")
            self.assertEqual(g.service(), ("foreign", 0, False))

    def test_https_paths_and_expected_status(self):
        with patch.object(g.http.client, "HTTPSConnection") as connect, \
                patch.object(g.ssl, "create_default_context"):
            connection = connect.return_value
            for target, correct, incorrect in ((g.CHAT, 200, 403), (g.API, 401, 200)):
                connection.getresponse.return_value.status = correct
                self.assertTrue(g.https(10809, target))
                connection.set_tunnel.assert_called_with(target[0], 443)
                connection.request.assert_called_with("GET", target[1], headers={"Connection": "close"})
                connection.getresponse.return_value.status = incorrect
                self.assertFalse(g.https(10809, target))
