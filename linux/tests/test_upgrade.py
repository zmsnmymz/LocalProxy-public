"""Temporary profiles and mocked service, signal and connectivity interfaces only."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
from upgrade import g, upgrade


def profile(rule, **extra):
    config = {"mixed-port": 10809, "proxies": [{"name": "sample"}], "rules": [rule]}
    return json.dumps({**config, **extra}).encode()


class UpgradeTests(unittest.TestCase):
    original = profile("original")
    routed = profile("routed")
    candidate = profile("new", listeners=[], **{"external-controller-unix": "/fake/controller"})

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(g, ROOT=root, BACKUP=root / "previous.json",
                                         FILE=root / "live", META=root / "state"))
        self.enterContext(patch.object(g.time, "sleep"))
        for key, value in (("owner", 11), ("service", ("active", 11, True)), ("_socks", True),
                           ("reload_core", 11), ("https", True), ("verify", True), ("ctl", "")):
            setattr(self, key, self.enterContext(patch.object(g, key, return_value=value)))
        self.ctl.side_effect = lambda action, *a, **kw: {
            "is-active": "active", "is-enabled": "enabled"}.get(action, "")
        self.check = Mock(return_value=True)
        self.state = dict(original=g.digest(self.original), candidate=g.digest(self.routed))
        g.atomic(g.FILE, self.routed)
        g.atomic(g.BACKUP, self.original)
        g.put(self.state, "active")
        self.saved = root / "pre-upgrade.json"

    def interrupted(self, current):
        g.atomic(self.saved, self.routed)
        g.put(dict(self.state, upgrade=g.digest(self.candidate)), "upgrading")
        g.atomic(g.FILE, current)

    def assert_protected(self, expected):
        self.assertEqual(g.private(g.FILE), expected)
        self.assertEqual(g.private(g.BACKUP), self.original)
        self.assertEqual(g.read()["candidate"], g.digest(expected))
        self.assertNotIn("upgrade", g.read())
        self.assertEqual(g.read()["stage"], "active")
        self.assertTrue(g.snapshot()["guarded"])

    def test_success_and_future_offline_recovery(self):
        upgrade(self.candidate, self.check)
        self.assert_protected(self.candidate)
        self.assertEqual(g.private(self.saved), self.routed)
        self.assertEqual(self.https.call_args_list, [call(g.PORT, g.CHAT), call(g.PORT, g.API)])
        self.assertEqual(self.check.call_args_list, [call(11), call(11)])
        self.assertEqual(self.verify.call_args_list, [call(g.PORT), call(g.PORT)])
        self.reload_core.assert_called_once_with()
        self.https.return_value = False
        g.main("tick")
        self.assertEqual(g.private(g.FILE), self.original)
        self.assertEqual(g.read()["stage"], "restored")

    def test_second_round_rejection_keeps_protection(self):
        self.verify.side_effect = [True, False]
        with self.assertRaises(g.Failure):
            upgrade(self.candidate, self.check)
        self.assert_protected(self.routed)
        self.ctl.assert_any_call("try-restart", g.UNIT, timeout=20)
        g.main("rollback")
        self.assertEqual(g.private(g.FILE), self.original)

    def test_interrupted_check_and_next_upgrade(self):
        upgrade(self.candidate, self.check)
        self.check.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            upgrade(profile("third"), self.check)
        self.assert_protected(self.candidate)

    def test_crash_recovery_before_after_file_replace_and_manual_recovery(self):
        for action in ("tick", "rollback"):
            for current in (self.routed, self.candidate):
                with self.subTest(action=action, replaced=current == self.candidate):
                    self.interrupted(current)
                    self.assertEqual(g.snapshot()["stage"], "upgrading")
                    g.main(action)
                    self.assert_protected(self.routed)
        self.https.assert_not_called()

    def test_interrupted_recovery_retries_without_starting_stopped_unit(self):
        self.interrupted(self.candidate)
        self.service.return_value = ("foreign", 0, False)
        with self.assertRaises(g.Failure):
            g.main("tick")
        self.assertEqual(g.read()["stage"], "upgrading")
        self.assertEqual(g.private(g.FILE), self.routed)
        self.service.return_value = ("inactive", 0, False)
        g.main("tick")
        self.assertEqual(g.read()["stage"], "active")
        self.ctl.assert_not_called()

    def test_modified_configuration_is_never_replaced(self):
        def edit(_):
            g.atomic(g.FILE, b"new manual configuration")
            return False
        with self.assertRaises(g.Failure):
            upgrade(self.candidate, edit)
        self.assertEqual(g.private(g.FILE), b"new manual configuration")
        self.assertEqual(g.read()["stage"], "superseded")
        self.assertNotIn("try-restart", [c.args[0] for c in self.ctl.call_args_list])

    def test_rollback_requires_trusted_backup(self):
        self.interrupted(self.candidate)
        g.atomic(self.saved, b"corrupted")
        with self.assertRaises(g.Failure):
            g.main("rollback")
        self.assertEqual(g.private(g.FILE), self.candidate)
        self.ctl.assert_not_called()

    def test_refuse_changed_transport_or_unapproved_setting(self):
        for blob in (profile("new", proxies=[]), profile("new", **{"allow-lan": True}),
                     b'{"rules":[],"rules":[]}', self.routed, b"invalid"):
            with self.assertRaises(g.Failure):
                upgrade(blob, self.check)
        self.https.assert_not_called()
        self.reload_core.assert_not_called()
        self.assertEqual(g.private(g.FILE), self.routed)

    def test_unconfirmed_or_unprotected_state_refuses_upgrade(self):
        self.ctl.side_effect = None
        self.ctl.return_value = "inactive"
        with self.assertRaises(g.Failure):
            upgrade(self.candidate, self.check)
        g.put(self.state, "pending")
        self.ctl.reset_mock()
        with self.assertRaises(g.Failure):
            upgrade(self.candidate, self.check)
        self.ctl.assert_not_called()
        self.https.assert_not_called()
        self.assertFalse(self.saved.exists())

    def test_no_activation_when_preflight_or_backup_fails(self):
        self.https.side_effect = [False, True]
        with self.assertRaises(g.Failure):
            upgrade(self.candidate, self.check)
        self.assertEqual(self.https.call_count, 2)
        self.assert_protected(self.routed)
        g.atomic(g.BACKUP, b"changed")
        with self.assertRaises(g.Failure):
            upgrade(self.candidate, self.check)
        self.reload_core.assert_not_called()
        self.assertFalse(self.saved.exists())
