import contextlib
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_control as ctl
import managed
import localproxy as app

PROFILE = {"proxies": [{"name": "example-transport", "type": "vless", "server": "192.0.2.1"}],
           "proxy-groups": [{"name": name, "type": "fallback", "proxies": ["example-transport"]}
                            for name in ctl.GROUPS]}


class ControlTests(unittest.TestCase):
    def test_reject_outdated_guard(self):
        with patch.object(ctl.guard,"private", return_value=b"old"), self.assertRaises(ctl.Failure):
            managed.require_guard()
        with patch.object(ctl.guard,"private", return_value=Path(ctl.guard.__file__).read_bytes()), \
             patch.object(ctl.guard,"ctl", return_value="other tick"), self.assertRaises(ctl.Failure):
            managed.require_guard()

    def test_rule_order_and_payload(self):
        rows = [{"type":"InName","payload":"lp-game","proxy":"DIRECT"},
                {"type":"Match","payload":"","proxy":"LP-WEB"}]
        expected=["IN-NAME,lp-game,DIRECT","MATCH,LP-WEB"]
        self.assertTrue(managed.matches(rows,expected))
        self.assertFalse(managed.matches(rows[::-1],expected))
        rows[0]["payload"]="lp-download"
        self.assertFalse(managed.matches(rows,expected))

    def test_selectors_default(self):
        groups = ctl.selectors(PROFILE)["proxy-groups"]
        for name in ctl.GROUPS:
            pick = next(g for g in groups if g["name"] == name)
            self.assertEqual(pick["type"], "select")
            self.assertEqual(pick["proxies"], [name+"-DEFAULT", "example-transport"])
        self.assertNotIn("DIRECT", json.dumps(groups))

    def test_redaction(self):
        data = ctl.clean_stats({"connections": [
            {"rule":"DomainSuffix", "chains":["not-an-id","LP-WEB"], "metadata":{
                "host":"private.invalid","destinationIP":"192.0.2.1","process":"private-name",
                "processPath":"/private/file", "sourceIP":"10.0.0.5"}}]*2})
        summary = ctl.topology(PROFILE, {"LP-WEB":{"all":["LP-WEB-DEFAULT","example-transport"],
                               "now":"LP-WEB-DEFAULT"}, "LP-WEB-DEFAULT":{"now":"example-transport"}})
        for fragment in ("private", "192.0.2.", "10.0.0.", "example-transport", "not-an-id"):
            self.assertNotIn(fragment, json.dumps([summary, data]))
        self.assertEqual(data["hits"][0]["count"], 2)
        self.assertEqual(summary["groups"][1]["active"], "N1")

    def test_socket_ownership(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as sock:
            path = Path(folder)/"control.sock"
            sock.bind(str(path))
            sock.listen(1)
            with self.assertRaises(ctl.Failure):
                ctl.UnixClient(os.getpid()+1, path).connect()
            with sock.accept()[0] as conn:
                self.assertFalse(conn.recv(1))
            client = ctl.UnixClient(os.getpid(), path)
            client.connect()
            client.close()
            Path(folder).chmod(0o755)
            with self.assertRaises(ctl.Failure):
                ctl.UnixClient(os.getpid(), path).connect()

    @patch.object(ctl.guard, "locked", return_value=contextlib.nullcontext())
    @patch.object(ctl, "active", return_value=123)
    @patch.object(ctl.native, "load_source", return_value=PROFILE)
    @patch.object(ctl, "delay", return_value=31)
    @patch.object(ctl.guard, "https", return_value=False)
    def test_revert_bad_selection(self, *_):
        old = "LP-AI-DEFAULT"
        choices = [old]
        def controller(pid, path, data=None):
            if data:
                choices.append(data["name"])
            return {"now":choices[-1], "type":"Selector","all":[old,"example-transport"]}
        with patch.object(ctl, "request", side_effect=controller), self.assertRaises(ctl.Failure):
            ctl.select("LP-AI","N1")
        self.assertEqual(choices, [old,"example-transport",old])

    def test_bad_parameters(self):
        with self.assertRaises(ctl.Failure):
            ctl.select("DIRECT", "N1")
        with patch.object(ctl, "active", return_value=123), patch.object(ctl.native, "load_source", return_value=PROFILE):
            with self.assertRaises(ctl.Failure):
                ctl.speed("N1/../../proxies")

    def test_child_environment(self):
        with patch.object(ctl,"primary", return_value={"ready":True,"stage":"active","pid":123}):
            self.assertEqual(ctl.run_port("main"),10809)
            with patch.object(ctl.native, "_owns_listener", return_value=False):
                with self.assertRaises(ctl.Failure):
                    ctl.run_port("game")
            with patch.object(ctl.native, "_owns_listener", return_value=True):
                self.assertEqual(ctl.run_port("game"),17892)
                self.assertEqual(ctl.run_port("download"),17891)

    def test_game_relay_is_isolated(self):
        with patch.object(ctl.native,"make_config",return_value={"rules":ctl.build_rules(),"proxies":[]}):
            data = ctl.native.isolated_config({}, 15080)
            self.assertIn("NETWORK,TCP,LP-GAME",data["rules"])
            self.assertTrue(all(row.endswith(",LP-AI") for row in data["rules"][:6]))
            self.assertEqual(data["proxies"][0]["server"],"127.0.0.1")
            for port in (17891, 17892, 10809, 17890):
                with self.assertRaises(ValueError):
                    ctl.native.isolated_config({},port)

    def test_default_probe_uses_main(self):
        import http.client
        with patch.object(ctl, "primary",return_value={"ready":True}), patch.object(http.client,"HTTPSConnection") as c:
            c.return_value.getresponse.return_value.status=401
            with contextlib.redirect_stdout(io.StringIO()):
                app.probe()
            self.assertEqual(c.call_args.args, ("127.0.0.1",10809))
