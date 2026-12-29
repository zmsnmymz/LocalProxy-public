import copy
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_native as core
import localproxy as app

SAMPLE = {"mixed-port": 10809, "allow-lan": True, "mode": "global",
          "external-controller": ":9090", "rules": ["MATCH,DIRECT"],
          "proxies": [{"name": "a", "type": "hysteria2", "server": "8.8.8.8",
                       "port": 443, "password": "fixture"},
                      {"name": "b", "type": "hysteria2", "server": "2606:4700:4700::1111",
                       "port": 443, "password": "fixture"},
                      {"name": "c", "type": "vless", "server": "1.1.1.1",
                       "port": 443, "uuid": "test", "tls": True}],
          "proxy-groups": [{"name": "route-0", "proxies": ["DIRECT"]}]}


class AdapterTests(unittest.TestCase):
    def test_groups_and_boundary(self):
        source = copy.deepcopy(SAMPLE)
        out = core.make_config(source)
        self.assertEqual(source, SAMPLE)
        self.assertNotIn("external-controller", out)
        self.assertNotIn("DIRECT", json.dumps(out["proxy-groups"]))
        self.assertNotIn("MATCH,DIRECT", out["rules"])
        self.assertEqual(out["mixed-port"], 17890)
        self.assertEqual(out["bind-address"], "127.0.0.1")
        self.assertFalse(out["allow-lan"] or out["tun"]["enable"] or out["dns"]["enable"])
        self.assertEqual(out["mode"], "rule")
        self.assertTrue(out["ipv6"])
        single = dict(source, proxies=[source["proxies"][0]])
        self.assertFalse(core.make_config(single)["ipv6"])
        groups = {g["name"]: g for g in out["proxy-groups"]}
        self.assertEqual(groups["LP-AI"]["proxies"], ["LP-AUTO", "link-3"])
        self.assertEqual(groups["LP-DOWNLOAD"]["proxies"][0], "link-2")
        seen = {n["name"] for n in out["proxies"]}
        for group in groups.values():
            self.assertTrue(set(group["proxies"]) <= seen)
            self.assertTrue(group["lazy"])
            seen.add(group["name"])

    def test_refuses_active_port_and_unsupported_profile(self):
        for port in (0, -1, 10809, 65536, True, "17890"):
            with self.assertRaises(core.Failure):
                core.make_config(SAMPLE, port)
        for extra in ({"dialer-proxy": "DIRECT"}, {"type": "direct"},
                      {"server": "127.0.0.1"}, {"password": ""}, {"port": 0}):
            sample = copy.deepcopy(SAMPLE)
            sample["proxies"][0].update(extra)
            with self.assertRaises(core.Failure):
                core.make_config(sample)

    def test_memfd(self):
        with core.in_memory(SAMPLE) as fd:
            self.assertEqual(json.loads(os.read(fd, 9999)), SAMPLE)
            self.assertFalse(os.get_inheritable(fd))
            self.assertNotIn("fixture", str(core.core_cmd("/tmp", fd)))
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_private_source(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            file = folder / "config.yaml"
            binary = folder / "mihomo"
            binary.touch(mode=0o700)
            file.write_text(json.dumps(SAMPLE))
            with patch.object(core, "SOURCE", folder), patch.object(core, "BIN", binary):
                file.chmod(0o644)
                with self.assertRaises(core.Failure):
                    core.load_source()
                file.chmod(0o600)
                self.assertEqual(core.load_source(), SAMPLE)
                file.rename(folder / "real")
                file.symlink_to(folder / "real")
                with self.assertRaises(core.Failure):
                    core.load_source()

    def test_export_atomically_with_private_mode(self):
        with tempfile.TemporaryDirectory() as name, patch.object(Path, "home", return_value=Path(name)):
            existing = app.export_pac(True)
            independent = app.export_pac(False)
            self.assertNotEqual(existing, independent)
            for path, port in [(existing,10809), (independent,17890)]:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertIn(f"127.0.0.1:{port}", path.read_text())
            self.assertIn("if (!PHONE) FALLBACK = ONLY", independent.read_text())
            self.assertNotIn("if (!PHONE) FALLBACK = ONLY", existing.read_text())

    def test_no_env_change(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "previous", "no_proxy": "*"}):
            env = app.app_env()
            self.assertEqual(os.environ["HTTPS_PROXY"], "previous")
            self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17890")
            self.assertNotIn("*", env["no_proxy"])

    @patch.object(subprocess, "run")
    def test_foreign_unit_is_never_stopped(self, runner):
        fake = {"LoadState": "loaded", "ActiveState": "active", "Description": "other"}
        with patch.object(core, "_properties", return_value=fake):
            for f in (core.start, core.stop, core.require_ready):
                with self.assertRaises(core.Failure):
                    f()
        runner.assert_not_called()

    @patch.object(subprocess, "run")
    def test_stop_if_damaged_policy(self, runner):
        tag = core.DESCRIPTION + " " + "f"*16
        active = {"LoadState": "loaded", "Transient": "yes", "Description": tag, "ActiveState": "active"}
        with patch.object(core, "_properties", side_effect=[active, active, {"LoadState": "not-found"}]), \
                patch.object(core, "build_rules", side_effect=ValueError):
            core.stop("other-start")
            runner.assert_not_called()
            core.stop()
        self.assertEqual(runner.call_args.args[0], ["systemctl", "--user", "stop", "localproxy-linux.service"])

    def test_port_conflict_refuses_to_start(self):
        state = {"ready": False, "state": "inactive"}
        with patch.object(core, "_service", return_value=state), patch.object(core, "RUNTIME", Mock(exists=lambda: False)), \
                patch.object(core.socket, "socket") as sock, patch.object(core, "load_source") as source:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError
            with self.assertRaisesRegex(core.Failure, "端口"):
                core.start()
            source.assert_not_called()
