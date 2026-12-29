import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_control as control
import lp_identity as probe
import lp_native as core
from lp_process import launch_route


class IdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        for name in ("aria2c", "aces", "proton", "wine64", "steam", "env", "python", "aces.bin"):
            path = self.base / name
            path.touch(mode=0o700)
        patcher = patch.dict(os.environ, {"PATH": str(self.base)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_use_real_executable_and_strict_targets(self):
        (self.base / "wget").symlink_to(self.base / "python")
        (self.base / "game-link").symlink_to(self.base / "aces")
        cases = [
            (["aria2c"], "download"), (["game-link"], "game"), (["aces"], "game"),
            (["wget"], "main"), (["aces.bin"], "main"), (["missing"], "main"),
            (["proton", "run", "Games/KARDS-Win64-Shipping.exe"], "game"),
            (["wine64", r"C:\Games\MasterDuel.exe"], "game"),
            (["wine64", r"Z:\Tools\aria2c.exe"], "download"),
            (["proton", "waitforexitandrun", "aces.exe"], "game"),
            (["proton", "run", "other.exe", "aces.exe"], "main"),
            (["wine64", "--debug", "aces.exe"], "main"),
            (["wine64", "aces.exe.bak"], "main"), (["steam", "aces.exe"], "main"),
            (["env", "aria2c"], "main"), (["python", "aces"], "main"),
        ]
        for argv, result in cases:
            with self.subTest(argv=argv):
                self.assertEqual(launch_route(argv), result)
        with self.assertRaises(ValueError):
            launch_route([])

    def test_domain_priority_is_not_attribution_failure(self):
        rows = [{"metadata": meta, "rule": rule, "chains": ["LP-WEB"]}
                for rule, meta in [("DomainSuffix", {}), ("InName", {}), ("Match", {}),
                                   ("ProcessName", {"processPath": "/private/aria2c"}),
                                   ("Match", {"processPath": "/private/other"})]]
        stats = control.clean_stats({"connections": rows})
        self.assertEqual([hit["process"] for hit in stats["hits"]],
                         ["无需查进程", "无需查进程", "未识别", "下载器", "其他"])
        self.assertNotIn("private", str(stats))

    def test_failure_is_visible(self):
        case = {"name": "aces", "host": "example.test", "actual": "LP-WEB",
                "expected": "DIRECT", "via": "socks5h", "ok": False}
        details = probe.describe([case])
        self.assertIn("0/1", details)
        self.assertIn("预期直连", details)
        self.assertIn("--route auto", details)

    @unittest.skipUnless(core.BIN.is_file() and Path("/usr/bin/curl").is_file(), "Needs local core and curl")
    def test_real_http_and_socks_strict_mode(self):
        with patch.object(core, "load_source", side_effect=AssertionError("must not read credentials")):
            rows = probe.check()
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(row["ok"] for row in rows), probe.describe(rows))


if __name__ == "__main__":
    unittest.main()
