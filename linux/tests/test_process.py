import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lp_policy import build_rules
from lp_process import apply_listeners, apply_process, process_explain, process_report


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.config = {"mixed-port": 32198, "rules": build_rules(), "mode": "rule",
                       "find-process-mode": "off", "tun": {"enable": False},
                       "proxies": [], "proxy-groups": []}

    def test_preserve_policy(self):
        original = copy.deepcopy(self.config)
        result = apply_process(self.config)
        self.assertEqual(original, self.config)
        self.assertEqual(result["find-process-mode"], "strict")
        self.assertEqual(result["rules"][:len(original["rules"]) - 1], original["rules"][:-1])
        self.assertEqual(result["rules"][-1], "MATCH,LP-WEB")
        self.assertFalse(result["tun"]["enable"] or result["proxies"])
        self.assertTrue(all(r.startswith("PROCESS-NAME,") for r in
                            result["rules"][len(original["rules"]) - 1:-1]))
        with self.assertRaises(ValueError):
            apply_process({**self.config, "rules": ["MATCH,DIRECT"]})

    def test_exact_names(self):
        cases = {"aria2c": "LP-DOWNLOAD", "aria2c.exe": "LP-DOWNLOAD", "wget": "LP-DOWNLOAD",
                 "aces": "DIRECT", "aces.exe": "DIRECT", "Masterduel.exe": "DIRECT",
                 "wine": "LP-WEB", "wine64-preloader": "LP-WEB", "steam": "LP-WEB",
                 "steamwebhelper": "LP-WEB", "chrome": "LP-WEB", "fakeaces.exe": "LP-WEB",
                 "aria2c-helper": "LP-WEB", "curl": "LP-WEB", "python": "LP-WEB"}
        rules = apply_process(self.config)["rules"]
        for name, target in cases.items():
            with self.subTest(name=name):
                hit = process_explain("github.com", name)
                self.assertEqual(hit["target"], target)
                self.assertIn(hit["rule"], rules)
        for bad in ("", "../aria2c", "aces.exe,REJECT", "aces\n", "wine aces.exe", None):
            with self.assertRaises(ValueError):
                process_explain("github.com", bad)

    def test_precedence(self):
        cases = {"sub.openai.com": "LP-AI", "api.chatgpt.com": "LP-AI",
                 "127.0.0.1": "DIRECT", "10.2.3.4": "DIRECT", "[fc00::1]": "DIRECT",
                 "passport.jlc.com": "DIRECT", "pcb.jlc.com": "DIRECT",
                 "www.jlc-erp.com": "DIRECT", "static.szlcsc.com": "DIRECT",
                 "nas.lan": "DIRECT", "example.cn": "DIRECT", "store.steampowered.com": "LP-WEB",
                 "files.steam.nsclouds.cn": "DIRECT", "steamcontent.com": "LP-WEB",
                 "downloadcommon.limbuscompanycdn.org": "LP-DOWNLOAD"}
        for name in ("aria2c", "aces.exe"):
            for host, target in cases.items():
                with self.subTest(name=name, host=host):
                    self.assertEqual(process_explain(host, name, game_port=5678)["target"], target)

    def test_local_game_port(self):
        original = copy.deepcopy(self.config)
        result = apply_process(self.config, game_port=5678)
        self.assertEqual(original, self.config)
        self.assertEqual(result["proxies"], [{"name": "LP-GAME", "type": "socks5",
                          "server": "127.0.0.1", "port": 5678, "udp": False}])
        for process, target in (("aces.exe", "LP-GAME"), ("steam", "LP-WEB"), ("wget", "LP-DOWNLOAD")):
            hit = process_explain("unlisted.example", process, game_port=5678)
            self.assertEqual(hit["target"], target)
            self.assertIn(hit["rule"], result["rules"])
        for port in (True, 0, 22, 65536, 10809, 17890, 17891, 17892, 32198, "5678", "10.1.2.3:8080"):
            with self.assertRaises(ValueError):
                apply_process(self.config, game_port=port)
        for conflict in ({"listeners": [{}]}, {"socks-port": 5678},
                         {"proxy-groups": [{"name": "LP-GAME"}]}):
            with self.assertRaises(ValueError):
                apply_process({**self.config, **conflict}, game_port=5678)

    def test_explicit_entries_preserve_exceptions(self):
        with_game = apply_process(self.config, game_port=5678)
        for source, game in ((self.config, "DIRECT"), (apply_process(self.config), "DIRECT"),
                             (with_game, "LP-GAME")):
            out = apply_listeners(source)
            self.assertNotIn("listeners", source)
            self.assertEqual([x["port"] for x in out["listeners"]], [17891, 17892])
            self.assertTrue(all(x["listen"] == "127.0.0.1" and not x["udp"] for x in out["listeners"]))
            i = len(self.config["rules"]) - 1
            self.assertEqual(out["rules"][:i], self.config["rules"][:-1])
            self.assertEqual(out["rules"][i:i+2], ["IN-NAME,lp-download,LP-DOWNLOAD",
                                                  "IN-NAME,lp-game," + game])
            self.assertEqual(out["rules"][i+2:], source["rules"][i:])

    def test_reject_entry_conflicts(self):
        for bad in ({"port": 17891}, {"mixed-port": 17892}, {"listeners": [{}]},
                    {"rules": ["MATCH,LP-WEB"]}, {"proxies": [{"name": "LP-GAME", "port": 17891}]}):
            with self.assertRaises(ValueError):
                apply_listeners({**self.config, **bad})

    def test_no_takeover_claim_or_private_path(self):
        for path in (None, "/private/example/uuplugin"):
            with patch("lp_process.shutil.which", return_value=path):
                report = process_report()
            self.assertEqual(report["uu_hint"], bool(path))
            self.assertEqual(report["uu_takeover"], "unverified")
            self.assertNotIn("/private/", str(report))
            self.assertFalse(report["game_socks"])


if __name__ == "__main__":
    unittest.main()
