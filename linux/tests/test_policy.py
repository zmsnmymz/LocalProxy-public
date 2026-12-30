import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_policy as policy


class PolicyTests(unittest.TestCase):
    def test_first_match(self):
        lines = policy.build_rules()
        self.assertEqual(len(lines), len(set(lines)))
        self.assertEqual(lines[-2:], ["DOMAIN-SUFFIX,cn,DIRECT", "MATCH,LP-WEB"])
        self.assertEqual({line.split(",")[1] for line in lines[:6]}, {
            "chatgpt.com", "openai.com", "oaiusercontent.com", "oaistatic.com", "auth0.com", "sora.com",
        })
        for line in lines[:6]:
            kind, suffix, target = line.split(",")
            self.assertEqual((kind, target), ("DOMAIN-SUFFIX", "LP-AI"))
            for host in (suffix, "a.b." + suffix.upper() + ".:443"):
                self.assertEqual(policy.explain(host)["rule"], line)
            for host in ("fake" + suffix, suffix + ".example"):
                self.assertEqual(policy.explain(host)["target"], "LP-WEB")
        for line in lines:
            self.assertIn(line.split(",")[-1 if line.startswith("MATCH,") else 2],
                          ("LP-AI", "DIRECT", "LP-DOWNLOAD", "LP-WEB"))
            if line.startswith("IP-"):
                self.assertTrue(line.endswith(",no-resolve"))

    def test_jlc_domestic_domains_and_suffix_boundaries(self):
        for suffix in ("jlc.com", "jlc-erp.com", "szlcsc.com", "sz-jlc.com", "lceda.cn"):
            for host in (suffix, "static." + suffix, "A.B." + suffix.upper() + ".:443"):
                with self.subTest(host=host):
                    self.assertEqual(policy.explain(host)["rule"], f"DOMAIN-SUFFIX,{suffix},DIRECT")
            self.assertEqual(policy.explain(suffix + ".example")["target"], "LP-WEB")
        for host in ("notjlc.com", "fakejlc-erp.com", "www.jlcpcb.com", "www.lcsc.com",
                     "passport.jlc.com.example", "www.google.com"):
            self.assertEqual(policy.explain(host)["target"], "LP-WEB", host)

    def test_desktop_routing(self):
        cases = {
            "store.steampowered.com": "LP-WEB", "steamcommunity.com": "LP-WEB",
            "content.steamcontent.com": "LP-WEB", "dl.steam.clngaa.com": "DIRECT",
            "a.dl.steam.clngaa.com": "LP-WEB", "st.dl.eccdnx.com": "DIRECT",
            "files.steam.nsclouds.cn": "DIRECT", "cdn.battleye.com": "LP-WEB",
            "a.battleye.com": "DIRECT", "auth.gaijinent.com": "DIRECT",
            "downloadcommon.limbuscompanycdn.org": "LP-DOWNLOAD",
            "api.limbuscompanycdn.org": "DIRECT", "www.bilibili.com": "DIRECT",
            "example.cn": "DIRECT", "example.cn.test": "LP-WEB", "example.com": "LP-WEB",
            "localhost": "DIRECT", "desktop": "DIRECT", "router.lan": "DIRECT",
            "print.local": "DIRECT", "10.0.0.1.example": "LP-WEB",
        }
        lines = policy.build_rules()
        with patch("socket.getaddrinfo", side_effect=AssertionError("DNS lookup")):
            for host, target in cases.items():
                with self.subTest(host=host):
                    result = policy.explain(host)
                    self.assertEqual(result["target"], target)
                    self.assertIn(result["rule"], lines)
                    self.assertEqual(set(result), {"host", "target", "rule", "reason"})
                    self.assertTrue(all(isinstance(v, str) and v for v in result.values()))

    def test_ip_literals(self):
        for host in ("127.0.0.3:8080", "10.2.3.4", "172.16.0.1", "172.31.255.255",
                     "192.168.1.1", "169.254.1.2", "::1", "[fe80::2]:3128",
                     "fc00::a", "fd00::1", "[::ffff:192.168.2.3]"):
            with self.subTest(host=host):
                hit = policy.explain(host)
                self.assertEqual(hit["target"], "DIRECT")
                self.assertTrue(hit["rule"].startswith("IP-CIDR"))
        for host in ("8.8.8.8", "172.32.0.1", "172.15.255.255", "100.64.0.1",
                     "2001:db8::1", "::ffff:8.8.8.8", "[2606:4700:4700::1111]:443"):
            self.assertEqual(policy.explain(host)["rule"], "MATCH,LP-WEB", host)
        self.assertEqual(policy.explain("[::ffff:10.0.0.1]:443")["host"], "10.0.0.1")

    def test_reject_invalid_input(self):
        for host in (None, 1, "", ".", "a..b", "x..", "x.cn\n", "x.cn,LP-AI", "openai.com:0",
                     "host:65536", "foo:", "[1.2.3.4]", "[::1", "::1%lo", "0x7f000001",
                     "1.2.3", "1.2.3.04", "999.0.0.1", "127.1", "https://a.example",
                     "a/b", "a@b", "*.local", "-a.com", "中.cn", "a" * 64 + ".cn"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                policy.explain(host)

    def test_reject_downgrade_and_rule_injection(self):
        raw = policy._POLICY.read_text(encoding="utf-8")
        for before, after in (
            ('"chatgpt.com"', '"unrelated.test"'), ('"Dedicated"', '"Direct"'),
            ('"schema": 2', '"schema": 2, "schema": 2'),
            ('"priority":20', '"priority":1'),
            ('"store.steampowered.com"', '"x.test,DIRECT"'),
            ('"store.steampowered.com"', '"sub.openai.com"'),
        ):
            bad = raw.replace(before, after, 1)
            self.assertNotEqual(raw, bad)
            with patch.object(Path, "read_text", return_value=bad):
                with self.assertRaises(ValueError):
                    policy.build_rules()
                with self.assertRaises(ValueError):
                    policy.render_pac(10809)

    def test_pac(self):
        for port in (0, 1023, 65536, 10809.1, "10809", True):
            with self.assertRaises(ValueError):
                policy.render_pac(port)
        for port in (1024, 65535):
            script = policy.render_pac(port)
            self.assertTrue(script.startswith(f'var ONLY = "PROXY 127.0.0.1:{port}";\n'))
            self.assertNotIn("\r", script)
            self.assertEqual(script.count("function FindProxyForURL("), 1)
            self.assertEqual(script, policy.render_pac(port))

    @unittest.skipUnless(shutil.which("node"), "optional JavaScript runtime unavailable")
    def test_pac_javascript(self):
        proxy = "PROXY 127.0.0.1:10809"
        fallback = proxy + "; DIRECT"
        cases = {"api.openai.com": proxy, "login.auth0.com": proxy, "chatgpt.com.": proxy,
                 "chatgpt.com.example": fallback, "store.steampowered.com": fallback,
                 "files.steam.nsclouds.cn": "DIRECT", "example.cn": fallback,
                 "downloadcommon.limbuscompanycdn.org": "DIRECT", "baidu.com": "DIRECT",
                 "[::1]": "DIRECT", "192.168.1.1": "DIRECT", "8.8.8.8": fallback}
        script = policy.render_pac(10809) + (
            "console.log(JSON.stringify(" + json.dumps(list(cases)) +
            ".map(h => FindProxyForURL('https://' + h, h))));\n"
        )
        result = subprocess.run(["node", "-"], input=script, capture_output=True,
                                text=True, timeout=8, check=True)
        self.assertEqual(json.loads(result.stdout), list(cases.values()))


if __name__ == "__main__":
    unittest.main()
