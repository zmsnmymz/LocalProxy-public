"""Offline counterparts of tests/Specs/StaticPacTests.cs for the Python PAC."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

LINUX = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LINUX))
from lp_policy import explain, render_pac


def expected_choice(host, rules, client):
    if "." not in host:  # Bare goog is local, child.goog follows the WEB rule.
        return "D"
    for rule in rules:
        for domain in rule["domains"]:
            if host == domain or (not rule["exact"] and host.endswith("." + domain)):
                return rule[client]
    return "F"


@unittest.skipUnless(shutil.which("node"), "optional JavaScript runtime unavailable")
class PacMatrixTests(unittest.TestCase):
    def check_cases(self, client, cases, *, routed=False):
        port = 17890 if routed else 49191
        desktop = f"PROXY 127.0.0.1:{port}"
        proxy = f"PROXY 192.0.2.25:{port}" if client == "phone" else desktop
        verdict = {"D": "DIRECT", "P": proxy, "F": proxy + "; DIRECT"}
        pac = render_pac(port, routed=routed).replace(desktop, proxy)
        hosts = json.dumps([h for h, _ in cases])
        script = pac + f"""
const answers = {hosts}.map(h => FindProxyForURL("https://case.invalid/", h));
console.log(JSON.stringify(answers));
"""
        result = subprocess.run(["node", "-"], input=script, text=True, capture_output=True,
                                timeout=8, check=True)
        for (host, choice), actual in zip(cases, json.loads(result.stdout), strict=True):
            with self.subTest(client=client, host=host):
                self.assertEqual(actual, verdict[choice])

    def test_public_rules_and_exact_subdomains(self):
        path = LINUX.parent / "fixtures/policy.json"
        rules = json.loads(path.read_text(encoding="utf-8"))["rules"]
        domains = sorted({d for rule in rules for d in rule["domains"]})
        self.assertEqual(len(domains), 213)
        for client in ("desktop", "phone"):
            cases = [(h.upper() + ".", expected_choice(h, rules, client))
                     for d in domains for h in (d, "child." + d)]
            self.assertEqual(len(cases), 426)
            self.check_cases(client, cases)

    def test_routed_desktop_and_unchanged_phone(self):
        # host, desktop verdict, original phone verdict
        routes = [
            ("api.openai.com", "P", "P"), ("downloadcommon.limbuscompanycdn.org", "P", "D"),
            ("dl.steam.clngaa.com", "D", "F"), ("child.dl.steam.clngaa.com", "P", "F"),
            ("passport.jlc.com", "D", "D"), ("www.jlc-erp.com", "D", "D"),
            ("www.szlcsc.com", "D", "D"), ("pro.lceda.cn", "D", "D"),
            ("download1.sz-jlc.com", "D", "D"), ("fakejlc.com", "P", "F"),
            ("jlc.com.example", "P", "F"), ("www.jlcpcb.com", "P", "F"),
            ("auth.gaijinent.com", "D", "F"), ("unknown.example", "P", "F"),
            ("unknown.cn", "D", "F"), ("8.8.8.8", "P", "F"), ("[2001:db8::1]", "P", "F"),
            ("[::1]", "D", "D"), ("printer", "D", "D"), ("pc.lan", "D", "D"),
            ("app.localhost", "D", "F"), ("router.home.arpa", "D", "F"),
        ]
        for host, desktop, _ in routes:
            self.assertEqual(explain(host)["target"] == "DIRECT", desktop == "D", host)
        self.check_cases("desktop", [(h, d) for h, d, _ in routes], routed=True)
        self.check_cases("phone", [(h, p) for h, _, p in routes], routed=True)

    def test_host_syntax_never_uses_an_external_deny_proxy(self):
        # Mirror the three input groups and the full 172.16/12 boundary sweep.
        groups = {
            "P": ["", " ", "172.16.00.1", "167772161", "127.1", "0x7f.1", "127.0.0.256",
                  "[::1", "[::1]:0", "[]", "[2001:::3]", "::ffff:10.0.0.01", "::1%1",
                  "name..test", "-asset.test", "a_b", "openai.com..", "api.openai.com:65536",
                  "[localhost]", "127.0.0.1:00000"],
            "F": ["10.foo.test", "127.fake.test", "192.168.lan.invalid", "172.16.1.1.example",
                  "172.15.1.2", "172.32.1.2", "openai.com.invalid", "badopenai.com",
                  "[2001:db8::10]", "::ffff:c000:201"],
            "D": ["[::1]", "[fc00::1]", "[fdff::1]", "[fe80::1]:443", "[::ffff:192.168.1.9]",
                  "::ffff:7f00:1", "printer", "printer.local.", "printer.lan", "10.2.3.4",
                  "127.0.0.2", "169.254.1.1", "192.168.255.254"]
                 + [f"172.{i}.0.1" for i in range(16, 32)],
        }
        cases = [(host, key) for key, hosts in groups.items() for host in hosts]
        self.assertEqual(len(cases), 59)
        self.check_cases("desktop", cases)


if __name__ == "__main__":
    unittest.main()
