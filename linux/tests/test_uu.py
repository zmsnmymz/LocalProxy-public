import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_uu as uu

NS = "net:[4321]"
OTHER = "net:[1234]"
EXTRA = "192.0.2.5"
INSIDE = "192.0.2.10"
TARGET = "198.51.100.5"


def proc_address(ip):
    import ipaddress
    data = ipaddress.ip_address(ip).packed
    return "".join(int.from_bytes(data[i:i+4], sys.byteorder).to_bytes(4, "big").hex()
                   for i in range(0, len(data), 4)) + ":01BB"


class UUTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.proc = self.root / "proc"
        self.service = self.proc / "5"
        self.net = self.service / "net"
        self.net.mkdir(parents=True)
        self.bus = self.root / "private"
        self.net.joinpath("dev").write_text("lo: 1\n UU: 10\n")
        self.net.joinpath("route").write_text("UU\t00000000\t00000000\t0003\n")
        for name in ("tcp", "udp", "tcp6", "udp6"):
            (self.net / name).touch()

    def task(self, pid, exe, comm, first=""):
        path = self.proc / str(pid)
        path.mkdir(exist_ok=True)
        (path / "comm").write_text(comm + "\n")
        (path / "exe").symlink_to("/mock/" + exe)
        (path / "cmdline").write_bytes(os.fsencode(first) + b"\0secret-argument\0")
        (path / "fd").mkdir()
        return path

    def test_session_requires_current_user_and_distinct_live_keeper(self):
        for path in (self.proc / "self/ns", self.proc / "42/ns"):
            path.mkdir(parents=True)
        (self.proc / "self/ns/net").symlink_to(OTHER)
        (self.proc / "42/ns/net").symlink_to(NS)
        (self.root / "netns").write_text(NS)
        (self.root / "keeper.pid").write_text("42")
        with patch.object(uu, "_installed", return_value=True), patch.object(uu, "PROC", self.proc), \
             patch.object(uu, "SESSION", self.root), patch.object(uu, "RUNTIME", self.root):
            self.assertEqual(uu._session(), NS)
            for bogus in ("../42", "self", "999", "42x"):
                (self.root / "keeper.pid").write_text(bogus)
                self.assertIsNone(uu._session())
            (self.root / "keeper.pid").write_text("42")
            (self.root / "netns").write_text(OTHER)
            self.assertIsNone(uu._session())
            (self.root / "netns").write_text(NS)
            (self.root / "netns").chmod(0o666)
            self.assertIsNone(uu._session())

    def test_launch_uses_private_bus_and_confirms_real_client(self):
        initial = self.snapshot([])
        done = self.snapshot([("client", self.proc, NS), ("web", self.proc, NS)])
        self.bus.mkdir(mode=0o700)
        with patch.object(uu, "BUS", self.bus), patch.object(uu, "_ready", return_value=(NS, initial)), \
             patch.object(uu, "_session", return_value=NS), patch.object(uu.time, "sleep"), \
             patch.object(uu, "status", side_effect=[initial, done]), patch.object(uu, "_bus",
                return_value=["/usr/bin/dbus-run-session", "--", "/usr/bin/flatpak", "run", "--user"]), \
             patch.object(uu.subprocess, "run") as launch:
            launch.return_value.returncode = 0
            self.assertIn("均已进入", uu.steam())
            argv = launch.call_args.args[0]
            self.assertLess(argv.index("--netns-only"), argv.index("/usr/bin/dbus-run-session"))
            self.assertEqual(argv[-1], uu.APP)
            self.assertNotIn("-shutdown", argv)
            self.assertFalse(launch.call_args.kwargs.get("shell"))

    def test_real_wine_thread_names_and_shared_interpreters(self):
        valid = self.task(11, "wine64-preloader", "GameThread", r"C:\Games\kards-Win64-Shipping.exe")
        self.assertEqual(uu._identity(valid), "game")
        self.assertIsNone(uu._identity(self.task(12, "wine64-preloader", "GameThread", "other.exe")))
        self.assertIsNone(uu._identity(self.task(13, "python", "aces", "aces.exe")))
        self.assertIsNone(uu._identity(self.task(14, "wine64-preloader", "kards.exe", "launcher.exe")))
        self.assertEqual(uu._identity(self.task(15, "steam", "steam")), "client")
        self.assertEqual(uu._identity(self.task(16, "wine-preloader", "uu.exe", "uu.exe")), "uu.exe")
        self.assertEqual(uu._identity(self.task(17, "aces", "aces")), "game")

    def test_socket_families_and_unconnected_udp(self):
        def row(ip, remote, state, inode):
            return f" 0: {proc_address(ip)} {proc_address(remote)} {state} 0 0 0 1000 0 {inode}\n"
        (self.net / "tcp").write_text(row(INSIDE, TARGET, "01", 1) + row(INSIDE, TARGET, "0A", 1)
                                       + row(INSIDE, TARGET, "01", 99) + row(EXTRA, "127.0.0.1", "01", 1))
        (self.net / "tcp6").write_text(row("::ffff:" + INSIDE, "::ffff:" + TARGET, "01", 2))
        (self.net / "udp").write_text(row(INSIDE, TARGET, "07", 1) + row(EXTRA, TARGET, "01", 1))
        (self.net / "udp6").write_text(row("2001:db8::1", "2001:db8::2", "01", 1))
        self.assertCountEqual(uu._connections(self.net, {"1": "game", "2": "web"}),
                              [("game", INSIDE, TARGET), ("game", EXTRA, TARGET),
                               ("web", INSIDE, TARGET), ("game", "2001:db8::1", "2001:db8::2")])

    @patch.object(uu.subprocess, "run")
    def test_require_source_and_current_route(self, run):
        addr = [{"ifname": "UU", "addr_info": [{"family": "inet", "local": INSIDE}]}]
        response = "\n".join(map(json.dumps, [addr, [{"dst": TARGET, "dev": "UU"}],
                                                    [{"dst": EXTRA, "dev": "eth0"}]]))
        run.return_value = subprocess.CompletedProcess([], 0, stdout=response)
        self.assertEqual(uu._classify([("game", INSIDE, TARGET), ("web", EXTRA, TARGET),
                                       ("game", INSIDE, EXTRA)]),
                         [("game", True, True), ("web", False, True), ("game", True, False)])
        self.assertNotIn(TARGET, str(run.call_args.args))
        self.assertEqual(run.call_args.kwargs["input"].count(TARGET), 1)
        run.return_value.stdout = response.replace(TARGET, EXTRA)
        with self.assertRaises(ValueError):
            uu._classify([("game", INSIDE, TARGET), ("game", INSIDE, EXTRA)])

    def snapshot(self, tasks, hits=(), ready=True, fail=False):
        if ready:
            tasks += [("uu.exe", self.proc / "1", NS), ("uu_service.exe", self.service, NS)]
        with patch.object(uu, "_installed", return_value=True), patch.object(uu, "_tasks", return_value=tasks), \
             patch.object(uu, "_session", return_value=NS), \
             patch.object(uu, "_observed", return_value=hits, side_effect=OSError() if fail else None):
            return uu.status()

    def test_mixed_steam_is_not_success(self):
        for tasks in ([("client", self.proc, NS), ("web", self.proc, OTHER)],
                      [("client", self.proc, OTHER), ("client", self.proc, NS)]):
            s = self.snapshot(tasks)
            with self.assertRaises(uu.Failure):
                uu._steam_state(s)
            self.assertIn("普通网络", uu.describe(s))
        self.assertEqual(uu._steam_state(self.snapshot([("client", self.proc, NS)])), "starting")
        self.assertEqual(uu._steam_state(self.snapshot([])), "stopped")

    def test_no_relaunch_or_termination(self):
        s = self.snapshot([("client", self.proc, NS), ("web", self.proc, NS)])
        with patch.object(uu, "_ready", return_value=(NS, s)), patch.object(uu.subprocess, "run") as cmd:
            self.assertIn("已在", uu.steam())
            cmd.assert_not_called()

    def test_no_claim_on_failed_inspection_or_missing_service(self):
        for x in (self.snapshot([("game", self.proc, NS)], fail=True),
                  self.snapshot([("game", self.proc, NS)], ready=False)):
            self.assertIsNone(x["game"]["confirmed"])
            self.assertNotIn("条连接经 UU", uu.describe(x))
        (self.net / "route").write_text("eth0\t00000000\n")
        self.assertFalse(self.snapshot([])["ready"])

    def test_counts_and_redaction(self):
        s = self.snapshot([("game", self.proc, NS)], [("game", True, True), ("game", False, True)])
        self.assertEqual(s["game"], dict(total=1, inside=1, confirmed=1, changed=1, connected=2))
        self.assertIn("正常重连", uu.describe(s))
        for fragment in [str(self.proc), NS, TARGET, "cmdline"]:
            self.assertNotIn(fragment, json.dumps(s) + uu.describe(s))

    def test_fail_closed_on_lost_session(self):
        with patch.object(uu, "_session", side_effect=[NS, OTHER]), \
             patch.object(uu, "status", return_value={"ready": True}), patch.object(uu.os, "execve") as launch:
            with self.assertRaises(uu.Failure):
                uu.run(["/bin/true"])
            launch.assert_not_called()
        with self.assertRaises(uu.Failure):
            uu.run(["flatpak", "run", uu.APP])
        inside = subprocess.run([sys.executable, "-IB", "-c", uu._ENTER, "changed", "/bin/true"],
                                capture_output=True)
        self.assertNotEqual(inside.returncode, 0)

    def test_own_bus_with_only_flatpak_portal(self):
        with patch.object(uu, "RUNTIME", self.root), patch.object(uu, "BUS", self.bus), \
             patch.object(uu.os, "access", return_value=True):
            command = uu._bus()
            self.assertEqual(command, uu._bus())
            self.assertEqual(command[0], "/usr/bin/dbus-run-session")
            conf = (self.bus / "bus.conf").read_text()
            self.assertNotIn("standard_session_servicedirs", conf)
            self.assertEqual(len(list((self.bus / "services").iterdir())), 1)
            self.assertEqual((self.bus / "bus.conf").stat().st_mode & 0o777, 0o600)
            (self.bus / "services/extra").touch()
            with self.assertRaises(uu.Failure):
                uu._bus()

    def test_symlink_and_public_runtime_rejected(self):
        with patch.object(uu, "RUNTIME", self.root), patch.object(uu, "BUS", self.bus), \
             patch.object(uu.os, "access", return_value=True):
            self.bus.symlink_to(self.proc, target_is_directory=True)
            with self.assertRaises(uu.Failure):
                uu._bus()
            self.root.chmod(0o755)
            with self.assertRaises(uu.Failure):
                uu._bus()

    def test_probe_requires_two_layers_and_counter_evidence(self):
        with patch.object(uu, "_ready", return_value=(NS, {})), patch.object(uu, "_session", return_value=NS), \
             patch.object(uu, "_bus", return_value=["flatpak"]), patch.object(uu.subprocess, "run") as cmd:
            for local, traffic in [(False, True), (True, False), (True, True)]:
                cmd.return_value.stdout = json.dumps([local, traffic, 200])
                self.assertEqual(uu.probe()["via_uu"], local and traffic)
                self.assertIn("--command=flatpak-spawn", cmd.call_args.args[0])
            cmd.return_value.stdout = b'["not true", true, "invalid"]'
            with self.assertRaises(uu.Failure):
                uu.probe()

    def test_proxy_variables_removed_for_namespace_only(self):
        with patch.dict(os.environ, {"http_proxy": "private", "ALL_PROXY": "private", "Other_Proxy": "private"}):
            self.assertFalse([k for k in uu._env() if k.lower().endswith("_proxy")])
            self.assertEqual(os.environ["http_proxy"], "private")
            self.assertIn("--netns-only", uu._enter(NS, ["game", "a b"]))
            self.assertEqual(uu._enter(NS, ["game", "a b"])[-1], "a b")


if __name__ == "__main__":
    unittest.main()
