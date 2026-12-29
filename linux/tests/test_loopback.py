"""Optional real Mihomo exercise. No live profile, credentials or remote sockets."""
import contextlib
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lp_native as core
from lp_policy import build_rules, explain


def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    return sock


@unittest.skipUnless(core.BIN.is_file(), "No local Mihomo")
class RealRuleTests(unittest.TestCase):
    def test_only_loopback_next_hops(self):
        with contextlib.ExitStack() as stack:
            selector = stack.enter_context(selectors.DefaultSelector())
            proxies = []
            # Each label points at a different local socket. Replace DIRECT as
            # well, so even a failed assertion cannot send a live request.
            for label in ("LP-AI", "LP-WEB", "LP-DOWNLOAD", "LP-LOCAL"):
                sock = stack.enter_context(listener())
                selector.register(sock, selectors.EVENT_READ, label)
                proxies.append({"name": label, "type": "http", "server": "127.0.0.1",
                                "port": sock.getsockname()[1]})
            rules = [line.replace(",DIRECT", ",LP-LOCAL") for line in build_rules()]
            with listener() as ephemeral:
                addr = ephemeral.getsockname()
            config = {"mixed-port": addr[1], "allow-lan": False, "bind-address": addr[0],
                      "mode": "rule", "proxies": proxies, "rules": rules, "log-level": "silent",
                      "dns": {"enable": False}, "find-process-mode": "off"}
            folder = stack.enter_context(tempfile.TemporaryDirectory())
            fd = stack.enter_context(core.in_memory(config))
            proc = stack.enter_context(subprocess.Popen(core.core_cmd(folder, fd), pass_fds=(fd,),
                                       env=core.core_env(), stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            stack.callback(proc.terminate)
            for _ in range(80):
                if proc.poll() is not None:
                    self.fail("Mihomo exited")
                try:
                    with socket.create_connection(addr, timeout=.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(.025)
            else:
                self.fail("No listener")
            for host in ("api.openai.com", "chatgpt.com", "notopenai.com", "store.steampowered.com",
                         "dl.steam.clngaa.com", "child.dl.steam.clngaa.com", "files.steam.nsclouds.cn",
                         "downloadcommon.limbuscompanycdn.org", "www.bilibili.com", "www.test.cn",
                         "example.test", "127.0.0.1", "printer", "10.200.3.4"):
                want = explain(host)["target"].replace("DIRECT", "LP-LOCAL")
                with self.subTest(host=host), socket.create_connection(addr, timeout=2) as client:
                    client.sendall(f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    ready = selector.select(2)
                    self.assertEqual(len(ready), 1)
                    incoming = ready[0][0]
                    with incoming.fileobj.accept()[0] as upstream:
                        upstream.settimeout(2)
                        data = upstream.recv(4096)
                        self.assertIn(b"CONNECT " + host.encode() + b":80", data)
                        upstream.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        self.assertIn(b"GET /", upstream.recv(4096))
                        upstream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        self.assertIn(b"204", client.recv(256))
                    self.assertEqual(incoming.data, want)
