"""On-demand, loopback-only process tests using a separate copy of the installed core."""
import contextlib
from pathlib import Path
import selectors
import shutil
import socket
import subprocess
import tempfile
import time

import lp_native as native
from lp_process import apply_process, apply_listeners
from lp_policy import build_rules

# All next hops, including DIRECT, are local HTTP stubs. No subscription or
# installed profile is read. Use real executable files, not argv[0] or symlinks.
_CASES = (
    ("aria2c", "http", "example.test", "LP-DOWNLOAD"),
    ("wget", "socks5h", "example.test", "LP-DOWNLOAD"),
    ("aces", "http", "example.test", "DIRECT"),
    ("aces.exe", "socks5h", "example.test", "DIRECT"),
    ("steam", "http", "example.test", "LP-WEB"),
    ("wine", "socks5h", "example.test", "LP-WEB"),
    ("aria2c", "http", "api.openai.com", "LP-AI"),
    ("aces", "socks5h", "store.steampowered.com", "LP-WEB"),
)


def _listener():
    server = socket.socket()
    try:
        server.bind(("127.0.0.1", 0))
        server.listen()
        return server
    except Exception:
        server.close()
        raise


@contextlib.contextmanager
def _child(command, **kwargs):
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=native.core_env(), **kwargs) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(1)
                except subprocess.TimeoutExpired:
                    proc.kill()


def _check(selector, port, folder, case):
    name, protocol, host, expected = case
    exe = Path(folder) / name
    if not exe.exists():
        shutil.copyfile("/usr/bin/curl", exe)
        exe.chmod(0o700)
    command = [str(exe), "-q", "--max-time", "4", "--noproxy", "", "--proxy",
               f"{protocol}://127.0.0.1:{port}", f"http://{host}/"]
    with _child(command) as client:
        ready = selector.select(3)
        if len(ready) != 1:
            raise native.Failure("未收到唯一的回环测试连接，无法判断进程分流。")
        key = ready[0][0]
        with key.fileobj.accept()[0] as upstream:
            upstream.settimeout(2)
            with upstream.makefile("rb") as fp:
                line = fp.readline(512).split()
                if line[:2] != [b"CONNECT", (host + ":80").encode("ascii")]:
                    raise native.Failure("测试目标不符，已停止。")
                for _ in range(32):
                    if fp.readline(4096) == b"\r\n":
                        break
                else:
                    raise native.Failure("测试请求头异常。")
                upstream.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if fp.readline(512).split()[:2] != [b"GET", b"/"]:
                    raise native.Failure("未收到预期的回环请求。")
                upstream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                if client.wait(3):
                    raise native.Failure("回环测试请求未完成。")
    return {"name": name, "via": protocol, "host": host, "expected": expected, "actual": key.data,
            "ok": key.data == expected}


def check():
    if not Path("/usr/bin/curl").is_file() or not native.BIN.is_file():
        raise native.Failure("进程自检需要本机 Mihomo 和 /usr/bin/curl。")
    native._private(native.SOURCE, True)
    native._private(native.BIN)
    with contextlib.ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        proxies = []
        for label in ("LP-AI", "LP-WEB", "LP-DOWNLOAD", "DIRECT"):
            server = stack.enter_context(_listener())
            selector.register(server, selectors.EVENT_READ, label)
            proxies.append({"name": "LP-LOCAL" if label == "DIRECT" else label,
                            "type": "http", "server": "127.0.0.1", "port": server.getsockname()[1]})
        with _listener() as free:
            port = free.getsockname()[1]
        config = apply_listeners(apply_process({"rules": build_rules()}))
        # Include the same precedence as 10809 but never open its extra listeners.
        config.pop("listeners")
        config.update({"mixed-port": port, "allow-lan": False, "bind-address": "127.0.0.1",
                       "mode": "rule", "log-level": "silent", "proxies": proxies,
                       "dns": {"enable": False},
                       "rules": [r.replace(",DIRECT", ",LP-LOCAL") for r in config["rules"]]})
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="lp-identity-"))
        fd = stack.enter_context(native.in_memory(config))
        core = stack.enter_context(_child(native.core_cmd(folder, fd), pass_fds=(fd,)))
        for _ in range(80):
            if core.poll() is not None:
                break
            if native._owns_listener(core.pid, port):
                return [_check(selector, port, folder, case) for case in _CASES]
            time.sleep(.03)
    raise native.Failure("测试内核未能独占临时回环端口。")


def describe(rows):
    passed = sum(r["ok"] for r in rows)
    result = [f"本机进程实测通过 {passed}/{len(rows)} 项。只使用临时回环端口。"]
    group = {"LP-AI": "智能助手", "LP-DOWNLOAD": "下载", "LP-WEB": "网页", "DIRECT": "直连"}
    for row in rows:
        protocol = "SOCKS5" if row["via"] == "socks5h" else "HTTP"
        host = "未分类域名" if row["host"] == "example.test" else row["host"]
        verdict = group[row["actual"]]
        if not row["ok"]:
            verdict += f'（预期{group[row["expected"]]}）'
        result.append(f'{row["name"]} · {protocol} · {host} → {verdict}')
    if passed != len(rows):
        result.append("识别不可靠时，可用 localproxy run --route auto -- 程序名 选择入口。")
    return "\n".join(result)
