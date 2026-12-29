"""Linux adapter for the local LocalProxy profile. No writes to the source."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time

from lp_policy import build_rules

HOME = Path.home()
SOURCE = HOME / ".config/localproxy-source"
BIN = SOURCE / "mihomo"
BASE_PORT, PORT = 10809, 17890
ADDRESS = f"127.0.0.1:{PORT}"
UNIT = "localproxy-linux.service"
DESCRIPTION = "LocalProxy Linux isolated desktop"
RUNTIME = Path(f"/run/user/{os.getuid()}/localproxy-linux")
ENTRY = Path(__file__).resolve().with_name("localproxy.py")


class Failure(Exception):
    """Short message safe for terminal, dialog and journal."""


def _private(path, directory=False):
    s = path.lstat()
    valid = stat.S_ISDIR if directory else stat.S_ISREG
    if not valid(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise Failure("配置或内核的属主、权限或类型异常，未继续。")


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError
    return obj


def load_source():
    path = SOURCE / "config.yaml"
    try:
        _private(SOURCE, True)
        _private(path)
        _private(BIN)
        if not os.access(BIN, os.X_OK) or path.stat().st_size > 512 * 1024:
            raise Failure("请检查内核执行权限及配置大小。")
        return json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except OSError:
        raise Failure("未找到可用的本机 localproxy-source 配置或 Mihomo 内核。") from None
    except (ValueError, RecursionError):
        raise Failure("本机配置须为 LocalProxy 使用的 JSON 格式。") from None


# Import only native transports, never a controller, command, provider, TUN,
# application rule or linked group from a user's profile.
_FIELDS = {
    "hysteria2": {"password", "sni", "skip-cert-verify", "obfs", "obfs-password",
                  "initial-stream-receive-window", "max-stream-receive-window",
                  "initial-connection-receive-window", "max-connection-receive-window"},
    "vless": {"uuid", "network", "udp", "tls", "flow", "servername",
              "client-fingerprint", "reality-opts"},
}


def make_config(profile, port=PORT):
    if (not isinstance(profile, dict) or profile.get("mixed-port") != BASE_PORT
            or type(port) is not int or not 1024 <= port <= 65535 or port == BASE_PORT):
        raise Failure("源端口或独立端口不符合要求。")
    nodes = profile.get("proxies")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 32:
        raise Failure("没有可用的本机节点，或节点数超过上限。")
    transports, hy2, backup, bulk = [], [], [], []
    for i, node in enumerate(nodes):
        kind = node.get("type") if isinstance(node, dict) else None
        if (not isinstance(kind, str) or kind not in _FIELDS
                or node.keys() - _FIELDS[kind] - {"type", "name", "server", "port"}):
            raise Failure("节点含不支持的类型或设置，已停止导入。")
        try:
            address = ipaddress.ip_address(str(node["server"]))
            if (not address.is_global or address.is_multicast or address.is_unspecified
                    or type(node["port"]) is not int or not 1 <= node["port"] <= 65535):
                raise ValueError
            credential = node["password" if kind == "hysteria2" else "uuid"]
            if not isinstance(credential, str) or not credential:
                raise ValueError
            if kind == "vless" and node.get("tls") is not True:
                raise ValueError
        except (KeyError, ValueError):
            raise Failure("本机节点地址、端口、认证或 TLS 设置不受支持。") from None
        name = f"link-{i+1}"
        transports.append({**node, "name": name})
        if kind == "hysteria2":
            hy2.append(name)
            if address.version == 6:
                bulk.append(name)
        else:
            backup.append(name)
    if not hy2:
        raise Failure("当前配置需要至少一条 Hysteria2 线路。")

    def group(name, members, interval, kind="fallback"):
        return {"name": name, "type": kind, "proxies": members, "lazy": True,
                "url": "https://chatgpt.com/robots.txt", "expected-status": 200,
                "interval": interval, "timeout": 4000, "max-failed-times": 2}

    # All groups share the same native transports. No duplicated credentials
    # or direct fallback. Keep checks lazy and less frequent than the source.
    groups = [
        dict(group("LP-AUTO", hy2, 90, "url-test"), tolerance=90),
        group("LP-AI", ["LP-AUTO", *backup], 90),
        group("LP-WEB", hy2 + backup, 180),
        group("LP-DOWNLOAD", bulk + [n for n in hy2 if n not in bulk] + backup, 240),
    ]
    return {"allow-lan": False, "bind-address": "127.0.0.1", "mixed-port": port,
            "mode": "rule", "log-level": "silent", "ipv6": any(":" in n["server"] for n in transports),
            "tun": {"enable": False}, "dns": {"enable": False},
            "find-process-mode": "off", "unified-delay": True, "tcp-concurrent": True,
            "profile": {"store-selected": False, "store-fake-ip": False},
            "proxies": transports, "proxy-groups": groups, "rules": build_rules()}


def core_env():
    return {"HOME": str(HOME), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
            "GOMAXPROCS": "2", "GOMEMLIMIT": "64MiB"}


@contextlib.contextmanager
def in_memory(config):
    # Mihomo supports -f /proc/self/fd/N. Neither argv nor disk carries keys.
    with os.fdopen(os.memfd_create("localproxy", os.MFD_CLOEXEC), "w+b") as handle:
        handle.write(json.dumps(config, allow_nan=False).encode())
        handle.seek(0)
        yield handle.fileno()


def core_cmd(folder, fd):
    return [str(BIN), "-d", str(folder), "-f", f"/proc/self/fd/{fd}"]


def validate(config):
    with tempfile.TemporaryDirectory(prefix="lp-check-") as folder, in_memory(config) as fd:
        result = subprocess.run([*core_cmd(folder, fd), "-t"], pass_fds=(fd,), timeout=12,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=core_env())
        if result.returncode:
            raise Failure("Mihomo 离线校验失败，未启动。")


def isolated_config(profile, game_port=None):
    from lp_process import apply_process
    config = apply_process(make_config(profile), game_port=game_port)
    if game_port is not None:
        # Explicit opt-in, no system-wide redirection. Only otherwise
        # unmatched TCP at the separate listener is passed to the relay.
        config["rules"].insert(-1, "NETWORK,TCP,LP-GAME")
    return config


def serve_core(game_port=None):
    if os.getenv("RUNTIME_DIRECTORY") != str(RUNTIME):
        raise Failure("请用 start 启动独立服务。")
    _private(RUNTIME, True)
    if not os.statvfs(SOURCE).f_flag & os.ST_RDONLY:
        raise Failure("未能确认原配置目录只读，已拒绝启动。")
    config = isolated_config(load_source(), game_port)
    validate(config)
    with in_memory(config) as fd:
        os.set_inheritable(fd, True)
        os.execve(BIN, core_cmd(RUNTIME, fd), core_env())


def _properties():
    result = subprocess.run(["systemctl", "--user", "show", UNIT,
                             "-p", "ActiveState,LoadState,Transient,Description,MainPID,MemoryCurrent"],
                            timeout=4, capture_output=True, text=True)
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if "LoadState" not in fields:
        raise Failure("无法连接当前用户的 systemd。")
    return fields


def _owns_listener(pid, port=PORT):
    if pid <= 0:
        return False
    try:
        if not Path(f"/proc/{pid}/exe").samefile(BIN):
            return False
        inodes = set()
        for entry in Path(f"/proc/{pid}/fd").iterdir():
            try:
                target = os.readlink(entry)
            except FileNotFoundError:
                continue
            if target.startswith("socket:["):
                inodes.add(target[8:-1])
        with open("/proc/net/tcp") as stream:
            for row in stream:
                c = row.split()
                if (len(c) >= 10 and c[1] == f"0100007F:{port:04X}"
                        and c[3] == "0A" and c[9] in inodes):
                    return True
    except OSError:
        pass
    return False


def _service():
    # Recovery and stop must work even when the on-disk policy is damaged.
    props = _properties()
    tag = props.get("Description", "")
    owned = props.get("Transient") == "yes" and re.fullmatch(
        re.escape(DESCRIPTION) + r" [0-9a-f]{16}", tag) is not None
    state = props.get("ActiveState") if owned else (
        "inactive" if props["LoadState"] == "not-found" else "foreign")
    ready = state == "active" and _owns_listener(int(props.get("MainPID", 0)))
    mem = props.get("MemoryCurrent", "")
    return {"state": state, "ready": ready, "endpoint": ADDRESS,
            "memory_mib": round(int(mem) / 1048576, 1) if owned and mem.isdecimal() else None,
            "tag": tag if owned else None}


def status():
    info = _service()
    info.pop("tag")
    try:
        from lp_process import apply_process
        info["rules"] = len(apply_process({"rules": build_rules()})["rules"])
    except (OSError, ValueError, TypeError):
        info["rules"] = None
    return info


def require_ready():
    if not _service()["ready"]:
        raise Failure("独立入口尚未就绪，请先启动并检查状态。")


def stop(tag=None):
    current = _service()
    if tag and current["tag"] != tag:
        return
    state = current["state"]
    if state == "foreign":
        raise Failure("同名服务不属于本程序，已拒绝停止。")
    if state != "inactive":
        subprocess.run(["systemctl", "--user", "stop", UNIT], timeout=15,
                       capture_output=True, check=True)
    if _service()["state"] not in ("inactive", "failed"):
        raise Failure("未能确认独立服务已停止。")


def start(game_port=None):
    current = _service()
    if current["ready"]:
        if game_port is not None:
            raise Failure("独立代理已在运行，未修改中继。请先停止独立代理。")
        return
    if current["state"] != "inactive" or RUNTIME.exists():
        raise Failure("同名服务或运行目录已存在，未接管。")
    with socket.socket() as sock:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", PORT))
            sock.listen(1)
        except OSError:
            raise Failure("独立端口已占用，未切换端口或停止其他进程。") from None
    isolated_config(load_source(), game_port)
    if game_port is not None:
        try:
            with socket.create_connection(("127.0.0.1", game_port), timeout=2) as relay:
                relay.sendall(bytes((5, 1, 0)))
                if relay.recv(2, socket.MSG_WAITALL) != bytes((5, 0)):
                    raise Failure("中继不支持无密码的 SOCKS5。")
        except OSError:
            raise Failure("本机游戏中继未通过握手，未启动。") from None
    props = ["RuntimeDirectory=localproxy-linux", "RuntimeDirectoryMode=0700",
             "ProtectSystem=strict", "PrivateTmp=yes", "ReadOnlyPaths=" + str(SOURCE),
             "UMask=0077", "NoNewPrivileges=yes", "LimitCORE=0", "Restart=on-failure",
             "RestartSec=3s", "StartLimitIntervalSec=60", "StartLimitBurst=3",
             "TimeoutStopSec=6s", "StandardOutput=null", "StandardError=null"]
    tag = DESCRIPTION + " " + secrets.token_hex(8)
    cmd = ["systemd-run", "--user", "--quiet", "--collect", "--service-type=exec",
           "--unit=" + UNIT, "--description=" + tag, *["--property=" + p for p in props],
           sys.executable, "-I", "-B", str(ENTRY), "_core"]
    if game_port is not None:
        cmd.append(str(game_port))
    try:
        subprocess.run(cmd, check=True, capture_output=True, timeout=10)
        for _ in range(40):
            current = _service()
            if current["tag"] == tag and current["ready"]:
                return
            time.sleep(.15)
        raise Failure("独立内核未按时监听，已请求停止。")
    except BaseException:
        stop(tag)
        raise
