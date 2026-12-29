"""On-demand UU integration for a local WE-Proton prefix and Steam Flatpak.

A parent in the correct network is insufficient. Flatpak's second-stage
sandbox is created by its portal. Keep that portal on a per-launch session
bus inside the same network. Never modify the desktop bus or system routes.
"""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import subprocess
import sys
import tempfile
import time

from lp_native import Failure
from lp_process import GAMES

BASE = Path.home() / ".local/share/uu-windows"
PREFIX = BASE / "prefix"
WRAPPER = BASE / "bin/shorin-proton-wrapper"
RUNTIME = Path("/run/user") / str(os.getuid())
BUS = RUNTIME / "localproxy-uu"
SESSION = RUNTIME / "shorin-proton-wrapper/sessions" / hashlib.sha256(
    os.fsencode(PREFIX)).hexdigest()[:16]
APP = "com.valvesoftware.Steam"
PROC = Path("/proc")
_STEAM = {"steam": "client", "steamwebhelper": "web"}
_UU = {"uu.exe", "uu_service.exe"}
_COMM = {*_STEAM, *_UU, *(name[:15] for name in GAMES)}
_WINE = {"wine-preloader", "wine64-preloader", "wine", "wine64"}
_LABELS = {"client": "Steam 客户端", "web": "Steam 网页进程", "game": "已知游戏"}


def _owned(path, *, directory=False, private=False):
    try:
        meta = path.lstat()
        return (meta.st_uid == os.getuid() and not meta.st_mode & (0o077 if private else 0o022)
                and (stat.S_ISDIR if directory else stat.S_ISREG)(meta.st_mode))
    except OSError:
        return False


def _installed():
    return (all(_owned(p, directory=True) for p in (BASE, BASE / "bin", PREFIX)) and
            _owned(WRAPPER) and os.access(WRAPPER, os.X_OK))


def _session():
    if not _installed() or not _owned(RUNTIME, directory=True, private=True):
        return None
    try:
        if not all(_owned(SESSION / f) for f in ("netns", "keeper.pid")):
            return None
        ns = (SESSION / "netns").read_text().strip()
        pid = (SESSION / "keeper.pid").read_text().strip()
        if (re.fullmatch(r"net:\[[0-9]+\]", ns) and re.fullmatch(r"[1-9][0-9]{0,9}", pid)
                and (PROC / pid).stat().st_uid == os.getuid()
                and os.readlink(PROC / pid / "ns/net") == ns != os.readlink(PROC / "self/ns/net")):
            return ns
    except (OSError, UnicodeError):
        pass
    return None


def _identity(task):
    comm = (task / "comm").read_text(errors="replace").strip().lower()
    exe = Path(os.readlink(task / "exe")).name.lower()
    if comm not in _COMM and exe not in _WINE:
        return None
    if comm in _STEAM and exe == comm:
        return _STEAM[comm]
    if exe in _WINE:
        # Read only the first field, never use arbitrary launcher arguments.
        with (task / "cmdline").open("rb") as stream:
            first, sep, _ = stream.read(4096).partition(b"\0")
        if not sep:
            return None
        exe = PureWindowsPath(os.fsdecode(first)).name.lower()
        if exe in _UU and comm == exe:
            return exe
    # UE can rename the main thread to GameThread after startup. Rely on
    # the executable, never on the shared thread name.
    return "game" if exe in GAMES else None


def _tasks():
    for task in PROC.iterdir():
        if not task.name.isdigit():
            continue
        try:
            if task.stat().st_uid == os.getuid() and (kind := _identity(task)):
                yield kind, task, os.readlink(task / "ns/net")
        except OSError:
            continue


def _wrapper(*args):
    return [str(WRAPPER), "-p", str(PREFIX), "--netns-only", *args]


def _env():
    # In a network namespace 127.0.0.1 is no longer the desktop proxy.
    return {**{k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")},
            "PATH": str(BASE / "bin") + ":/usr/local/bin:/usr/bin:/bin"}


def _address(value):
    raw = bytes.fromhex(value.partition(":")[0])
    if sys.byteorder == "little":
        raw = b"".join(raw[i:i+4][::-1] for i in range(0, len(raw), 4))
    ip = ipaddress.ip_address(raw)
    return getattr(ip, "ipv4_mapped", None) or ip


def _connections(net, owners):
    """Connected TCP and UDP sockets. Ignore listeners and unconnected UDP."""
    for proto in ("tcp", "udp", "tcp6", "udp6"):
        try:
            stream = (net / proto).open()
        except FileNotFoundError:
            if proto.endswith("6"):
                continue
            raise
        with stream:
            for line in stream:
                row = line.split()
                if len(row) < 10 or row[3] != "01" or row[9] not in owners:
                    continue
                local, remote = _address(row[1]), _address(row[2])
                if not (remote.is_unspecified or remote.is_loopback or remote.is_link_local or remote.is_multicast):
                    yield owners[row[9]], str(local), str(remote)


def _classify(rows):
    if not rows:
        return []
    destinations = list(dict.fromkeys(remote for _, _, remote in rows))
    if len(destinations) > 1024:
        raise ValueError
    # Pass the lookups on stdin and consume addresses locally. Return no peers.
    batch = "addr show dev UU\n" + "".join("route get " + ip + "\n" for ip in destinations)
    result = subprocess.run(_wrapper("/usr/bin/ip", "-j", "-batch", "-"), input=batch,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=5, check=True, env=_env())
    lines = result.stdout.splitlines()
    if len(lines) != len(destinations) + 1:
        raise ValueError
    addresses = {a["local"] for dev in json.loads(lines[0]) if dev.get("ifname") == "UU"
                 for a in dev["addr_info"] if a["family"] in ("inet", "inet6")}
    devices = {}
    for dest, line in zip(destinations, lines[1:]):
        route, = json.loads(line)
        if route.get("dst") != dest:
            raise ValueError
        devices[dest] = route["dev"]
    return [(kind, local in addresses, devices[remote] == "UU") for kind, local, remote in rows]


def _observed(net, tasks, ns):
    owners = {}
    for kind, task, network in tasks:
        if kind not in _LABELS or network != ns:
            continue
        try:
            for descriptor in (task / "fd").iterdir():
                try:
                    match = re.fullmatch(r"socket:\[([0-9]+)\]", os.readlink(descriptor))
                except FileNotFoundError:
                    continue
                if match:
                    owners.setdefault(match[1], kind)
        except FileNotFoundError:
            continue
    if not owners:
        return []
    return _classify(list(_connections(net, owners)))


def status(*, observe=True):
    ns = _session()
    tasks = list(_tasks())
    services = {k: p for k, p, n in tasks if ns and n == ns and k in _UU}
    state = {"installed": _installed(), "running": bool(services), "ready": False}
    hits = None
    if set(services) == _UU:
        net = services["uu_service.exe"] / "net"
        try:
            has_device = any(x.split(":")[0].strip() == "UU" for x in (net / "dev").read_text().splitlines())
            with (net / "route").open() as stream:
                state["ready"] = has_device and any(r.startswith("UU\t") for r in stream)
            if state["ready"] and observe:
                hits = _observed(net, tasks, ns)
                if _session() != ns:
                    state["ready"], hits = False, None
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, TypeError):
            pass
    for kind in _LABELS:
        nets = [n for k, _, n in tasks if k == kind]
        selected = [(bound, routed) for k, bound, routed in hits or () if k == kind]
        state[kind] = {
            "total": len(nets), "inside": nets.count(ns) if ns else 0,
            "connected": None if hits is None else len(selected),
            "confirmed": None if hits is None else selected.count((True, True)),
            "changed": None if hits is None else selected.count((False, True)),
        }
    return state


def describe(state):
    if not state["installed"]:
        title = "未找到可用的 UU 电脑版和 WE-Proton 启动器。"
    elif not state["ready"]:
        title = "尚未确认 UU 路由。请在 UU 电脑版里选择游戏并开启路由模式。"
    else:
        title = "UU 独立网络已就绪"
    lines = [title]
    for name, label in _LABELS.items():
        item = state[name]
        if not item["total"]:
            lines.append(label + "　未检测到")
            continue
        if not state["running"]:
            lines.append(f'{label}　检测到 {item["total"]} 个进程，UU 网络未确认')
            continue
        text = f'{label}　{item["inside"]}/{item["total"]} 个进程在 UU 网络'
        if item["confirmed"] is not None:
            text += (f'，{item["confirmed"]}/{item["connected"]} 条连接经 UU 网卡'
                     if item["connected"] else "，暂未发现外部连接")
        elif state["ready"]:
            text += "，连接归属暂不可查"
        lines.append(text)
    if state["ready"] and any(state[k]["total"] > state[k]["inside"] for k in ("client", "web")):
        lines.append("普通网络仍有 Steam 进程。请在 Steam 菜单中正常退出后，从 UU 入口启动。")
    elif state["game"]["changed"]:
        lines.append("已有游戏连接的源地址与当前 UU 路由不符。请在游戏正常重连后再检查。")
    elif state["ready"]:
        lines.append("只统计已连接的 TCP 和 UDP。空闲时可能为零，进入 UU 网络不代表所有目标都加速。")
    return "\n".join(lines)


def _write(path, value):
    """Use only the private runtime directory. Keep files stable across launches."""
    if path.exists() or path.is_symlink():
        if not _owned(path, private=True):
            raise Failure("UU 临时文件归属或权限异常。")
        if path.read_text() == value:
            return
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as f:
        f.write(value)
    os.replace(f.name, path)


def _bus():
    if not _owned(RUNTIME, directory=True, private=True):
        raise Failure("当前会话的运行目录不可用。")
    if not all(os.access(p, os.X_OK) for p in ("/usr/lib/flatpak-portal", "/usr/bin/dbus-run-session",
                                               "/usr/bin/flatpak", "/usr/bin/python3")):
        raise Failure("需要 Flatpak、flatpak-portal、dbus-run-session 和 Python 3。")
    services = BUS / "services"
    for path in (BUS, services):
        path.mkdir(mode=0o700, exist_ok=True)
        if not _owned(path, directory=True, private=True):
            raise Failure("UU 临时目录归属或权限异常。")
    service = services / "org.freedesktop.portal.Flatpak.service"
    if any(entry != service for entry in services.iterdir()):
        raise Failure("UU 专用会话里有未知服务，未启动。")
    _write(service, "[D-BUS Service]\nName=org.freedesktop.portal.Flatpak\nExec=/usr/lib/flatpak-portal\n")
    _write(BUS / "bus.conf", f"""<busconfig>
 <type>session</type>
 <listen>unix:dir={BUS}</listen>
 <auth>EXTERNAL</auth>
 <servicedir>{services}</servicedir>
 <policy context="default">
  <allow send_destination="*"/>
  <allow receive_sender="*"/>
  <allow own="*"/>
 </policy>
</busconfig>
""")
    return ["/usr/bin/dbus-run-session", "--config-file=" + str(BUS / "bus.conf"), "--",
            "/usr/bin/flatpak", "run", "--user"]


# Recheck immediately *inside* the namespace. If the session vanished, a
# wrapper falling back to normal networking must not start the target there.
_ENTER = r"""
import os, socket, sys
if (os.readlink("/proc/self/ns/net") != sys.argv[1] or
        "UU" not in dict(socket.if_nameindex()).values() or
        not any(line.startswith("UU\t") for line in open("/proc/self/net/route"))):
    sys.exit("UU 网络已变化，取消启动。")
for key in list(os.environ):
    if key.lower().endswith("_proxy"):
        del os.environ[key]
os.execvp(sys.argv[2], sys.argv[2:])
"""


def _ready():
    ns = _session()
    state = status(observe=False)
    if not ns or not state["ready"] or ns != _session():
        raise Failure("未确认 UU 独立网络。请先在 UU 电脑版里选好游戏并开启路由模式。")
    return ns, state


def _enter(ns, command):
    return _wrapper("/usr/bin/python3", "-I", "-B", "-c", _ENTER, ns, *command)


def run(command):
    if not command or Path(command[0]).name in ("steam", "steam-wrapper", "flatpak"):
        raise Failure("请直接指定游戏命令。Steam Flatpak 请使用 localproxy uu steam。")
    ns, _ = _ready()
    os.execve(WRAPPER, _enter(ns, command), _env())


# This code runs inside the second Flatpak sandbox. Do not include addresses,
# response headers, paths, cookies, account data, or error traces in results.
_TEST = r"""
import fcntl, json, os, socket, ssl, struct, sys
if os.readlink("/proc/self/ns/net") != sys.argv[1]:
    sys.exit(2)
host = "store.steampowered.com"
def counters():
    with open("/proc/self/net/dev") as stream:
        row = next(x for x in stream if x.strip().startswith("UU:")).split(":")[1].split()
    return int(row[0]), int(row[8])
with socket.socket() as sock:
    sock.settimeout(6)
    local = socket.inet_ntoa(fcntl.ioctl(sock, 0x8915, struct.pack("256s", b"UU"))[20:24])
    addr = socket.gethostbyname(host)
    before = counters()
    sock.connect((addr, 443))
    routed = sock.getsockname()[0] == local
    with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
        tls.sendall(("HEAD /robots.txt HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n").encode())
        with tls.makefile("rb") as fp:
            fields = fp.readline(512).split()
        if len(fields) < 2 or not fields[0].startswith(b"HTTP/"):
            sys.exit(3)
        traffic = all(a > b for a,b in zip(counters(), before))
        print(json.dumps([routed, traffic, int(fields[1])]))
"""


def probe():
    ns, _ = _ready()
    cmd = _enter(ns, [*_bus(), "--command=flatpak-spawn", APP, "python3",
                      "-I", "-B", "-c", _TEST, ns])
    try:
        res = subprocess.run(cmd, env=_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, check=True, timeout=22)
        routed, traffic, code = json.loads(res.stdout)
        if type(code) is not int or code not in range(100, 600) or _session() != ns:
            raise ValueError
        return {"http": code, "via_uu": routed is True and traffic is True}
    except (ValueError, TypeError, OSError, subprocess.SubprocessError):
        raise Failure("Steam 沙箱或 HTTPS 验证未完成。请检查 Flatpak 用户安装和 UU 路由模式。") from None


def _steam_state(state):
    if any(state[k]["total"] != state[k]["inside"] for k in ("client", "web")):
        raise Failure("普通网络里仍有 Steam 进程。请在 Steam 菜单中退出，等完全退出后再启动。")
    if state["client"]["total"] and state["web"]["total"]:
        return "running"
    if state["client"]["total"] or state["web"]["total"]:
        return "starting"
    return "stopped"


def steam():
    ns, state = _ready()
    current = _steam_state(state)
    if current == "running":
        return "Steam 已在 UU 网络里运行。"
    if current == "starting":
        return "Steam 正在启动或退出，请稍后检查。"
    command = _enter(ns, [*_bus(), APP])
    # Limit the unit to the game session. Nothing is enabled at login.
    directory = os.open(BUS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("已有 Steam 启动请求，请稍后检查。") from None
        check = status(observe=False)
        if not check["ready"] or _steam_state(check) != "stopped" or _session() != ns:
            raise Failure("Steam 或 UU 状态已变化，请重新检查。")
        result = subprocess.run(["/usr/bin/systemd-run", "--user", "--collect", "--quiet",
                                 "-p", "ExitType=cgroup", "--setenv=PATH=" + _env()["PATH"],
                                 "--working-directory=" + str(Path.home()), *command],
                                env=_env(), stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
        if result.returncode:
            raise Failure("未能启动 UU 版 Steam。请检查用户会话。")
        for _ in range(40):
            time.sleep(.5)
            check = status(observe=False)
            if _session() != ns or not check["ready"]:
                raise Failure("UU 会话已变化，无法确认 Steam 接管。")
            if _steam_state(check) == "running":
                return "Steam 客户端和网页进程均已进入 UU 网络。"
    finally:
        os.close(directory)
    raise Failure("启动请求已提交，尚未确认 Steam 网页进程。请稍后检查，勿重复启动。")
