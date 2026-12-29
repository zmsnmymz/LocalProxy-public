"""Recovery path independent of the desktop, Python packages and the Codex session."""
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

HOME = Path.home()
ROOT = HOME / ".local/state/localproxy-guard"
SOURCE = HOME / ".config/localproxy-source"
FILE = SOURCE / "config.yaml"
BIN = SOURCE / "mihomo"
UNIT = "localproxy-source.service"
TIMER = "localproxy-guard.timer"
PORT = 10809
BACKUP = ROOT / "previous.json"
META = ROOT / "state.json"
CHAT = ("chatgpt.com", "/robots.txt", 200)
API = ("api.openai.com", "/v1/models", 401)
WEB = ("github.com", "/robots.txt", 200)


class Failure(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Failure(reason)


def ctl(*args, timeout=10):
    return subprocess.run(["/usr/bin/systemctl", "--user", *args], check=True, timeout=timeout,
                          capture_output=True, text=True).stdout.strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path):
    st = path.lstat()
    require(st.st_uid == os.getuid() and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077,
            "配置权限或文件类型变化，未覆盖。")
    return path.read_bytes()


def atomic(path, data, expected=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        if expected is not None:
            require(digest(private(path)) == expected, "检测到另一处配置更新，未覆盖。")
        os.replace(name, path)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        name.unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    ROOT.mkdir(exist_ok=True, parents=True, mode=0o700)
    st = ROOT.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077,
            "回滚目录权限异常。")
    with (ROOT / "lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def put(state, stage):
    state["stage"] = stage
    atomic(META, json.dumps(state, sort_keys=True).encode())


def read():
    return json.loads(private(META))


def owner(pid=None):
    if pid is None:
        pid = int(ctl("show", UNIT, "-p", "MainPID", "--value", timeout=3) or "0")
    if pid <= 1:
        return 0
    proc = Path(f"/proc/{pid}")
    try:
        cmd = (proc / "cmdline").read_bytes().split(b"\0")
        require((proc / "exe").samefile(BIN) and cmd[1:5] == [b"-d", os.fsencode(SOURCE), b"-f", os.fsencode(FILE)],
                "服务启动路径变化，拒绝发送信号。")
    except FileNotFoundError:
        return 0
    return pid


def reload_core():
    pid = owner()
    require(pid > 1, "目标服务未运行。")
    fd = os.pidfd_open(pid)
    try:
        require(owner() == pid, "进程发生变化。")
        signal.pidfd_send_signal(fd, signal.SIGHUP)
    finally:
        os.close(fd)
    return pid


def listener_owner(pid):
    """Return owned, closed or foreign. A SOCKS greeting alone is not identity."""
    wanted = set()
    for table in ("tcp", "tcp6"):
        try:
            stream = Path("/proc/net", table).open()
        except FileNotFoundError:
            if table == "tcp6":
                continue
            raise
        with stream:
            for line in stream:
                fields = line.split()
                if len(fields) < 10 or fields[3] != "0A":
                    continue
                host, port = fields[1].split(":")
                if port != f"{PORT:04X}":
                    continue
                if host in ("00000000", "0" * 32, "0000000000000000FFFF00000100007F"):
                    # The original service binds IPv4 loopback only.
                    return "foreign"
                if host == "0100007F":
                    wanted.add("socket:[" + fields[9] + "]")
    if not wanted:
        return "closed"
    if pid > 1:
        for entry in Path(f"/proc/{pid}/fd").iterdir():
            try:
                wanted.discard(os.readlink(entry))
            except FileNotFoundError:
                continue
            if not wanted:
                return "owned"
    return "foreign"


def service():
    """Return systemd state, verified main PID and socket ownership."""
    properties = ctl("show", UNIT, "-p", "ActiveState,MainPID", timeout=3)
    fields = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line)
    state = fields["ActiveState"]
    try:
        pid = owner(int(fields["MainPID"]))
    except Failure:
        return "foreign", 0, False
    endpoint = listener_owner(pid)
    if endpoint == "foreign":
        return "foreign", 0, False
    if state == "active" and not pid:
        return "unknown", 0, False
    return state, pid, endpoint == "owned"


def listening():
    state, _, bound = service()
    return state == "active" and bound and _socks()


def _socks():
    try:
        with socket.create_connection(("127.0.0.1", PORT), timeout=1) as s:
            s.sendall(b"\x05\x01\x00")
            return s.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
    except OSError:
        return False


def direct(port):
    # Only the new rules send a literal loopback destination to the local listener.
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(1.5)
        addr = f"127.0.0.1:{server.getsockname()[1]}"
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
                if b" 200 " not in s.recv(1024):
                    return False
                token = os.urandom(12)
                s.sendall(token)
                with server.accept()[0] as local:
                    local.settimeout(1)
                    return local.recv(12, socket.MSG_WAITALL) == token
        except OSError:
            return False


def https(port, target):
    host, path, expected = target
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=ssl.create_default_context())
    try:
        conn.set_tunnel(host, 443)
        conn.request("GET", path, headers={"Connection": "close"})
        return conn.getresponse().status == expected
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def verify(port):
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(lambda t: https(port, t), (CHAT, API, WEB)))
    print("HTTPS", port, "ChatGPT / OpenAI / GitHub", results, flush=True)
    return all(results)


def healthy(state=None):
    """None pauses automatic recovery for a stopped or changing unit."""
    for i in range(3):
        if i:
            time.sleep(6)
        active, _, bound = service()
        require(active != "foreign", "10809 归属变化，已暂停自动操作。")
        if active not in ("active", "failed"):
            return None
        chat = api = False
        if active == "active" and bound and _socks():
            # GET the headers only. Both targets must be tested even if the
            # first succeeds. A partial outage is diagnostic, not a rollback.
            with ThreadPoolExecutor(2) as pool:
                chat, api = pool.map(lambda t: https(PORT, t), (CHAT, API))
        if chat or api:
            if state is not None and (state.get("chat"), state.get("api")) != (chat, api):
                state.update(chat=chat, api=api)
                put(state, "active")
                if not (chat and api):
                    print("AI 局部故障", "OpenAI API" if chat else "ChatGPT", flush=True)
            return True
    return False


def restore(state):
    # An interrupted upgrade rolls back just one revision. The initial
    # backup stays intact and remains the target of future offline recovery.
    upgrading = state.get("stage") == "upgrading"
    target = state["candidate"] if upgrading else state["original"]
    source = state["upgrade"] if upgrading else state["candidate"]
    old = private(ROOT / "pre-upgrade.json" if upgrading else BACKUP)
    require(digest(old) == target, "本地备份校验失败，未覆盖。")
    current = digest(private(FILE))
    if current not in (target, source):
        put(state, "superseded")
        raise Failure("发现其他配置改动，未覆盖。")
    if not upgrading:
        put(state, "restoring")
    if current != target:
        atomic(FILE, old, source)

    def finish(message):
        state.pop("upgrade", None)
        put(state, "active" if upgrading else "restored")
        label = "上次验收的分流配置" if upgrading else "切换前的配置"
        print(f"{PORT} 已恢复{label}，{message}。", flush=True)

    # Restart only on recovery, to discard any stale in-memory routes. No
    # dependence on the broken candidate being responsive to a reload.
    require(digest(private(FILE)) == target, "还原复核失败。")
    active, _, _ = service()
    if active in ("inactive", "deactivating"):
        finish("保留停服状态")
        return
    require(active in ("active", "failed"), "已还原文件，服务或端口归属未确认，未重启。")
    require(digest(private(FILE)) == target, "配置再次变化，未重启。")
    if active == "failed":
        # Only recover a failed unit. Never start an intentionally inactive one.
        require(service()[0] == "failed", "服务状态变化，暂缓恢复。")
        ctl("reset-failed", UNIT)
        ctl("start", UNIT, timeout=20)
    else:
        # A concurrent systemctl stop must win over automatic recovery.
        ctl("try-restart", UNIT, timeout=20)
    for _ in range(30):
        time.sleep(.2)
        if listening():
            require(digest(private(FILE)) == target, "配置再次变化，未确认恢复。")
            finish("原代理已重新监听")
            return
    raise Failure("已恢复原文件，等待下一轮确认服务。")


def tick(state):
    stage = state["stage"]
    if stage in ("restored", "prepared", "superseded"):
        return
    if stage in ("pending", "restoring", "upgrading"):
        print("切换未确认或恢复未完成，执行回滚。", flush=True)
        return restore(state)
    require(stage == "active", "保护状态异常。")
    if digest(private(FILE)) != state["candidate"]:
        put(state, "superseded")
        raise Failure("配置由其他操作更新，停止管理，未覆盖。")
    if healthy(state) is False:
        if service()[0] not in ("active", "failed"):
            return
        require(digest(private(FILE)) == state["candidate"], "配置再次变化，已停止自动操作。")
        state.update(chat=False, api=False)
        print("连续三轮 AI 连通性失败，自动恢复。", flush=True)
        restore(state)


def activate(state, candidate):
    require(state["stage"] == "prepared" and digest(candidate) == state["candidate"],
            "待切换记录不匹配。")
    require(digest(private(BACKUP)) == state["original"], "备份校验失败。")
    require(ctl("is-active", TIMER) == "active" and ctl("is-enabled", TIMER) == "enabled",
            "回滚定时器未就绪。")
    require(owner() and listening() and verify(PORT), "原代理未通过切换前检查。")
    put(state, "pending")
    try:
        atomic(FILE, candidate, state["original"])
        pid = reload_core()
        time.sleep(.8)
        require(owner() == pid and listening() and direct(PORT), "未确认分流热加载。")
        require(verify(PORT), "新分流连通性未达标。")
        time.sleep(2)
        require(listening() and verify(PORT) and digest(private(FILE)) == state["candidate"] and owner() == pid,
                "第二轮切换验收失败。")
        state.update(chat=True, api=True)
        put(state, "active")
        print(f"{PORT} 已热加载，主进程 {pid} 未重启。", flush=True)
    except BaseException:
        restore(state)
        raise


def snapshot():
    """No external probes, writes or locking. Health is the last saved test."""
    result = dict(state="unknown", ready=False, guarded=False, stage="unknown",
                  port=PORT, pid=0, healthy=None, chat=None, api=None)
    try:
        data = read()
        stage = data["stage"]
        current = digest(private(FILE))
        if stage in ("active", "prepared", "restored", "pending", "restoring", "upgrading"):
            expected = (data["candidate"],) if stage == "active" else (data["original"],)
            if stage in ("pending", "restoring"):
                expected = (data["original"], data["candidate"])
            elif stage == "upgrading":
                expected = (data["candidate"], data["upgrade"])
            result["stage"] = stage if current in expected else "superseded"
        elif stage == "superseded":
            result["stage"] = stage
        active, pid, bound = service()
        result.update(state=active, pid=pid, ready=active == "active" and bound and _socks())
        if result["stage"] == "active" and result["ready"]:
            chat, api = data.get("chat"), data.get("api")
            if type(chat) is bool and type(api) is bool:
                result.update(chat=chat, api=api, healthy=chat and api)
        if result["stage"] in ("active", "pending", "restoring", "upgrading") and active in ("active", "failed"):
            result["guarded"] = ctl("is-active", TIMER, timeout=3) == "active"
    except (OSError, subprocess.SubprocessError, Failure, ValueError, KeyError, TypeError):
        pass
    return result


def status():
    info = snapshot()
    stage = info["stage"]
    if info["state"] == "foreign":
        return f"{PORT} 服务或端口归属变化，未接管"
    if info["state"] == "unknown":
        return f"{PORT} 状态未知"
    if stage == "active":
        if info["state"] in ("inactive", "deactivating"):
            return f"{PORT} 原代理已停止，自动保护暂停"
        protection = "自动回滚保护已启用" if info["guarded"] else "自动保护未运行"
        fault = ""
        if info["healthy"] is False:
            fault = "，上次探测异常 " + ("OpenAI API" if info["chat"] else "ChatGPT")
        return f"{PORT} 分流{'已启用' if info['ready'] else '未就绪'}，{protection}{fault}"
    if stage == "restored":
        return f"{PORT} 已回滚到原配置，" + ("代理已就绪" if info["ready"] else "代理未就绪")
    if stage in ("pending", "restoring", "prepared", "upgrading"):
        return f"{PORT} 操作正在准备或执行"
    if stage == "unknown":
        return f"{PORT} 状态未知"
    return f"{PORT} 配置已变化，本次保护未接管"


def main(action):
    if action == "status":
        print(status())
        return
    with locked():
        state = read()
        if action == "tick":
            tick(state)
        elif action == "rollback":
            if state["stage"] in ("active", "pending", "restoring", "upgrading"):
                restore(state)
            elif state["stage"] == "restored":
                print(status())
            else:
                raise Failure("未发现可回滚的切换。")
        elif action == "activate":
            activate(state, private(ROOT / "candidate.json"))
        else:
            raise Failure("未知操作。")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main(sys.argv[1])
    except Failure as error:
        print(error, file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print("分流管理失败", type(error).__name__, file=sys.stderr)
        sys.exit(1)
