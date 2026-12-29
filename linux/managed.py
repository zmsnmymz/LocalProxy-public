"""Test and upgrade an already guarded Linux profile, without exposing credentials."""
import argparse
import errno
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lp_control as control
import lp_native as native
import lp_process
from lp_policy import build_rules
from lp_control import guard, Failure
from upgrade import upgrade

EXTRA = (lp_process.DOWNLOAD_PORT, lp_process.GAME_PORT)


def candidate(path, dual=False):
    current = native.load_source()
    if dual:
        if (current.get("external-controller-unix") != str(control.SOCK)
                or current.get("ipv6") is not False or not native.make_config(current)["ipv6"]
                or [x["port"] for x in current.get("listeners", [])] != list(EXTRA)):
            raise Failure("当前配置不符合双栈修复条件。")
        return {**current, "ipv6": True, "external-controller-unix": str(path)}
    if (current.get("mixed-port") != native.BASE_PORT or current.get("rules") != build_rules()
            or current.get("mode") != "rule" or current.get("allow-lan") is not False
            or current.get("bind-address") != "127.0.0.1" or current.get("external-controller")
            or current.get("external-controller-unix") or current.get("external-controller-tls")):
        raise Failure("仅支持已验收的单入口分流配置，未修改。")
    current["ipv6"] = native.make_config(current)["ipv6"]  # validate original transports
    full = lp_process.apply_listeners(lp_process.apply_process(current))
    return control.selectors(full, path)


def matches(table, configured):
    if len(table) != len(configured):
        return False
    types = {"DOMAIN-SUFFIX":"DomainSuffix", "DOMAIN":"Domain", "DOMAIN-REGEX":"DomainRegex",
             "IP-CIDR":"IPCIDR", "IP-CIDR6":"IPCIDR", "IN-NAME":"InName",
             "PROCESS-NAME":"ProcessName", "MATCH":"Match"}
    for entry, line in zip(table, configured):
        cols = line.split(",")
        target = cols[1] if cols[0] == "MATCH" else cols[2]
        value = "" if cols[0] == "MATCH" else cols[1]
        if (entry.get("type"), entry.get("payload"), entry.get("proxy")) != (types[cols[0]], value, target):
            return False
    return True


def inspect(pid, port, path, profile):
    for p in (port, *(x["port"] for x in profile["listeners"])):
        if not native._owns_listener(pid, p):
            return False
    def query(route):
        return control.request(pid, route, path=path)
    cfg = query("/configs")
    if (cfg.get("mixed-port") != port or cfg.get("allow-lan") or cfg.get("mode") != "rule"
            or cfg.get("find-process-mode") != "strict" or cfg["ipv6"] != profile["ipv6"]):
        return False
    table = query("/rules")["rules"]
    if not matches(table, profile["rules"]):
        return False
    groups = query("/proxies")["proxies"]
    if any(groups[group].get("type") != "Selector" or
           groups[group].get("now") != group + "-DEFAULT" for group in control.GROUPS):
        return False
    for p in (port, *(x["port"] for x in profile["listeners"])):
        if not guard.direct(p):
            return False
    return True


def available(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            sock.listen(1)
        except OSError:
            raise Failure(f"本机端口 {port} 已被占用，未接管。") from None


def trial(dual=False, *, restored=None):
    ports = (17991, 17992) if dual or restored is not None else EXTRA
    for port in (native.PORT, *ports):
        available(port)
    with tempfile.TemporaryDirectory(prefix="lp-trial-") as directory:
        path = Path(directory) / "control.sock"
        source = candidate(path, dual) if restored is None else restored
        profile = {**source, "mixed-port": native.PORT, "external-controller-unix": str(path),
                   "listeners": [{**listener, "port": port}
                                 for listener, port in zip(source["listeners"], ports, strict=True)]}
        native.validate(profile)
        with native.in_memory(profile) as fd, subprocess.Popen(
                native.core_cmd(directory, fd), pass_fds=(fd,), env=native.core_env(),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(40):
                    if proc.poll() is not None or (path.is_socket() and native._owns_listener(proc.pid)):
                        break
                    time.sleep(.1)
                if proc.poll() is not None or not inspect(proc.pid, native.PORT, path, profile):
                    raise Failure("隔离实例验收失败。")
                if not guard.verify(native.PORT):
                    raise Failure("隔离实例未通过联网验证。")
                # Exercise a real selector only on the temporary core.
                def call(route, data=None):
                    return control.request(proc.pid, route, data, path=path)
                top = control.topology(profile, call("/proxies")["proxies"])
                choice = profile["proxies"][0]["name"]
                route = "/proxies/LP-WEB"
                for value in (choice, "LP-WEB-DEFAULT"):
                    call(route, {"name": value})
                    if call(route)["now"] != value:
                        raise Failure("选线返回值与实际结果不一致。")
                print("Trial OK", len(profile["rules"]), "rules,", len(top["nodes"]), "nodes")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()


def require_guard():
    deployed = Path.home() / ".local/share/localproxy-linux/guard/guard.py"
    expected = Path(guard.__file__).read_bytes()
    if guard.private(deployed) != expected:
        raise Failure("定时器保护脚本与升级程序不一致，未切换。")
    actual = guard.ctl("show", "localproxy-guard.service", "-p", "ExecStart", "--value")
    if str(deployed) + " tick" not in actual:
        raise Failure("定时器使用的脚本不符合预期，未切换。")


def rebuild(state):
    """Derive the exact last approved profile without retaining another secret copy."""
    from prepare import convert
    guard.require(state["stage"] == "restored", "只允许重新启用已回滚的分流。")
    current = guard.private(guard.FILE)
    guard.require(current == guard.private(guard.BACKUP) and guard.digest(current) == state["original"],
                  "回滚基线与当前配置不一致，未覆盖。")
    source = native.load_source()
    guard.require(source == json.loads(current), "读取期间配置已变化。")
    routed = convert(source)
    routed["ipv6"] = native.make_config(source)["ipv6"]
    profile = control.selectors(lp_process.apply_listeners(lp_process.apply_process(routed)),
                                control.SOCK)
    blob = (json.dumps(profile, ensure_ascii=False, indent=2) + "\n").encode()
    guard.require(guard.digest(blob) == state["candidate"], "与上次验收的分流配置不一致，未切换。")
    return profile, blob


def clear_stale_socket():
    # A stopped controller can leave an unbound pathname. Never remove a
    # file, symlink, live listener, another user's socket or a changed inode.
    path = control.SOCK
    native._private(path.parent, True)
    try:
        old = path.lstat()
    except FileNotFoundError:
        return
    guard.require(stat.S_ISSOCK(old.st_mode) and old.st_uid == os.getuid(),
                  "管理接口类型或属主异常，未替换。")
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(.5)
        guard.require(peer.connect_ex(str(path)) == errno.ECONNREFUSED,
                      "管理接口可能仍被使用，未替换。")
    now = path.lstat()
    guard.require(os.path.samestat(old, now) and old.st_ctime_ns == now.st_ctime_ns,
                  "管理接口已变化，未替换。")
    path.unlink()


def resume():
    """Only a user request can leave the restored state. Never schedule retries."""
    require_guard()
    with guard.locked():
        original = guard.read()
        profile, blob = rebuild(original)
        pid = guard.owner()
        guard.require(pid and guard.listening() and guard.ctl("is-active", guard.TIMER) == "active"
                      and guard.ctl("is-enabled", guard.TIMER) == "enabled",
                      "原代理或回滚保护未就绪。")
        native.validate(profile)
        trial(restored=profile)
        guard.require(guard.read() == original and guard.owner() == pid and guard.listening()
                      and guard.digest(guard.private(guard.FILE)) == original["original"],
                      "验收期间代理状态已变化。")
        for port in EXTRA:
            available(port)
        clear_stale_socket()
        try:
            # activate persists pending *before* switching and restores the
            # original on failure. Preflight failures leave stage=restored.
            guard.activate(dict(original, stage="prepared"), blob)
            guard.require(guard.owner() == pid and inspect(pid, native.BASE_PORT, control.SOCK, profile)
                          and guard.ctl("is-active", guard.TIMER) == "active"
                          and guard.digest(guard.private(guard.FILE)) == original["candidate"]
                          and guard.digest(guard.private(guard.BACKUP)) == original["original"],
                          "重新启用后未通过检查。")
            control.SOCK.chmod(0o600)
        except BaseException:
            live = guard.read()
            if live["stage"] == "active" and live.get("candidate") == original["candidate"]:
                guard.restore(live)
            raise
    print("已重新启用上次验收的分流，断网保护正常。")


def apply(dual=False):
    require_guard()
    if not dual:
        for port in EXTRA:
            available(port)
    path = control.SOCK
    if not dual and (path.exists() or path.is_symlink()):
        raise Failure("管理接口路径已占用，未替换。")
    profile = candidate(path, dual)
    native.validate(profile)
    def validate(pid):
        if not inspect(pid, native.BASE_PORT, path, profile):
            return False
        path.chmod(0o600)
        return True
    upgrade((json.dumps(profile, ensure_ascii=False, indent=2) + "\n").encode(), validate)
    print("10809 已加载并复核两个专用入口和本机管理接口。")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--resume", action="store_true", help="核对回滚基线并重新验收原分流")
    modes.add_argument("--dual-stack", action="store_true", help="修复已有 IPv6 节点被全局禁用的受管配置")
    args = parser.parse_args()
    try:
        if args.resume and args.apply:
            resume()
        elif args.resume:
            profile, _ = rebuild(guard.read())
            trial(restored=profile)
        elif args.apply:
            trial(args.dual_stack)
            apply(args.dual_stack)
        else:
            trial(args.dual_stack)
    except (Failure, guard.Failure) as e:
        print(e, file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print("操作未完成", type(e).__name__, file=sys.stderr)
        sys.exit(1)
