"""Small, on-demand client for the local Mihomo instance. No listening server."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
from urllib.parse import quote, urlencode

import lp_native as native
from lp_native import Failure
from lp_policy import build_rules
from lp_process import DOWNLOAD_PORT, GAME_PORT, GAMES, DOWNLOADERS
sys.path.insert(0, str(Path(__file__).resolve().parent / "guard"))
import guard

GROUPS = ("LP-AI", "LP-WEB", "LP-DOWNLOAD")
SOCK = native.SOURCE / "localproxy.sock"
URL = "https://chatgpt.com/robots.txt"


def selectors(profile, path=SOCK):
    """Wrap only the named fallback groups. Automatic operation remains the default."""
    groups = []
    names = [p["name"] for p in profile["proxies"] if p["type"] in ("hysteria2", "vless")]
    for group in profile["proxy-groups"]:
        name = group["name"]
        if name in GROUPS:
            if group["type"] != "fallback":
                raise Failure("不支持的原策略组结构。")
            groups.append({**group, "name": name + "-DEFAULT"})
            groups.append({"name": name, "type": "select", "proxies": [name + "-DEFAULT", *names]})
        else:
            groups.append(group)
    if {g["name"] for g in groups if g["type"] == "select"} != set(GROUPS):
        raise Failure("缺少受管分组。")
    return {**profile, "proxy-groups": groups, "external-controller-unix": str(path),
            "profile": {"store-selected": False, "store-fake-ip": False}}


class UnixClient(http.client.HTTPConnection):
    def __init__(self, pid, path=SOCK, timeout=2):
        super().__init__("localhost", timeout=timeout)
        self.pid = pid
        self.path = path

    def connect(self):
        directory = self.path.parent.lstat()
        info = self.path.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o077
                or not stat.S_ISSOCK(info.st_mode) or directory.st_uid != os.getuid()
                or info.st_uid != os.getuid() or self.pid <= 1):
            raise Failure("管理套接字目录、归属或类型异常。")
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))
        pid, uid, _ = struct.unpack("3i", self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.getuid() or pid != self.pid:
            self.close()
            raise Failure("管理接口不属于当前主代理。")


def request(pid, route, payload=None, timeout=2, *, path=SOCK):
    client = UnixClient(pid, path=path, timeout=timeout)
    try:
        client.request("GET" if payload is None else "PUT", route,
                       None if payload is None else json.dumps(payload),
                       {"Content-Type": "application/json"})
        response = client.getresponse()
        data = response.read(8 * 1024 * 1024 + 1)
        if response.status not in (200, 204) or len(data) > 8 * 1024 * 1024:
            raise Failure("内核未确认请求。")
        result = json.loads(data) if data else {}
        if not isinstance(result, dict):
            raise Failure("无效的内核响应。")
        return result
    except (OSError, ValueError, http.client.HTTPException):
        raise Failure("无法连接本机管理接口。") from None
    finally:
        client.close()


def primary():
    try:
        p = guard.snapshot()
    except Exception:
        p = {"ready": False, "guarded": False, "port": 10809, "pid": 0, "state": "unknown",
             "stage": "unknown", "healthy": None, "api": None, "chat": None}
    p["memory_mib"] = None
    if p["ready"]:
        try:
            pages = int(Path(f"/proc/{p['pid']}/statm").read_text().split()[1])
            p["memory_mib"] = round(pages * os.sysconf("SC_PAGE_SIZE") / 1048576, 1)
        except (OSError, ValueError, IndexError):
            pass
    return p


def status():
    p = primary()
    try:
        s = native.status()
    except Exception:
        s = {"ready": False, "state": "unknown", "endpoint": native.ADDRESS}
    rules = len(build_rules())
    if p.get("stage") == "active":
        try:
            rules = len(native.load_source()["rules"])
        except (Failure, TypeError, KeyError):
            pass
    return {"primary": p, "secondary": s, "state": p["state"], "ready": p["ready"],
            "endpoint": "127.0.0.1:10809", "rules": rules, "memory_mib": p["memory_mib"]}


def active():
    p = primary()
    if not (p["ready"] and p["stage"] == "active" and p["guarded"]):
        raise Failure("请先确认主代理及其回滚保护已启用。")
    return p["pid"]


def node_map(config):
    return {f"N{i}": node for i, node in enumerate(config["proxies"], 1)
            if node["type"] in ("hysteria2", "vless")}


def clean_stats(raw):
    # Never send destinations, source addresses, node labels or credentials
    # to the application, the MCP client or diagnostic logs.
    counts = Counter()
    for row in raw.get("connections") or []:
        target = next((k for k in row.get("chains", []) if k in (*GROUPS, "DIRECT", "LP-GAME")), "其他")
        meta = row.get("metadata") or {}
        process = str(meta.get("process") or Path(str(meta.get("processPath", ""))).name).lower()
        kind = row.get("rule", "")
        if process in ("steam", "steam.exe", "steamwebhelper", "steamwebhelper.exe"):
            category = "Steam"
        elif process in GAMES:
            category = "游戏"
        elif process in DOWNLOADERS:
            category = "下载器"
        elif process in ("chromium", "firefox", "msedge", "chrome"):
            category = "浏览器"
        elif not process and kind in ("Domain", "DomainSuffix", "DomainRegex", "IPCIDR", "IPCIDR6", "InName"):
            category = "无需查进程"
        else:
            category = "其他" if process else "未识别"
        if kind not in ("Domain", "DomainSuffix", "DomainRegex", "IPCIDR", "Process", "ProcessName",
                        "Match", "InName", "IPCIDR6", "AND", "OR", "Network"):
            kind = "Other"
        counts[kind, target, category] += 1
    hits = [{"rule": k, "target": t, "process": p, "count": n}
            for (k, t, p), n in counts.most_common(24)]
    return {"upload": int(raw.get("uploadTotal", 0)), "download": int(raw.get("downloadTotal", 0)),
            "connections": sum(counts.values()), "hits": hits}


def topology(profile, proxies):
    lookup = node_map(profile)
    ids = {n["name"]: key for key, n in lookup.items()}
    nodes, groups = [], []
    for key, node in lookup.items():
        value = proxies.get(node["name"], {})
        history = value.get("history") or []
        delay = int(history[-1].get("delay", 0)) if history else 0
        nodes.append({"id": key, "ip": "IPv" + str(ipaddress.ip_address(node["server"]).version),
                      "type": "Hysteria2" if node["type"] == "hysteria2" else "VLESS",
                      "delay": delay, "alive": bool(value.get("alive", False)) if history else None})
    for gid in GROUPS:
        group = proxies.get(gid, {})
        now = member = group.get("now")
        for _ in range(5):
            if not member or member in ids:
                break
            member = proxies.get(member, {}).get("now")
        options = [ids.get(n, "auto") for n in group.get("all", []) if n in ids or n == gid + "-DEFAULT"]
        groups.append({"id": gid, "now": ids.get(now, "auto"), "active": ids.get(member, "—"), "options": options})
    return {"nodes": nodes, "groups": groups}


def dashboard():
    data = {**status(), "controller": False, "nodes": [], "groups": [], "hits": [],
            "connections": 0, "upload": 0, "download": 0}
    if not data["ready"] or data["primary"]["stage"] != "active":
        return data
    pid = data["primary"]["pid"]
    try:
        conf = native.load_source()
        data["rules"] = len(conf["rules"])
        data.update(topology(conf, request(pid, "/proxies")["proxies"]))
        data.update(clean_stats(request(pid, "/connections")))
        data["controller"] = True
    except (Failure, KeyError, TypeError, ValueError, OSError, AttributeError):
        pass
    return data


def delay(pid, node):
    route = "/proxies/" + quote(node["name"], safe="") + "/delay?"
    query = urlencode({"url": URL, "timeout": 5000, "expected": 200})
    try:
        value = int(request(pid, route + query, timeout=7).get("delay", 0))
        return value if 0 < value < 60000 else None
    except (Failure, TypeError, ValueError):
        return None


def speed(key):
    pid = active()
    nodes = node_map(native.load_source())
    if key != "all":
        if key not in nodes:
            raise Failure("未知节点。")
        nodes = {key: nodes[key]}
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = dict(zip(nodes, pool.map(lambda node: delay(pid, node), nodes.values())))
    if not any(results.values()):
        raise Failure("节点测试未获得有效响应，未更改线路。")
    return results


def select(group, key):
    if group not in GROUPS:
        raise Failure("线路组无效。")
    pid = active()
    nodes = node_map(native.load_source())
    if key != "auto" and key not in nodes:
        raise Failure("未知节点。")
    if key != "auto" and not delay(pid, nodes[key]):
        raise Failure("节点预检失败，保留原选择。")
    name = group + "-DEFAULT" if key == "auto" else nodes[key]["name"]
    path = "/proxies/" + group
    with guard.locked():
        if active() != pid:
            raise Failure("操作期间主进程已变化。")
        info = request(pid, path)
        old = info["now"]
        if name not in info["all"] or info.get("type") != "Selector":
            raise Failure("当前内核未提供这条线路。")
        if old == name:
            return
        try:
            request(pid, path, {"name": name})
            if request(pid, path)["now"] != name:
                raise Failure("未确认选择结果。")
            if group != "LP-DOWNLOAD" and not guard.https(10809, guard.API if group == "LP-AI" else guard.WEB):
                raise Failure("切换后实测失败。")
        except BaseException:
            request(pid, path, {"name": old})
            if request(pid, path)["now"] != old:
                raise Failure("未确认恢复结果，请检查主代理。") from None
            raise Failure("切换未通过，已恢复原选择。") from None


def run_port(route):
    if route == "secondary":
        native.require_ready()
        return native.PORT
    p = primary()
    if not p["ready"]:
        raise Failure("主代理未就绪。")
    if route == "main":
        return native.BASE_PORT
    port = {"download": DOWNLOAD_PORT, "game": GAME_PORT}[route]
    if p["stage"] != "active" or not native._owns_listener(p["pid"], port):
        raise Failure("专用入口未开启或归属异常，未启动应用。")
    return port
