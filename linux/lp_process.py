"""Last-resort routing for local applications already using LocalProxy."""
from pathlib import Path, PureWindowsPath
import re
import shutil

from lp_policy import build_rules, explain

# Keep the executables narrow. See src/Runtime/GameHints.cs for game identities.
# Never infer a game from a shared launcher, interpreter, Wine or Steam.
GAMES = ("aces", "aces.exe", "masterduel.exe", "forzahorizon6.exe",
          "escapefromtarkov.exe", "rainbowsix.exe", "rainbowsix_dx11.exe",
          "kards.exe", "kards-win64-shipping.exe", "limbuscompany.exe")
DOWNLOADERS = ("aria2c", "aria2c.exe", "wget", "wget2", "axel", "motrix", "uget-gtk")
_GAME = "LP-GAME"
DOWNLOAD_PORT, GAME_PORT = 17891, 17892
_PORTS = ("port", "mixed-port", "socks-port", "redir-port", "tproxy-port")


def _game_node(port):
    return {"name": _GAME, "type": "socks5", "server": "127.0.0.1", "port": port, "udp": False}


def _check_port(port, config):
    if port is None:
        return
    if type(port) is not int or not 1024 <= port <= 65535 or port in (10809, 17890, DOWNLOAD_PORT, GAME_PORT):
        raise ValueError("游戏 SOCKS5 须使用独立的本机非特权端口")
    for key in _PORTS:
        if str(config.get(key)) == str(port):
            raise ValueError("游戏 SOCKS5 不能指回本机代理入口")
    if config.get("listeners") or config.get("tunnels"):
        raise ValueError("无法排除自定义监听器回环")


def _lines(game_port):
    for name in DOWNLOADERS:
        yield name, "LP-DOWNLOAD", f"PROCESS-NAME,{name},LP-DOWNLOAD"
    for name in GAMES:
        if game_port is not None:
            yield name, _GAME, f"AND,((NETWORK,TCP),(PROCESS-NAME,{name})),{_GAME}"
        yield name, "DIRECT", f"PROCESS-NAME,{name},DIRECT"


def apply_process(config: dict, *, game_port: int | None = None) -> dict:
    """Augment a freshly generated profile. Never change the caller's object."""
    rules = build_rules()
    if config.get("rules") != rules or config.get("mode", "rule") != "rule":
        raise ValueError("进程规则需要未修改的 LocalProxy 分流策略")
    _check_port(game_port, config)
    # Keep the complete domain and local-address policy ahead of process hints.
    rules[-1:-1] = [line for _, _, line in _lines(game_port)]
    out = {**config, "find-process-mode": "strict", "rules": rules}
    if game_port is not None:
        proxies = config.get("proxies", [])
        if any(item["name"] == _GAME for item in [*proxies, *config.get("proxy-groups", [])]):
            raise ValueError("游戏代理名称已被占用")
        out["proxies"] = [*proxies, _game_node(game_port)]
    return out


def apply_listeners(config: dict) -> dict:
    """Opt in to TCP-only loopback entries when OS attribution is unavailable."""
    for port in (DOWNLOAD_PORT, GAME_PORT):
        for key in _PORTS:
            if str(config.get(key)) == str(port):
                raise ValueError("进程入口与现有端口冲突")
    if config.get("listeners") or config.get("tunnels") or config.get("mode", "rule") != "rule":
        raise ValueError("需要不含自定义监听器的 LocalProxy 配置")
    game_port = None
    for item in config.get("proxies", []):
        if item["name"] == _GAME:
            if game_port is not None:
                raise ValueError("游戏代理名称重复")
            game_port = item.get("port")
            _check_port(game_port, config)
            if game_port is None or item != _game_node(game_port):
                raise ValueError("游戏代理设置不符合要求")
    rules = build_rules()
    before = len(rules) - 1
    process_rules = [line for _, _, line in _lines(game_port)]
    if config.get("rules") not in (rules, rules[:before] + process_rules + rules[before:]):
        raise ValueError("入口需要已知的 LocalProxy 分流策略")
    listeners = [
        {"name": name, "type": "mixed", "listen": "127.0.0.1", "port": port, "udp": False}
        for name, port in (("lp-download", DOWNLOAD_PORT), ("lp-game", GAME_PORT))
    ]
    hints = ["IN-NAME,lp-download,LP-DOWNLOAD",
             "IN-NAME,lp-game," + (_GAME if game_port else "DIRECT")]
    return {**config, "listeners": listeners, "rules": rules[:before] + hints + config["rules"][before:]}


def process_explain(host: str, process: str, *, game_port: int | None = None) -> dict:
    """Predict TCP routing for a basename supplied by the caller, without probing."""
    if not isinstance(process, str) or not re.fullmatch(r"[A-Za-z0-9_+.-]{1,255}", process) or process in (".", ".."):
        raise ValueError("请输入程序文件名，不含路径或参数")
    _check_port(game_port, {})
    result = {**explain(host), "process": process}
    if result["rule"] == "MATCH,LP-WEB":
        for name, target, line in _lines(game_port):
            if process.lower() == name:
                reason = ("下载器" if name in DOWNLOADERS else "游戏") + "进程名匹配，仅模拟 TCP"
                result.update(target=target, rule=line, reason=reason)
                break
    return result


def process_report(*, game_port: int | None = None) -> dict:
    """Report available policy capabilities, never a live process inventory."""
    _check_port(game_port, {})
    return {
        "mode": "strict", "games": list(GAMES), "downloaders": list(DOWNLOADERS),
        "identity": "仅按精确程序名匹配，未验证游戏实例或签名",
        "uu_hint": any(shutil.which(name) for name in ("uuplugin", "uuaccelerator")),
        "uu_takeover": "unverified", "game_socks": game_port is not None,
        "note": "进程识别失败时保留普通分流。可用 localproxy run --route auto -- 程序名 提前选择入口。",
    }


def launch_route(argv):
    """Classify only the executable or a conventional, explicit Wine/Proton target."""
    if not argv:
        raise ValueError("缺少启动命令")
    executable = shutil.which(argv[0])
    if not executable:
        return "main"
    try:
        name = Path(executable).resolve(strict=True).name.lower()
    except (OSError, RuntimeError):
        return "main"
    target = None
    if name in ("wine", "wine64", "wine-stable", "wine64-stable") and len(argv) >= 2:
        target = argv[1]
    elif name == "proton" and len(argv) >= 3 and argv[1] in ("run", "waitforexitandrun"):
        target = argv[2]
    if target and not target.startswith("-") and target.lower().endswith(".exe"):
        name = PureWindowsPath(target).name.lower()
    if name in DOWNLOADERS:
        return "download"
    if name in GAMES:
        return "game"
    return "main"
