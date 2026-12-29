"""On-demand KDE front end. Only the CLI knows how to manage the service."""

import ipaddress
import re
import subprocess
import sys

_ACTIONS = {
    "status": "刷新并查看状态详情",
    "explain": "查询域名或 IP 的分流规则（离线）",
    "check": "检查配置与规则",
    "identity": "本机进程分流自检（离线）",
    "uu": "查看 UU 接管情况",
    "uu-probe": "验证 Steam 和 UU 网卡（联网）",
    "uu-steam": "启动 UU 版 Steam",
    "start": "启动独立代理（17890）",
    "probe": "测试 10809 的 AI 连通性（联网）",
    "stop": "停止独立代理（17890）",
    "existing": "导出原版兼容 PAC（10809）",
    "pac": "导出独立代理 PAC（17890）",
    "help": "如何让应用使用这个代理",
    "resume": "回滚后重新启用分流…",
    "rollback": "恢复 10809 本次切换前的配置…",
}
_GUIDE = """如果 10809 已分流，沿用原代理即可，无需再启动 17890。
也可以在应用中指定 HTTP 或 SOCKS5 代理 127.0.0.1:10809。
手动恢复只会将 10809 还原到本次切换前的配置。

需要独立代理时，请先检查配置，再启动 17890 并让应用连接 127.0.0.1:17890。
域名查询是离线预览。AI 连通性测试通过 10809 发起 HTTPS 请求。

10809 导出的是原版兼容 PAC，脚本本身没有独立下载组，部分请求会直连。
两种 PAC 都需在支持 PAC 的应用中手动启用。
关闭面板不会停止服务。停用独立代理前，请先撤销应用里的 17890 设置。"""


def _dialog(*args: str) -> str | None:
    # No timer or polling while the user has a dialog open.
    result = subprocess.run(
        ["kdialog", "--title", "LocalProxy · 分流管理", *args],
        stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", errors="replace",
    )
    if result.returncode == 1:
        return None
    if result.returncode:
        raise OSError("无法打开 KDE 对话框")
    return result.stdout.strip()


def _invoke(command: list[str], *args: str) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            [*command, *args], stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace", timeout=135 if args == ("resume",) else 90,
        )
    except subprocess.TimeoutExpired:
        return False, "操作超时，请刷新状态后再试。"
    except OSError:
        return False, "无法运行 LocalProxy，请检查安装。"
    ok = result.returncode == 0
    message = (result.stdout.strip() if ok else result.stderr.strip() or result.stdout.strip())
    # Keep command output as plain text even in Qt's auto-rich-text labels.
    message = message.replace("<", "＜").replace(">", "＞").replace("\x00", "")
    return ok, message or ("操作完成。" if ok else "操作失败，请检查安装。")


def _host(value: str) -> str | None:
    # Don't forward URLs, credentials or option-like strings on the command line.
    if len(value) > 254 or "%" in value:
        return None
    if re.fullmatch(r"\w[\w.-]*", value):
        return value
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        return None


def panel(command: list[str]) -> int:
    """Open the menu, returning zero on normal exit or cancel."""
    try:
        while True:
            ok, status = _invoke(command, "status")
            lines = status.splitlines() if ok else ["状态未知，请查看状态详情"]
            guarded = "10809" in lines[0]
            headline = "\n".join(lines[:2]) if guarded else lines[0]
            actions = {key: label for key, label in _ACTIONS.items()
                       if (guarded or key != "rollback") and (key != "resume" or "已回滚" in lines[0])}
            entries = [item for pair in actions.items() for item in pair]
            action = _dialog(
                "--ok-label", "打开", "--cancel-label", "关闭", "--menu",
                f"{headline}\n不更改系统代理设置。",
                *entries,
            )
            if not action:
                return 0
            if action not in actions:
                return 1
            if action == "help":
                _dialog("--msgbox", _GUIDE)
                continue
            args = {"existing": ["pac", "--existing"], "identity": ["process", "--test"],
                    "uu-probe": ["uu", "probe"], "uu-steam": ["uu", "steam"]}.get(action, [action])
            if action == "explain":
                value = _dialog("--inputbox", "输入域名或 IP，无需协议、端口或路径。", "chatgpt.com")
                if value is None:
                    continue
                host = _host(value)
                if not host:
                    _dialog("--error", "请只输入域名或 IP，例如 chatgpt.com。")
                    continue
                args.append(host)
            if action == "stop" and _dialog(
                "--yes-label", "停止", "--no-label", "取消", "--warningyesno",
                "停止 127.0.0.1:17890 的独立代理？\n使用该入口的应用将断开连接。",
            ) is None:
                continue
            if action == "resume" and _dialog(
                "--yes-label", "重新启用", "--no-label", "取消", "--warningyesno",
                "确认重新启用上次验收的分流？将先测试临时入口和网络，再切换 10809。",
            ) is None:
                continue
            if action == "rollback" and _dialog(
                "--yes-label", "恢复 10809", "--no-label", "取消", "--warningyesno",
                "确认将 10809 恢复到本次切换前的配置？\n"
                "使用 10809 的应用可能需要重新连接。独立代理 17890 不受影响。",
            ) is None:
                continue
            ok, message = _invoke(command, *args)
            _dialog("--msgbox" if ok else "--error", message)
    except OSError:
        print("无法打开面板，请在图形桌面中运行并确认已安装 kdialog。", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
