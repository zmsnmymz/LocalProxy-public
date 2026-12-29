#!/usr/bin/python3 -IB
"""LocalProxy Linux. Management commands exit after each operation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lp_native as native
import lp_control as control
from lp_process import launch_route, process_explain, process_report
from lp_policy import build_rules, explain, render_pac


GUARD = Path.home() / ".local/share/localproxy-linux/guard/guard.py"


def guard_message(action):
    """Run only the installed guard. Never echo diagnostics or tracebacks."""
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(GUARD), action],
            stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
            timeout=8 if action == "status" else 70, check=True,
        )
        line = result.stdout.strip()
        if line and line.isprintable() and len(line) <= 240:
            if action == "rollback" or "10809" in line:
                return line
        if action == "rollback":
            return "已恢复 10809 本次切换前的配置。"
    except (OSError, subprocess.SubprocessError, UnicodeError):
        if action == "rollback":
            raise native.Failure("未能确认 10809 恢复结果，请刷新状态。") from None
    return "10809 状态未知，请稍后刷新。"


def resume():
    # The operation belongs to a short-lived user service so closing a panel
    # or terminal cannot strand it halfway through a network change.
    module = native.ENTRY.with_name("managed.py")
    if not GUARD.is_file() or not module.is_file() or control.primary()["stage"] != "restored":
        raise native.Failure("仅能在已回滚且配置未改动时重新启用分流。")
    args = ["/usr/bin/systemd-run", "--user", "--wait", "--collect", "--quiet",
            "-p", "UMask=0077", "-p", "NoNewPrivileges=yes", "-p", "LimitCORE=0",
            "-p", "RuntimeMaxSec=120", sys.executable, "-I", "-B", str(module), "--resume", "--apply"]
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=130)
    primary = control.primary()
    if result.returncode or not primary.get("guarded") or primary.get("stage") != "active":
        raise native.Failure("未确认分流恢复。请查看主入口状态，确认网络正常且独立代理已停止后重试。")
    return "10809 已重新启用上次验收的分流，断网保护正常。"


def summary():
    base = guard_message("status") if GUARD.is_file() else None
    try:
        info = native.status()
    except (native.Failure, OSError, subprocess.SubprocessError):
        if base is None:
            raise
        return f"{base}\n独立代理状态未知   {native.ADDRESS}"
    labels = {"inactive": "已停止", "foreign": "名称冲突", "activating": "正在启动",
              "active": "未确认监听", "failed": "启动失败", "deactivating": "正在停止"}
    state = "已就绪" if info["ready"] else labels.get(info["state"], "状态未知")
    lines = [base] if base else []
    if base:
        try:
            info["rules"] = len(native.load_source()["rules"])
        except (native.Failure, KeyError, TypeError):
            pass
    lines.append(f"独立代理{state}   {info['endpoint']}")
    lines.append(f"磁盘策略规则数  {info['rules'] if info['rules'] is not None else '校验失败'}。"
                 + ("10809 已分流时无需另开 17890。" if base else "不接管原 10809 服务。"))
    lines.append("独立代理仅接收本机 HTTP 和 SOCKS5，不修改系统代理或开机启动项。" if base
                 else "仅接收本机 HTTP 和 SOCKS5。未设置系统代理或开机自启。")
    if info["memory_mib"] is not None:
        lines.append(f"独立服务当前内存（含缓存）约 {info['memory_mib']} MiB。")
    return "\n".join(lines)


def export_pac(existing):
    port = native.BASE_PORT if existing else native.PORT
    script = render_pac(port, routed=not existing)
    parent = Path.home() / ".local/share/localproxy-linux"
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    native._private(parent, True)
    target = parent / f"desktop-{port}.pac"
    with tempfile.NamedTemporaryFile(dir=parent, delete=False) as tmp:
        tmp.write(script.encode())
    try:
        os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    return target


def probe(secondary=False):
    import http.client
    import ssl
    if secondary:
        native.require_ready()
        port = native.PORT
    else:
        if not control.primary()["ready"]:
            raise native.Failure("未确认主代理归属与就绪状态。")
        port = native.BASE_PORT
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=12,
                                       context=ssl.create_default_context())
    conn.set_tunnel("api.openai.com", 443)
    try:
        conn.request("GET", "/v1/models", headers={"Connection": "close"})
        code = conn.getresponse().status
    except (OSError, http.client.HTTPException):
        raise native.Failure("所选入口的 HTTPS 测试失败，未切换到其他代理。") from None
    finally:
        conn.close()
    if code != 401:
        raise native.Failure(f"HTTPS 返回 HTTP {code}，未收到预期的未认证响应。")
    print(f"通过 {port} 收到 OpenAI 预期的 HTTP 401。HTTPS 可达，未发送密钥或登录信息。")


def app_env(port=native.PORT):
    env = os.environ.copy()
    for key in ("http_proxy", "https_proxy", "all_proxy"):
        env[key] = env[key.upper()] = f"http://127.0.0.1:{port}"
    env["no_proxy"] = env["NO_PROXY"] = "localhost,127.0.0.1,::1"
    return env


def selftest():
    checks = {"api.openai.com": "LP-AI", "cdn.oaistatic.com": "LP-AI",
              "files.steam.nsclouds.cn": "DIRECT", "store.steampowered.com": "LP-WEB",
              "downloadcommon.limbuscompanycdn.org": "LP-DOWNLOAD",
              "www.bilibili.com": "DIRECT", "192.168.1.1": "DIRECT",
              "[::1]": "DIRECT", "other.test": "LP-WEB"}
    for host, target in checks.items():
        if explain(host)["target"] != target:
            raise native.Failure("规则自检未通过。")
    if "FindProxyForURL" not in render_pac(native.BASE_PORT):
        raise native.Failure("PAC 自检未通过。")
    print(f"自检通过。共 {len(build_rules())} 条规则，{len(checks)} 个关键案例及 PAC 生成正常。")


def main():
    if sys.argv[1:2] == ["_core"] and len(sys.argv) in (2, 3):
        native.serve_core(int(sys.argv[2]) if len(sys.argv) == 3 else None)
        return 1
    parser = argparse.ArgumentParser(prog="localproxy", description="LocalProxy Linux · 本机按需分流")
    sub = parser.add_subparsers(dest="action", required=True)
    for key, hint in (("panel", "打开 KDE 管理面板"), ("check", "离线验证源配置和内核"),
                      ("stop", "停止独立代理"),
                      ("dashboard", "本机状态、节点、流量与规则命中摘要"),
                      ("resume", "回滚后重新验收并启用分流"),
                      ("rollback", "将 10809 恢复到本次切换前的配置"),
                      ("selftest", "离线检查策略"), ("mcp", "运行只读 stdio MCP")):
        sub.add_parser(key, help=hint)
    uu = sub.add_parser("uu", help="查看 UU 网络、联网验证或打开 UU 版 Steam")
    uu.add_argument("operation", choices=("status", "probe", "steam"), default="status", nargs="?")
    uu.add_argument("--json", action="store_true", help="仅输出汇总，不含网络地址和进程路径")
    sub.add_parser("process", help="查看进程范围或离线实测").add_argument(
        "--test", action="store_true", help="启动临时内核，用本机回环连接验证进程规则")
    sub.add_parser("start", help="启动独立代理").add_argument("--game-socks", type=int,
        help="仅独立入口，未分类 TCP 通过可信本机 SOCKS5 端口")
    sub.add_parser("status", help="显示状态").add_argument("--json", action="store_true")
    sub.add_parser("pac", help="导出兼容 PAC 文件").add_argument(
        "--existing", action="store_true", help="导出 10809 原版兼容 PAC，无需启动独立代理")
    sub.add_parser("probe", help="检查 10809 OpenAI HTTPS").add_argument("--secondary", action="store_true")
    sub.add_parser("speed", help="节点延迟测试").add_argument("node", nargs="?", default="all")
    change = sub.add_parser("select", help="切换当前会话的策略组")
    change.add_argument("group", choices=control.GROUPS)
    change.add_argument("node", help="节点编号，如 N1，或 auto")
    explain_cmd = sub.add_parser("explain", help="离线查询分流")
    explain_cmd.add_argument("host")
    explain_cmd.add_argument("--process", help="可选的可执行文件名")
    run = sub.add_parser("run", help="仅为一个应用指定分流入口")
    run.add_argument("--route", choices=("main","auto","download","game","secondary","uu"), default="main")
    run.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    match args.action:
        case "check":
            config = native.load_source()
            native.validate(config)
            native.validate(native.isolated_config(config))
            print(f"Mihomo 离线校验通过。{len(config['proxies'])} 个节点，{len(config['rules'])} 条规则。"
                  "\n未启动服务、修改原配置或联网测速。")
            if any(p.get("skip-cert-verify") for p in config["proxies"]):
                print("注意：部分原节点已关闭传输层证书校验，本程序沿用原值。")
        case "start":
            native.start(args.game_socks)
            print(summary())
        case "stop":
            native.stop()
            print("独立服务已停止。原 10809 代理未改动。")
        case "status":
            print(json.dumps(control.status(), ensure_ascii=False) if args.json else summary())
        case "dashboard":
            print(json.dumps(control.dashboard(), ensure_ascii=False))
        case "speed":
            for key, value in control.speed(args.node).items():
                print(key, f"{value} ms" if value else "未连通")
        case "select":
            control.select(args.group, args.node)
            print(args.group, "已选择", "自动" if args.node == "auto" else args.node)
        case "uu":
            import lp_uu
            if args.operation == "steam":
                msg = lp_uu.steam()
                print(json.dumps({"message": msg}, ensure_ascii=False) if args.json else msg)
            elif args.operation == "probe":
                data = lp_uu.probe()
                msg = (f'Steam 商店 HTTPS 返回 {data["http"]}。' +
                       ("Steam 子沙箱使用了 UU 源地址，网卡有收发。" if data["via_uu"]
                        else "本次未确认流量经过 UU，请检查加速目标。"))
                print(json.dumps(data) if args.json else msg)
                return 0 if data["via_uu"] and 200 <= data["http"] < 400 else 1
            else:
                state = lp_uu.status()
                print(json.dumps(state) if args.json else lp_uu.describe(state))
        case "process":
            if args.test:
                import lp_identity
                rows = lp_identity.check()
                print(lp_identity.describe(rows))
                return 0 if all(row["ok"] for row in rows) else 1
            report = process_report()
            print("下载组    " + "、".join(report["downloaders"]))
            print("游戏直连    " + "、".join(report["games"]))
            print("精确进程匹配仅在域名与私网规则未命中后生效。Wine、Proton 或内核可能无法识别。")
            print("使用 localproxy process --test 离线实测，使用 localproxy uu 查看 UU 接管情况。")
            print(report["note"])
        case "resume":
            print(resume())
        case "rollback":
            if not GUARD.is_file():
                raise native.Failure("未安装 10809 回滚工具，未更改配置。")
            print(guard_message("rollback"))
        case "explain":
            row = process_explain(args.host, args.process) if args.process else explain(args.host)
            note = ("这是磁盘策略的离线判断。10809 已分流时，沿用原入口即可，无需启动 17890。"
                    if GUARD.is_file() else "这是独立内核的离线判断，实际连接需由应用发送到独立入口。")
            print(f"{row['host']} → {row['target']}\n{row['reason']}\n{row['rule']}\n{note}")
        case "pac":
            print(export_pac(args.existing).as_uri())
            print("请在支持本地 PAC 文件的应用中使用以上地址。未自动启用。")
            if args.existing:
                print("10809 使用原版兼容 PAC，部分请求会绕过代理直接连接。")
            else:
                print("使用前请先启动独立代理。")
        case "probe":
            probe(args.secondary)
        case "run":
            cmd = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
            if not cmd:
                parser.error("请提供要运行的命令")
            if args.route == "uu":
                import lp_uu
                lp_uu.run(cmd)
                return 1
            port = control.run_port(launch_route(cmd) if args.route == "auto" else args.route)
            os.execvpe(cmd[0], cmd, app_env(port))
        case "panel":
            gui = native.ENTRY.with_name("localproxy-gui")
            if gui.is_file() and os.access(gui, os.X_OK):
                os.execv(gui, [str(gui), str(native.ENTRY)])
            from lp_panel import panel
            return panel([sys.executable, "-I", "-B", str(native.ENTRY)])
        case "mcp":
            from lp_mcp import serve
            return serve(control.dashboard, explain)
        case "selftest":
            selftest()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (native.Failure, control.guard.Failure) as error:
        target = sys.stdout if sys.argv[1:2] in (["uu"], ["process"], ["resume"]) else sys.stderr
        if sys.argv[1:2] == ["uu"] and "--json" in sys.argv:
            print(json.dumps({"error": str(error)}, ensure_ascii=False), file=target)
        else:
            print(error, file=target)
        sys.exit(1)
    except (ValueError, TypeError, UnicodeError):
        print("输入或规则格式无效，请检查域名、地址及本地策略。", file=sys.stderr)
        sys.exit(2)
    except (OSError, subprocess.SubprocessError):
        print("命令未完成，请检查文件权限、本机依赖及 systemd 用户会话。", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
