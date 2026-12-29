#!/usr/bin/python3 -IB
"""Per-user copy. No service startup, daemon reload or proxy settings changes."""
import argparse
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HOME = Path.home()
BASE = HOME / ".local/share/localproxy-linux"
APP = BASE / "app"
MAIN = APP / "linux/localproxy.py"
LINK = HOME / ".local/bin/localproxy"
MENU = HOME / ".local/share/applications/localproxy-linux.desktop"
FILES = ["fixtures/policy.json", "src/Core/pac-address.js", "src/Core/static-pac.js",
         *["linux/" + f for f in ("localproxy.py", "lp_native.py", "lp_panel.py", "lp_policy.py",
                                  "lp_mcp.py", "localproxy.svg", "README.md", "install.py",
                                  "lp_process.py", "lp_identity.py", "lp_uu.py", "lp_control.py", "managed.py", "desktop.cpp",
                                  "PROCESS.md", "guard/guard.py", "guard/upgrade.py",
                                  "guard/prepare.py", "guard/localproxy-guard.service",
                                  "guard/localproxy-guard.timer")]]
GUI = "linux/localproxy-gui"


def build(dest):
    for name in FILES:
        (dest / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, dest / name)
    (dest / "linux/localproxy.py").chmod(0o700)
    if (shutil.which("g++") and shutil.which("pkg-config") and
            subprocess.run(["pkg-config", "--exists", "Qt6Widgets"]).returncode == 0):
        flags = shlex.split(subprocess.check_output(["pkg-config", "--cflags", "--libs", "Qt6Widgets"], text=True))
        subprocess.run(["g++", "-fPIC", "-O2", "-std=c++17", str(dest / "linux/desktop.cpp"),
                        "-o", str(dest / GUI), *flags], check=True)
        (dest / GUI).chmod(0o700)
    else:
        print("未检测到 Qt6 编译环境，使用 kdialog 后备面板。")
    subprocess.run([str(dest / "linux/localproxy.py"), "selftest"], check=True)


def deploy(update):
    if APP.exists():
        if all((APP / f).is_file() and (APP / f).read_bytes() == (ROOT / f).read_bytes()
               for f in FILES) and (APP / GUI).is_file():
            return
        if not update or not MAIN.is_file() or not (APP / "linux/lp_native.py").is_file():
            sys.exit("已有不同的安装。使用 --upgrade 可保留旧程序并更新。")
    BASE.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BASE) as stage:
        dest = Path(stage) / "app"
        build(dest)
        backup = None
        if APP.exists():
            backup = Path(tempfile.mkdtemp(prefix="previous-app-", dir=BASE)) / "app"
            APP.rename(backup)
        try:
            dest.rename(APP)
        except BaseException:
            if backup and not APP.exists():
                backup.rename(APP)
            raise



def desktop_entry():
    return f"""[Desktop Entry]
Type=Application
Name=LocalProxy 分流
GenericName=本机代理管理
Comment=查询规则、按需启动独立代理或导出轻量 PAC
Exec=/usr/bin/python3 -I -B "{MAIN}" panel
Icon={APP}/linux/localproxy.svg
Terminal=false
StartupNotify=false
Categories=Network;
X-LocalProxy-Linux=true
"""


def launchers():
    paths = [MENU]
    if shutil.which("xdg-user-dir"):
        directory = Path(subprocess.check_output(["xdg-user-dir", "DESKTOP"], text=True).strip())
        if directory.is_dir() and directory.is_relative_to(HOME) and directory != HOME:
            paths.append(directory / "LocalProxy 分流.desktop")
    return paths


def ours(path):
    return not path.is_symlink() and path.is_file() and path.read_text() == desktop_entry()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--remove", action="store_true")
    parser.add_argument("--upgrade", action="store_true", help="更新应用并保存原目录，不改代理配置")
    args = parser.parse_args()
    os.umask(0o077)
    if os.getuid() == 0:
        sys.exit("请使用普通用户安装。")
    paths = launchers()
    if LINK.is_symlink() and LINK.readlink() != MAIN or not LINK.is_symlink() and LINK.exists():
        sys.exit("localproxy 命令已被占用。")
    for item in paths:
        if (item.is_symlink() or item.exists()) and not ours(item):
            sys.exit(f"已有其他快捷方式，未覆盖 {item}")
    if BASE.is_symlink() or APP.is_symlink():
        sys.exit("不接受符号链接安装目录。")
    if args.remove:
        if not MAIN.is_file():
            sys.exit("未找到本程序。")
        subprocess.run([str(MAIN), "stop"], check=True)
        for item in paths:
            if ours(item):
                item.unlink()
        LINK.unlink(missing_ok=True)
        # Remove only the files from this install. User exports stay put.
        for name in [*FILES, GUI]:
            (APP / name).unlink(missing_ok=True)
        for sub in ["linux/guard", "linux", "fixtures", "src/Core", "src", "."]:
            try:
                (APP / sub).rmdir()
            except OSError:
                pass
        print("已卸载，导出的 PAC 仍保留。")
        return
    deploy(args.upgrade)
    LINK.parent.mkdir(parents=True, exist_ok=True)
    if not LINK.is_symlink():
        LINK.symlink_to(MAIN)
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            with path.open("x") as file:
                file.write(desktop_entry())
        path.chmod(0o700)
    print("已安装 localproxy 和桌面入口。启动面板不会自动连接。")


if __name__ == "__main__":
    main()
