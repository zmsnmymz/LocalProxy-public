"""Prepare a private recovery snapshot. Never write to the live profile here."""
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import guard as g
import lp_native


def convert(profile):
    # Keep the existing name, credentials and flags for every transport.
    g.require(profile["rules"] == ["MATCH,route-0"] and profile["mode"] == "rule"
              and profile["allow-lan"] is False and profile["mixed-port"] == g.PORT,
              "原配置与待迁移的单规则配置不符。")
    model = lp_native.make_config(profile)
    mapping = {new["name"]: old["name"] for new, old in zip(
        model["proxies"], profile["proxies"], strict=True)}
    groups = model["proxy-groups"]
    for group in groups:
        group["proxies"] = [mapping.get(n, n) for n in group["proxies"]]
    return {**profile, "rules": model["rules"], "proxy-groups": groups}


def main():
    with g.locked():
        g.require(not g.META.exists() and not g.BACKUP.exists(), "已有备份，未覆盖。")
        old = g.private(g.FILE)
        profile = lp_native.load_source()
        g.require(profile == json.loads(old), "原文件已变化。")
        candidate = convert(profile)
        lp_native.validate(profile)
        lp_native.validate(candidate)
        for name, config in (("previous", profile), ("candidate", candidate)):
            print(name, len(config["rules"]), "rules", len(config["proxies"]), "transports")
        trial = {**candidate, "mixed-port": lp_native.PORT}
        g.require(lp_native.status()["state"] == "inactive", "请先关闭独立内核。")
        with tempfile.TemporaryDirectory() as tmp, lp_native.in_memory(trial) as fd:
            proc = subprocess.Popen(lp_native.core_cmd(tmp, fd), pass_fds=(fd,),
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env=lp_native.core_env())
            try:
                for _ in range(40):
                    if proc.poll() is not None or lp_native._owns_listener(proc.pid):
                        break
                    time.sleep(.1)
                g.require(lp_native._owns_listener(proc.pid) and g.direct(lp_native.PORT)
                          and g.verify(lp_native.PORT), "独立验证失败。")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        blob = json.dumps(candidate, ensure_ascii=False, indent=2).encode() + b"\n"
        g.require(g.private(g.FILE) == old, "配置已发生变化。")
        g.atomic(g.BACKUP, old)
        g.atomic(g.ROOT / "candidate.json", blob)
        g.put({"original":g.digest(old), "candidate":g.digest(blob),
               "created":int(time.time())}, "prepared")
        print("备份与候选文件已就绪，原配置未变。")


if __name__ == "__main__":
    os.umask(0o077)
    main()
