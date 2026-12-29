"""Transactional update for a prevalidated, already routed 10809 profile."""
from collections.abc import Callable
import json
import time

if __package__:
    from . import guard as g
else:
    import guard as g


_ALLOWED = {"rules", "proxy-groups", "find-process-mode", "profile",
            "external-controller-unix", "listeners"}


def _fixed(blob):
    def unique(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise g.Failure("配置含重复字段。")
        return obj

    try:
        profile = json.loads(blob, object_pairs_hook=unique)
        g.require(isinstance(profile, dict), "配置格式无效。")
        # Only a boolean dual-stack switch on a profile which already
        # contains literal IPv6 transports can be updated.
        dual = any(isinstance(n, dict) and ":" in str(n.get("server", ""))
                   for n in profile.get("proxies", []))
        if dual and isinstance(profile.get("ipv6"), bool):
            profile["ipv6"] = True
        fixed = {k: v for k, v in profile.items() if k not in _ALLOWED}
        return json.dumps(fixed, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise g.Failure("配置格式无效。") from None


def upgrade(candidate: bytes, check: Callable[[int], bool]):
    """The caller validates the full configuration and checks live features."""
    with g.locked():
        state = g.read()
        old = g.private(g.FILE)
        new_hash = g.digest(candidate)
        g.require(state["stage"] == "active" and g.digest(old) == state["candidate"],
                  "当前配置与已验收分流不一致，未升级。")
        g.require(new_hash != state["candidate"] and _fixed(old) == _fixed(candidate),
                  "候选配置未变化或修改了不允许变动的字段。")
        g.require(g.digest(g.private(g.BACKUP)) == state["original"], "原始备份校验失败。")
        g.require(g.ctl("is-active", g.TIMER) == "active" and
                  g.ctl("is-enabled", g.TIMER) == "enabled", "自动回滚保护未就绪。")
        pid = g.owner()
        g.require(pid and g.listening(), "原服务未就绪。")
        chat, api = (g.https(g.PORT, t) for t in (g.CHAT, g.API))
        g.require(chat and api, "升级前的代理连通性检查失败。")
        backup = g.ROOT / "pre-upgrade.json"
        g.atomic(backup, old)
        g.require(g.digest(g.private(backup)) == state["candidate"], "升级备份校验失败。")
        pending = dict(state, upgrade=new_hash)
        g.put(pending, "upgrading")
        try:
            g.atomic(g.FILE, candidate, state["candidate"])
            g.require(g.owner() == pid and g.listening() and g.digest(g.private(g.FILE)) == new_hash
                      and g.reload_core() == pid, "热加载期间配置或进程变化。")
            for delay in (.8, 2):
                time.sleep(delay)
                g.require(g.owner() == pid and g.listening() and check(pid) and g.verify(g.PORT),
                          "升级后未通过控制器、规则或连通性验收。")
            g.require(g.ctl("is-active", g.TIMER) == "active" and g.owner() == pid
                      and g.digest(g.private(g.BACKUP)) == state["original"]
                      and g.digest(g.private(g.FILE)) == new_hash and g.read() == pending,
                      "验收期间配置或保护状态变化。")
            g.put(dict(state, candidate=new_hash, chat=True, api=True), "active")
        except BaseException:
            if g.read() == pending:
                g.restore(pending)
            raise
