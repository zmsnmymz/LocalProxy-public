"""Compile LocalProxy's shared desktop policy without resolving any names."""
import ipaddress
import json
from pathlib import Path
import re
from typing import NamedTuple

_ROOT = Path(__file__).resolve().parents[1]
_POLICY = _ROOT / "fixtures/policy.json"
_CORE = _ROOT / "src/Core"
_PROTECTED = {"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
              "auth0.com", "sora.com"}
_LOCAL = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
          "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMBER = r"(?:0x[a-f0-9]+|[0-9]+)"


def _host(value: str):
    """Follow Core/Host.cs, accepting an optional port and bracketed IPv6."""
    if not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,320}", value) or "%" in value:
        raise ValueError("主机名无效")
    name = value.lower()
    bracket = name.startswith("[")
    if bracket or name.count(":") == 1:
        form = r"\[([a-f0-9:.]+)\](?::([0-9]{1,5}))?" if bracket else r"([^:]+):([0-9]{1,5})"
        match = re.fullmatch(form, name)
        if not match or (match[2] and not 1 <= int(match[2]) <= 65535):
            raise ValueError("主机或端口无效")
        name = match[1]
    if bracket or ":" in name:
        ip = ipaddress.IPv6Address(name)
        ip = ip.ipv4_mapped or ip
        return str(ip), ip
    name = name.removesuffix(".")
    if re.fullmatch(r"[0-9.]+", name):
        return name, ipaddress.IPv4Address(name)
    if (len(name) > 253 or re.fullmatch(_NUMBER + r"(?:\." + _NUMBER + r"){0,3}", name)
            or not all(_LABEL.fullmatch(label) for label in name.split("."))):
        raise ValueError("域名无效")
    return name, None


def _unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("策略字段重复")
    return values


def _policy() -> list[dict]:
    """Validate the v2 fixture before interpolating it into either output."""
    data = json.loads(_POLICY.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if (not isinstance(data, dict) or set(data) != {"schema", "rules", "revision"}
            or type(data["schema"]) is not int or data["schema"] != 2
            or not isinstance(data["revision"], str)
            or not re.fullmatch(r"[a-z0-9.-]{1,40}", data["revision"])
            or not isinstance(data["rules"], list) or not 1 <= len(data["rules"]) <= 300):
        raise ValueError("策略版本或规则数量无效")
    rules = data["rules"]
    ids, suffixes, exact = set(), set(), set()
    last = 0
    for row in rules:
        fields = {"id", "priority", "service", "exact", "domains", "desktop", "phone", "core"}
        if (not isinstance(row, dict) or set(row) != fields
                or not isinstance(row["id"], str) or not re.fullmatch(r"[A-Z][A-Z0-9-]{0,30}", row["id"])
                or row["id"] in ids or type(row["priority"]) is not int or not last < row["priority"] < 9999
                or not isinstance(row["service"], str) or not 1 <= len(row["service"]) <= 60
                or type(row["exact"]) is not bool
                or not isinstance(row["domains"], list) or not 1 <= len(row["domains"]) <= 128
                or row["desktop"] not in ("P", "D", "F") or row["phone"] not in ("P", "D", "F")
                or row["core"] not in ("Dedicated", "General", "Direct", "Download", "Regional")):
            raise ValueError("规则字段、优先级或动作无效")
        ids.add(row["id"])
        last = row["priority"]
        for domain in row["domains"]:
            name, ip = _host(domain)
            if (ip or name != domain or ("." not in name and name != "goog")
                    or (row["exact"] and name in exact)
                    or any(name == d or name.endswith("." + d) for d in suffixes)):
                raise ValueError("规则域名无效、重复或被遮盖")
            (exact if row["exact"] else suffixes).add(name)
    first = rules[0]
    if (first["id"] != "AI" or first["exact"] or first["core"] != "Dedicated"
            or first["desktop"] != "P" or first["phone"] != "P"
            or not _PROTECTED.issubset(first["domains"])):
        raise ValueError("AI 保护规则不可降级")
    return rules


class _Rule(NamedTuple):
    kind: str
    value: str
    target: str
    reason: str

    def line(self) -> str:
        if self.kind == "MATCH":
            return f"MATCH,{self.target}"
        flag = ",no-resolve" if self.kind.startswith("IP-") else ""
        return f"{self.kind},{self.value},{self.target}{flag}"

    def matches(self, host, ip) -> bool:
        if self.kind == "MATCH":
            return True
        if self.kind.startswith("IP-"):
            return ip is not None and ip in ipaddress.ip_network(self.value)
        if ip is not None:
            return False
        if self.kind == "DOMAIN-REGEX":
            return re.fullmatch(self.value, host) is not None
        return host == self.value or (self.kind == "DOMAIN-SUFFIX" and host.endswith("." + self.value))


def _target(row: dict) -> str:
    # HTTP_PROXY skips the desktop PAC. Preserve explicit download overrides
    # when folding the desktop exceptions into the core policy.
    if row["core"] == "Dedicated":
        return "LP-AI"
    if row["core"] == "Download":
        return "LP-DOWNLOAD"
    if row["desktop"] == "D" or row["core"] in ("Direct", "Regional"):
        return "DIRECT"
    return "LP-WEB"


def _routes():
    rules = _policy()
    for domain in rules[0]["domains"]:
        yield _Rule("DOMAIN-SUFFIX", domain, "LP-AI", "AI 专用组，禁止直连回退")
    for network in _LOCAL:
        kind = "IP-CIDR6" if ":" in network else "IP-CIDR"
        yield _Rule(kind, network, "DIRECT", "环回、私网或链路本地地址")
    for suffix in ("localhost", "lan", "local", "home.arpa"):
        yield _Rule("DOMAIN-SUFFIX", suffix, "DIRECT", "本地名称")
    yield _Rule("DOMAIN-REGEX", "^[a-z0-9-]+$", "DIRECT", "局域网单标签主机")
    for row in rules[1:]:
        target = _target(row)
        for domain in row["domains"]:
            yield _Rule("DOMAIN" if row["exact"] else "DOMAIN-SUFFIX", domain, target, row["service"])
    yield _Rule("DOMAIN-SUFFIX", "cn", "DIRECT", "其余 .cn 域名")
    yield _Rule("MATCH", "", "LP-WEB", "其余流量走网页代理")


def build_rules() -> list[str]:
    return [rule.line() for rule in _routes()]


def explain(host: str) -> dict[str, str]:
    """Return the first matching emitted rule, without a DNS lookup or probe."""
    name, ip = _host(host)
    hit = next(rule for rule in _routes() if rule.matches(name, ip))
    return {"host": name, "target": hit.target, "rule": hit.line(), "reason": hit.reason}


def render_pac(port: int, *, routed: bool = False) -> str:
    """Default to StaticPac.Compile(port). Routed desktop clients use D/P only.

    A local bypass skips Mihomo entirely. The template handles valid bare
    names and private literals itself, but sends malformed hosts to the
    proxy even when they resemble local addresses. Neither path resolves DNS.
    """
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("PAC 端口须在 1024 到 65535 之间")
    rules = _policy()
    if type(routed) is not bool:
        raise ValueError("routed 须为布尔值")
    rows = []
    for row in rules[1:]:
        desktop = row["desktop"]
        if routed:
            desktop = "D" if _target(row) == "DIRECT" else "P"
        rows.append([row["exact"], row["domains"], desktop + row["phone"]])
    if routed:
        # The shared JS already recognizes .local and .lan. The two other
        # local suffixes default to F on the original phone path.
        rows.append([False, ["localhost", "home.arpa"], "DF"])
    return "\n".join([
        f'var ONLY = "PROXY 127.0.0.1:{port}";',
        'var DIRECT = "DIRECT";',
        'var FALLBACK = ONLY + "; DIRECT";',
        'var PHONE = ONLY.split(" ")[1].split(".")[0] !== "127";',
        'var PROTECTED = ' + json.dumps(rules[0]["domains"], separators=(",", ":")) + ';',
        'var RULES = ' + json.dumps(rows, separators=(",", ":")) + ';',
        'var CN = "DF";' if routed else 'var CN = "FF";',
        # Public IPs and unmatched names use FALLBACK in the shared template.
        *(["if (!PHONE) FALLBACK = ONLY;"] if routed else []),
        (_CORE / "pac-address.js").read_text(encoding="utf-8").rstrip(),
        (_CORE / "static-pac.js").read_text(encoding="utf-8").rstrip(),
        "",
    ])
