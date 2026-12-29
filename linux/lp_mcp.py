"""Optional, read-only MCP transport. Callbacks supply safe, local summaries."""

import json
import sys
from collections.abc import Callable

MAX_LINE = 64 * 1024
_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_TOOLS = [
    {
        "name": name,
        "description": description,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "additionalProperties": False,
                        "properties": props, "required": list(props)},
    }
    for name, description, props in (
        ("status", "读取主代理和独立代理的状态、脱敏连接统计及节点延迟。", {}),
        ("explain_route", "离线解释域名分流规则，不访问目标。",
         {"domain": {"type": "string", "minLength": 1, "maxLength": 253}}),
    )
]


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _reject_constant(_):
    raise ValueError


def _error(code, message):
    return {"error": {"code": code, "message": message}}


def _invoke(params, status, explain):
    name, args = params.get("name"), params.get("arguments", {})
    invalid = _error(-32602, "Invalid params")
    if not isinstance(args, dict):
        return invalid
    if name == "status" and not args:
        callback, values = status, ()
    elif name == "explain_route" and args.keys() == {"domain"}:
        host = args["domain"]
        if (not isinstance(host, str) or not 1 <= len(host) <= 253
                or not host.isprintable() or any(c.isspace() or c in "/\\?#@" for c in host)):
            return invalid
        callback, values = explain, (host,)
    else:
        return invalid
    try:
        data = callback(*values)
        if not isinstance(data, dict):
            raise TypeError
        text = json.dumps(data, ensure_ascii=False, allow_nan=False)
    except Exception:
        return _error(-32603, "Internal error")
    return {"result": {"content": [{"type": "text", "text": text}],
                       "isError": data.get("ok") is False}}


def _lines(stream):
    # Drain an oversized frame before reading the next message.
    discard = False
    while raw := stream.readline(MAX_LINE + 2):
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if discard or len(raw.removesuffix(b"\n").removesuffix(b"\r")) > MAX_LINE:
            discard = not raw.endswith(b"\n")
        elif raw.strip():
            yield raw


def serve(status: Callable[[], dict], explain: Callable[[str], dict]) -> int:
    """Handle one stdio session, without opening sockets or launching a process."""
    negotiated = ready = False

    def dispatch(req):
        nonlocal negotiated, ready
        if (not isinstance(req, dict) or req.get("jsonrpc") != "2.0"
                or not isinstance(req.get("method"), str)
                or ("id" in req and type(req["id"]) not in (int, str))):
            return None, _error(-32600, "Invalid request")

        method, params = req["method"], req.get("params", {})
        if "id" not in req:
            if negotiated and method == "notifications/initialized" and isinstance(params, dict):
                ready = True
            return None, None

        rid = req["id"]
        if not isinstance(params, dict):
            return rid, _error(-32602, "Invalid params")
        if method == "ping":
            return rid, {"result": {}}
        if method == "initialize":
            if negotiated:
                return rid, _error(-32600, "Invalid session state")
            version = params.get("protocolVersion")
            if not isinstance(version, str):
                return rid, _error(-32602, "Invalid params")
            negotiated = True
            return rid, {"result": {
                "protocolVersion": version if version in _PROTOCOLS else _PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "localproxy-linux-mcp", "version": "1.1.0-linux"},
            }}
        if not ready and method in ("tools/list", "tools/call"):
            return rid, _error(-32600, "Invalid session state")
        if method == "tools/list":
            return rid, {"result": {"tools": _TOOLS}}
        if method == "tools/call":
            return rid, _invoke(params, status, explain)
        return rid, _error(-32601, "Method not found")

    try:
        for raw in _lines(getattr(sys.stdin, "buffer", sys.stdin)):
            try:
                req = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique,
                                 parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                rid, reply = None, _error(-32700, "Parse error")
            else:
                rid, reply = dispatch(req)
            if reply is not None:
                print(json.dumps({"jsonrpc": "2.0", "id": rid, **reply}), flush=True)
    except (OSError, ValueError):
        return 1
    return 0
