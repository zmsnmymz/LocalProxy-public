import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lp_mcp import MAX_LINE, serve


def rpc(method, rid=None, **params):
    obj = {"jsonrpc": "2.0", "method": method, "params": params}
    if rid is not None:
        obj["id"] = rid
    return json.dumps(obj).encode() + b"\n"


INIT = rpc("initialize", 0, protocolVersion="2025-06-18")
READY = rpc("notifications/initialized")
STATUS = rpc("tools/call", 1, name="status")


class McpTests(unittest.TestCase):
    def setUp(self):
        self.status = Mock(return_value={"ready": True})
        self.explain = Mock(return_value={"route": "直连"})

    def session(self, data):
        inp = io.TextIOWrapper(io.BytesIO(data))
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "stdin", inp), patch.object(sys, "stdout", out), \
                patch.object(sys, "stderr", err), patch.object(out, "flush") as flush:
            self.assertEqual(serve(self.status, self.explain), 0)
            replies = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual(flush.call_count, len(replies))
        self.assertEqual(err.getvalue(), "")
        self.assertTrue(all(msg["jsonrpc"] == "2.0" for msg in replies))
        return replies

    def test_read_only_tools(self):
        call = rpc("tools/call", "r", name="explain_route", arguments={"domain": "example.org"})
        init, tools, status, route = self.session(INIT + READY + rpc("tools/list", 2) + STATUS + call)
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(init["result"]["serverInfo"]["version"], "1.2.0-linux")
        entries = tools["result"]["tools"]
        self.assertEqual([t["name"] for t in entries], ["status", "explain_route"])
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in entries))
        self.assertEqual(route["id"], "r")
        self.assertEqual(json.loads(route["result"]["content"][0]["text"]), {"route": "直连"})
        self.assertEqual(json.loads(status["result"]["content"][0]["text"]), {"ready": True})
        self.status.assert_called_once_with()
        self.explain.assert_called_once_with("example.org")

    def test_session_order_and_notifications(self):
        replies = self.session(READY + STATUS + INIT + STATUS + READY + INIT +
                               rpc("tools/call", name="status") + rpc("unknown", 3))
        self.assertEqual([r["error"]["code"] for r in replies if "error" in r],
                         [-32600, -32600, -32600, -32601])
        self.assertEqual(len(replies), 5)
        self.status.assert_not_called()
        self.assertIn("error", self.session(STATUS)[0])

    def test_bad_calls_cannot_dispatch(self):
        calls = [("apply_changes", {}), ("status", {"extra": True}), ("status", []),
                 ("explain_route", {}), ("explain_route", {"domain": 7}),
                 ("explain_route", {"domain": "example.org", "extra": True}),
                 ("explain_route", {"domain": "https://example.org/"})]
        frames = b"".join(rpc("tools/call", 1, name=n, arguments=a) for n, a in calls)
        errors = self.session(INIT + READY + frames)[1:]
        self.assertEqual([r["error"]["code"] for r in errors], [-32602] * len(calls))
        self.status.assert_not_called()
        self.explain.assert_not_called()

    def test_generic_errors_and_recovery(self):
        self.status.side_effect = [ValueError("private data"), {"key": object()}]
        malformed = b'bad private data\n\xff\n{"id":1,"id":2}\n[]\n'
        replies = self.session(INIT + READY + malformed + STATUS * 2 + rpc("ping", "end"))
        self.assertNotIn("private data", str(replies))
        self.assertEqual([r["error"]["code"] for r in replies[1:-1]],
                         [-32700, -32700, -32700, -32600, -32603, -32603])
        self.assertEqual(replies[-1]["result"], {})

    def test_oversized_frame_drained_and_boundary_preserved(self):
        over = b" " * (MAX_LINE + 2) + STATUS
        bound = rpc("ping", 1).rstrip().ljust(MAX_LINE) + b"\r\n"
        replies = self.session(INIT + READY + over + bound + rpc("ping", 2).rstrip())
        self.assertEqual([r["id"] for r in replies], [0, 1, 2])
        self.status.assert_not_called()


if __name__ == "__main__":
    unittest.main()
