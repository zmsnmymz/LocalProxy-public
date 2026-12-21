"""Embed in the existing IPv4 accept path. No listener, files, URL logging or startup."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from hashlib import sha256
from ipaddress import IPv4Address
import re
import socket
from threading import Lock
from time import monotonic

# V2 0.24.0 d2. The approved SHA covers ALL bytes. Also pin the executable
# template, AI header and built-in rules, leaving only declared data slots.
_FIXED = "067afed448b7f9d7afe9ad284bad137a0beb9f1c9591ce55239b8feb014fdc77"
_BUILTINS = 3939  # bytes from the first built-in row through the closing ];
_OVERLAY = re.compile(rb'(?:\[(?:true|false),\["(?=[0-9.]*[a-z-])[a-z0-9.-]{1,253}"\],"[DF]{2}"\],){0,256}')
_PROXY = b"PROXY 127.0.0.1:"
_ANCHOR = b"host = host.toLowerCase();"
_ROUTE = re.compile(rb'/(proxy|mobile)\.pac(?:\?v=[0-9]{10}(?:[0-9]{3})?)?')
_LIMIT = 65536
_HEADERS = 8192
_READ, _WRITE = 2.0, 2.0


def accepted(body, approved):
    """Only the byte-exact, approved static V2 template may enter the cache."""
    if type(body) is not bytes or not 0 < len(body) <= _LIMIT or not body.isascii():
        return False
    if type(approved) not in (set, frozenset) or not 1 <= len(approved) <= 16:
        return False
    pins = approved.copy()
    if not all(type(h) is str and re.fullmatch('[0-9A-Fa-f]{64}', h) for h in pins):
        return False
    if sha256(body).hexdigest() not in {h.lower() for h in pins}:
        return False
    lines = body.split(b'\n', 7)
    if len(lines) != 8 or body.count(b'PROXY ') != 1 or body.count(_ANCHOR) != 1:
        return False
    port = re.fullmatch(rb'var ONLY = "PROXY 127\.0\.0\.1:([1-9][0-9]{3,4})";', lines[0])
    if not port or not 1024 <= int(port[1]) <= 65535:
        return False
    prefix = b'var RULES = ['
    if not lines[5].startswith(prefix) or not re.fullmatch(rb'var CN = "[DF]{2}";', lines[6]):
        return False
    rules = lines[5][len(prefix):]
    fixed = b'\n'.join([*lines[1:5], rules[-_BUILTINS:], lines[7]])
    return sha256(fixed).hexdigest() == _FIXED and _OVERLAY.fullmatch(rules[:-_BUILTINS]) is not None


def _desktop(body, callback):
    # Trusted host code only. Accept an insertion after the protected-domain check.
    if callback is not None:
        try:
            value = callback(body)
            at = body.index(_ANCHOR) + len(_ANCHOR)
            if (type(value) is bytes and len(body) <= len(value) <= 2 * _LIMIT
                    and value.startswith(body[:at]) and value.endswith(body[at:])
                    and value.count(b'PROXY ') == 1 and value.count(_ANCHOR) == 1 and b'\0' not in value):
                value.decode('utf-8')
                return value
        except Exception:
            pass
    return body


def _read(conn, deadline):
    data = bytearray()
    while len(data) < _HEADERS:
        left = deadline - monotonic()
        if left <= 0:
            raise TimeoutError
        conn.settimeout(left)
        chunk = conn.recv(_HEADERS - len(data))
        if not chunk:
            return 400, None
        data.extend(chunk)
        if b'\r\n\r\n' in data:
            fields = data.partition(b'\r\n')[0].split(b' ')
            if len(fields) != 3 or fields[2] not in (b'HTTP/1.0', b'HTTP/1.1'):
                return 400, None
            if fields[0] != b'GET':
                return 405, None
            match = _ROUTE.fullmatch(fields[1])
            return (200, match[1]) if match else (404, None)
    return 400, None


def _reply(conn, code, body):
    reason = {200: b'OK', 400: b'Bad Request', 404: b'Not Found', 405: b'Method Not Allowed'}[code]
    tag = b'X-LocalProxy-PAC: 2\r\n' if code == 200 else b''
    head = (b'HTTP/1.0 %d %s\r\nConnection: close\r\nCache-Control: no-cache\r\n%s'
            b'Content-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\n\r\n')
    conn.settimeout(_WRITE)
    conn.sendall(head % (code, reason, tag, len(body)) + body)


class PacService:
    """Use one per existing server. Call submit before any per-client dispatch."""

    def __init__(self, body, approved, desktop=None):
        if desktop is not None and not callable(desktop):
            raise ValueError('invalid callback')
        self._lock = Lock()
        self._closed = False
        self._desktop = desktop
        self.update(body, approved)
        # No per-request thread creation or unbounded admission. Only the exact
        # desktop peer can use its 16 slots. Pools create threads on first use.
        self._lanes = [(ThreadPoolExecutor(n), set(), n) for n in (4, 16)]

    def update(self, body, approved):
        if not accepted(body, approved):
            raise ValueError('unapproved static PAC')
        with self._lock:
            if self._closed:
                raise RuntimeError('closed')
            self._body = body

    def submit(self, conn):
        """Consume an accepted socket even on refusal. No response writes on this thread."""
        try:
            if conn.family == socket.AF_INET:
                local = conn.getpeername()[0] == '127.0.0.1'
                pool, live, limit = self._lanes[int(local)]
                with self._lock:
                    if not self._closed and len(live) < limit:
                        live.add(conn)
                        try:
                            pool.submit(self._serve, conn, local, live, monotonic() + _READ)
                            return True
                        except RuntimeError:
                            live.discard(conn)
        except OSError:
            pass
        with suppress(OSError):
            conn.close()
        return False

    def _serve(self, conn, local, live, deadline):
        try:
            code, path = _read(conn, deadline)
            with self._lock:
                if self._closed:
                    return
                static = self._body
            body = _desktop(static, self._desktop) if local and path == b'proxy' else static
            with self._lock:
                if self._closed:
                    return
                if static is not self._body:  # reload during a callback: discard the old insertion
                    body = self._body
            if path == b'mobile':
                address = IPv4Address(conn.getsockname()[0])
                body = body.replace(_PROXY, b'PROXY ' + str(address).encode('ascii') + b':', 1)
            _reply(conn, code, body if path else b'')
        except OSError:
            pass
        finally:
            with suppress(OSError):
                conn.close()
            with self._lock:
                live.discard(conn)

    def close(self, wait=True):
        """Stop admission, interrupt socket I/O, optionally join workers outside callbacks."""
        with self._lock:
            self._closed = True
            sockets = [s for _, live, _ in self._lanes for s in live]
        for conn in sockets:
            with suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
            # On Windows shutdown alone may leave a timed receive waiting for its deadline.
            with suppress(OSError):
                conn.close()
        for pool, _, _ in self._lanes:
            pool.shutdown(wait=wait)
