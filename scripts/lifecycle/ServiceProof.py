"""Finite test workload. One held child per synthetic service, no discovery or live clients."""
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

package = Path(sys.argv[1]).resolve(strict=True)
role = sys.argv[2]
if role not in ('Proxy', 'Pac', 'Forward') or not sys.flags.isolated:
    raise ValueError
sys.path.insert(0, str(package / 'scripts'))
from pac_transport import PacService, verified_body
from pac_transport.receipt import desktop_reply
from pac_transport.uu import UuGate, Binding, Provider, Refresh

PIN = '642BC00F39F319AF801220E4E65910889BCB79112A0C7BF5263ACB53A8B74D20'
clock = dict(mono_ms=0, wall_ms=1800000000000)
approvals = {PIN}
service = None
if role == 'Pac':
    result = subprocess.run([str(package / 'DshProxy.Cli.exe'), 'pac-build', '--port', '49191', '--json'],
                            cwd=package, input=b'', capture_output=True, timeout=8, check=True)
    base = verified_body(result.stdout, port=49191, approved=approvals)
    path = r'Q:\Fixture\1.0\x64\Relay.exe'
    gate = UuGate(approved_paths=[path])
    service = PacService(base, approvals, desktop=lambda body: gate.desktop(body, **clock))


def require(ok):
    if not ok:
        raise ValueError('fixture mismatch')


def bind():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.settimeout(2)
    s.bind(('127.0.0.1', 0))
    require(s.getsockname()[1] > 1023)
    s.listen(1)
    return s


def pair(listener):
    client = socket.socket()
    client.settimeout(2)
    client.connect(listener.getsockname())
    peer, address = listener.accept()
    require(address == client.getsockname())
    peer.settimeout(2)
    return client, peer


def read(s, size):
    value = bytearray()
    while len(value) < size:
        packet = s.recv(size-len(value))
        require(packet)
        value.extend(packet)
    return bytes(value)


def transfer(listener, origin):
    # No address from the wire is resolved or dialled. Verify a body beyond CONNECT.
    client, peer = pair(listener)
    with client, peer:
        if role == 'Proxy':
            request = b'CONNECT sink.invalid:443 HTTP/1.0\r\n\r\n'
            client.sendall(request)
            require(read(peer, len(request)) == request)
        upstream, sink = pair(origin)
        with upstream, sink:
            if role == 'Proxy':
                header = b'HTTP/1.0 200 OK\r\n\r\n'
                peer.sendall(header)
                require(read(client, len(header)) == header)
            nonce = secrets.token_bytes(32)
            client.sendall(nonce)
            upstream.sendall(read(peer, 32))
            require(read(sink, 32) == nonce)
            reply = role.encode() + nonce
            sink.sendall(reply)
            peer.sendall(read(upstream, len(reply)))
            require(read(client, len(reply)) == reply)
    return 'Ok'


def activate():
    binding = Binding('engine-test', 'work-test', 'file-test', 'provider-test')
    ticket = gate.begin(binding, **clock)
    candidate = gate.offer(ticket, **clock, verified=True, instance='relay-test', node='node-test',
                           generation=1, driver=True, paths=[path], tcp=[('23.23.6.33', 20000)])
    def sample(n):
        return Provider(binding, 'File', 'Classical', 1, n, format='TextRule')
    status = gate.confirm(candidate, **clock, round_id=candidate.round_id, generation=candidate.generation,
                          file_before=candidate.sha256, file_after=candidate.sha256, before=sample(10),
                          refresh=Refresh(binding, 204), after=sample(11))
    require(status.mode == 'active' and status.file_confirmed and status.assurance == 'engine_digest_unavailable')


def pac_read(listener, mobile=False):
    client, peer = pair(listener)
    with client:
        name = b'mobile' if mobile else b'proxy'
        version = gate.status(**clock).version.encode()
        client.sendall(b'GET /'+name+b'.pac?v='+version+b' HTTP/1.0\r\n\r\n')
        require(service.submit(peer))
        with client.makefile('rb') as reader:
            data = reader.read(140000)
        headers, body = data.split(b'\r\n\r\n', 1)
        require(headers.startswith(b'HTTP/1.0 200 OK\r\n'))
        require(headers.split(b'\r\n').count(b'X-LocalProxy-PAC: 2') == 1)
        require((b'Content-Length: %d' % len(body)) in headers.split(b'\r\n'))
        return body


def probe(listener, command):
    if command == 'active':
        activate()
    elif command == 'expire':
        clock['mono_ms'] += 5000
        clock['wall_ms'] += 5000
    body = pac_read(listener)
    args = dict(static=base, approved=approvals, gate=gate, **clock, code=200, tag='2', body=body)
    require(desktop_reply(**args) == 'Ok')
    require(desktop_reply(**{**args, 'body': body + b' '}) == 'Failed')
    require(desktop_reply(**{**args, 'tag': '1'}) == 'Failed')
    require(desktop_reply(**{**args, 'approved': set()}) == 'Unknown')
    require(desktop_reply(**{**args, 'code': 204}) == 'Failed')
    require(desktop_reply(**{**args, 'body': None}) == 'Unknown')
    if command == 'active':
        require(body != base and pac_read(listener, True) == base)
        require(desktop_reply(**{**args, 'body': base}) == 'Failed')
        probe.previous = body
    if command == 'expire':
        require(body == base and desktop_reply(**{**args, 'body': probe.previous}) == 'Failed')
    return 'Ok', 'dynamic' if body != base else 'static'


try:
    with bind() as listener, bind() as origin:
        start = time.monotonic()
        print(role, flush=True)
        for number in range(1, 301):
            command = sys.stdin.readline(40).strip()
            if not command or command == 'exit':
                break
            require(time.monotonic()-start < 120 and command in ('capture', 'active', 'expire'))
            if role == 'Pac':
                reply, mode = probe(listener, command)
            else:
                reply, mode = transfer(listener, origin), 'stream'
            print(json.dumps(dict(role=role, number=number, reply=reply, mode=mode)), flush=True)
finally:
    if service:
        service.close()
