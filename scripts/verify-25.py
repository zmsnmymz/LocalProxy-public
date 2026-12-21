"""Offline regression only. Use a freshly extracted, verified release."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import sys
from threading import Barrier
from time import monotonic

# Synthetic test pins from the approved compiler baseline, never the file under test.
pin = '642BC00F39F319AF801220E4E65910889BCB79112A0C7BF5263ACB53A8B74D20'
old_pin = '66F6E84821FCF27307258F362CCB5DEB4DB0C9B181FFE9BD33A2FD84BD99A96A'
extra_pin = '894A82901BA29C428AA876F6B37F790CE6B471F8245A787161DD7FC447950968'
min_pin = '2026D1D827FE80526274987490E930A0DD421A565B345FFC305A10616ED9E0FB'
overlay = b'{"schema":1,"rules":[' \
    b'{"match":"exact","host":"asset.example.test","desktop":"F","phone":"D"},' \
    b'{"match":"suffix","host":"example.test","desktop":"D","phone":"F"},' \
    b'{"match":"exact","host":"override.qq.com","desktop":"F","phone":"F"},' \
    b'{"match":"suffix","host":"cn","desktop":"D","phone":"D"}]}'
local, other = '127.0.0.1', '127.0.0.2'
counts = {}


def template_constants(default):
    """Build time only. Input must be a reviewed, overlay-free default compiler output."""
    lines = default.split(b'\n', 7)
    prefix = b'var RULES = ['
    if len(lines) != 8 or not lines[5].startswith(prefix) or lines[6] != b'var CN = "FF";':
        raise ValueError('template format')
    rules = lines[5][len(prefix):]
    return len(rules), sha256(b'\n'.join([*lines[1:5], rules, lines[7]])).hexdigest()


def invoke(package, args, data=None):
    exe = package / 'DshProxy.Cli.exe'
    r = subprocess.run([str(exe), 'pac-build', *args], input=data or b'',
                       capture_output=True, timeout=12, cwd=package)
    if r.stderr:
        raise AssertionError('unexpected stderr')
    return r.returncode, r.stdout


def check(group, result):
    if not result:
        raise AssertionError((group, counts.get(group, 0) + 1))
    counts[group] = counts.get(group, 0) + 1


def pair(listener, peer):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(4)
    client.bind((peer, 0))
    client.connect(listener.getsockname())
    return client, listener.accept()[0]


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--previous', type=Path)
    opts = parser.parse_args()
    package = opts.package.resolve(strict=True)
    sys.path.insert(0, str(package / 'scripts'))
    from pac_transport import PacService, accepted, verified_body, lp_pac
    check('module', Path(lp_pac.__file__).resolve() == package / 'scripts/pac_transport/lp_pac.py')

    def compare(args, data=None, status=0):
        result = invoke(package, args, data)
        check('cli', result[0] == status)
        if opts.previous:
            check('equal', result == invoke(opts.previous.resolve(strict=True), args, data))
        return result[1]

    def build(port, expected, rules=None):
        args = ['--port', str(port), '--json'] + ([] if rules is None else ['--overlay-stdin'])
        raw = compare(args, rules)
        body = verified_body(raw, approved={expected}, port=port, overlay=rules is not None)
        check('bytes', sha256(body).hexdigest().upper() == expected)
        return body, raw

    base, raw = build(49191, pin)
    prior, old_raw = build(65535, old_pin)
    extra, extra_raw = build(49191, extra_pin, overlay)
    build(1024, min_pin)
    check('repeat', build(49191, pin)[1] == raw)
    check('repeat', build(49191, extra_pin, overlay)[1] == extra_raw)
    check('template', template_constants(base) == (lp_pac._BUILTINS, lp_pac._FIXED))
    for args in ([], ['--port','1023','--json'], ['--port','49191','--json','--json']):
        compare(args, status=2)
    failure = compare(['--port','49191','--json','--overlay-stdin'], b'{}', status=2)

    def reject(value, **kw):
        params = dict(approved={pin}, port=49191)
        params.update(kw)
        try:
            verified_body(value, **params)
        except ValueError as exc:
            check('reject', str(exc) == 'invalid or unapproved PAC receipt' and exc.__context__ is None)
            return
        raise AssertionError('unexpected approval')

    reject(raw, approved={old_pin})
    reject(raw, approved=set())
    reject(raw, port=True)
    reject(raw, port=65535)
    reject(old_raw, port=65535)
    reject(extra_raw, approved={extra_pin})
    reject(failure)
    reject(raw.replace(b'"ok":true', b'"ok":1'))
    reject(raw.replace(b'"ok":true', b'"ok":true,"ok":true'))
    reject(b'\xff')
    reject(b' '*98305)
    for key, value in (('bytes',True),('bytes',len(base)-1),('sha256',old_pin),
                       ('overlay',0),('pacBase64','!'),('port','49191')):
        receipt = json.loads(raw)
        receipt['data'][key] = value
        reject(json.dumps(receipt).encode())
    receipt = json.loads(raw)
    receipt['data']['port'] = 65535
    reject(json.dumps(receipt).encode(), port=65535)

    anchor = b'host = host.toLowerCase();'
    marked = base.replace(anchor, anchor + b'\n  /* temporary fixture */')
    mobile = base.replace(b'PROXY 127.0.0.1:', b'PROXY 127.0.0.2:')
    check('static', accepted(base, {pin}))
    check('static', accepted(prior, frozenset([old_pin, pin])))
    check('static', accepted(extra, {extra_pin.lower()}))
    check('static', not accepted(prior, {pin}))
    check('static', not accepted(base, set()))
    for data in (base+b'\xff', base+b' '*65536, marked, base+b'PROXY 127.0.0.1:1234',
                 base.replace(anchor, anchor+b'\n  var t = Date.now();'), mobile):
        check('static', not accepted(data, {sha256(data).hexdigest()}))

    calls = []
    def host(data):
        calls.append(True)
        if data == prior:
            raise ValueError('fixture')
        if data == extra:
            return b'incomplete'
        return marked

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, ExitStack() as stack:
        listener.bind((other, 0))
        check('bind', listener.getsockname()[1] > 1023)
        listener.settimeout(4)
        listener.listen(2)
        service = PacService(base, {pin}, host)
        stack.callback(service.close)

        def receive(client, expected, code=200):
            with client.makefile('rb') as stream:
                header, _, body = stream.read(150000).partition(b'\r\n\r\n')
            lines = header.split(b'\r\n')
            check('receipt', header.startswith(b'HTTP/1.0 %d ' % code) and body == expected
                  and b'Connection: close' in lines and b'Content-Length: %d' % len(body) in lines
                  and b'Cache-Control: no-cache' in lines and lines.count(b'X-LocalProxy-PAC: 2') == (code == 200)
                  and b'sample.invalid' not in header and b'fixture' not in header and b'?' not in header)

        def get(peer, url, expected, code=200, method=b'GET'):
            client, conn = pair(listener, peer)
            with client:
                check('admit', service.submit(conn))
                client.sendall(method+b' '+url+b' HTTP/1.1\r\nHost: sample.invalid\r\nCookie: fixture=test\r\n\r\n')
                receive(client, expected, code)

        for suffix in (b'', b'?v=1234567890', b'?v=1234567890123'):
            get(local, b'/proxy.pac'+suffix, marked)
            get(other, b'/proxy.pac'+suffix, base)
            get(local, b'/mobile.pac'+suffix, mobile)
            get(other, b'/mobile.pac'+suffix, mobile)
        get(local, b'/proxy.pac?v=12345678901', b'', 404)
        get(local, b'/mobile.pac?fixture=test', b'', 404)
        get(local, b'/proxy.pac', b'', 405, b'HEAD')
        check('callback', len(calls) == 3)
        try:
            service.update(prior, {pin})
            raise AssertionError('unexpected update')
        except ValueError:
            pass
        get(other, b'/proxy.pac', base)
        service.update(prior, {old_pin})
        get(local, b'/proxy.pac', prior)
        service.update(extra, {extra_pin})
        get(local, b'/proxy.pac', extra)
        check('callback', len(calls) == 5)

        # Ordinary accepted connections scheduled before their request, then host closure.
        service.close()
        gate = Barrier(13, timeout=3)
        def concurrent(data):
            gate.wait()
            return marked

        service = PacService(base, {pin}, concurrent)
        stack.callback(service.close)
        check('bounds', [lane[2] for lane in service._lanes] == [4, 16])
        for slot in range(5):
            client, conn = pair(listener, other)
            stack.enter_context(client)
            check('slots', service.submit(conn) == (slot < 4))
        batch = []
        for _ in range(12):
            client, conn = pair(listener, local)
            batch.append(stack.enter_context(client))
            check('admit', service.submit(conn))
            client.sendall(b'GET /proxy.pac HTTP/1.0\r\n\r\n')
        gate.wait()  # all 12 desktop requests entered the callback at the same time
        for client in batch:
            receive(client, marked)
        check('parallel', len(batch) == 12)
        start = monotonic()
        service.close()
        elapsed = monotonic()-start
        check('close', elapsed < 1.5)
        client, conn = pair(listener, local)
        with client:
            check('close', not service.submit(conn) and conn.fileno() < 0)
        check('close', all(not live for _, live, _ in service._lanes))

    print('parallel=12/12 reserved-other=4 close-ms=%d' % round(elapsed*1000))
    print('PASS', sum(counts.values()), ' '.join('%s=%s' % i for i in counts.items()))


if __name__ == '__main__':
    run()
