"""0.26 isolated regression. The only network destinations are sockets owned by this test."""
import argparse
import copy
from dataclasses import replace
from hashlib import sha256
import itertools
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

ARGS = argparse.ArgumentParser()
ARGS.add_argument('--package', type=Path, required=True)
PKG = ARGS.parse_args().package.resolve(strict=True)
sys.path.insert(0, str(PKG / 'scripts'))
from pac_transport import PacService, verified_body
from pac_transport.uu import Binding, Provider, Refresh, UuGate, EMPTY_PAYLOAD

PIN = '642BC00F39F319AF801220E4E65910889BCB79112A0C7BF5263ACB53A8B74D20'
cli = subprocess.run([str(PKG/'DshProxy.Cli.exe'), 'pac-build', '--port', '49191', '--json'],
                     cwd=PKG, input=b'', capture_output=True, timeout=10, check=True)
BASE = verified_body(cli.stdout, approved={PIN}, port=49191)
PHONE = BASE.replace(b'PROXY 127.0.0.1:', b'PROXY 192.0.2.25:')
P = r'Q:\Fixture\2.5.0\x64\Relay.exe'
Q = r'Q:\Fixture\2.5.0\x86\Peer.exe'
B = Binding('session-one','fixture-root','fixture-source','fixture-provider')
# Public-shaped synthetic numbers are strings for PAC evaluation. They are never dialled.
A = str(IPv4Address((23 << 24) + 0x170621))
Z = str(IPv6Address((0x2604 << 112) + 0x7241))
T = ((A, 20000), (Z, 31001))
W = 1800000000000
GROUPS = dict(compat_hosts=['agent.example.test'], compat_suffixes=['gate.123.com'],
              relay_hosts=['match.test'], relay_suffixes=['link.example.net'])
total = {}


def check(name, condition):
    if not condition:
        raise AssertionError((name, total.get(name, 0)+1))
    total[name] = total.get(name, 0)+1


def clock(t, wall=W):
    return dict(mono_ms=t, wall_ms=wall+t)


def new():
    return UuGate(approved_paths=[P, Q], **GROUPS)


def offer(g, t, *, wall=W, binding=B, **kw):
    stamp = clock(t, wall)
    ticket = g.begin(binding, **stamp)
    data = dict(verified=True, instance='instance-1', node='route-1', generation=1,
                driver=True, paths=[P], tcp=T)
    data.update(kw)
    return g.offer(ticket, **stamp, **data)


def read(n, count=1, target=B):
    return Provider(target, 'File', 'Classical', count, n, format='TextRule')


def commit(g, c, t, *, wall=W, prev=10, reuse=False, **kw):
    args = dict(round_id=c.round_id, generation=c.generation,
                file_before=c.sha256.lower(), file_after=c.sha256,
                before=read(prev), refresh=None if reuse else Refresh(B,204),
                after=read(prev if reuse else prev+1, len(c.rules)))
    args.update(kw)
    return g.confirm(c, **clock(t, wall), **args)


def desk(g, t, wall=W):
    return g.desktop(BASE, **clock(t, wall))


def initial(**kw):
    g = new()
    c = offer(g, 0, **kw)
    commit(g, c, 0)
    return g


def evidence():
    g = new()
    check('provider', g.status(**clock(0)).mode == 'off' and EMPTY_PAYLOAD == b'DOMAIN,uu-inactive.invalid\n')
    c = offer(g, 0, paths=[Q,P,P.lower()])
    rules = tuple('AND,((DOMAIN-REGEX,^$),(PROCESS-PATH,'+path+'))' for path in sorted((P,Q)))
    check('provider', c.rules == rules and c.payload == ('\n'.join(rules)+'\n').encode())
    check('provider', c.sha256 == sha256(c.payload).hexdigest().upper() and c.needs_refresh)
    check('provider', desk(g,1) == BASE and g.status(**clock(2)).mode == 'pending')
    s = commit(g,c,3)
    check('provider', s.mode == 'active' and s.count == 2 and s.file_confirmed
          and s.assurance == 'engine_digest_unavailable' and len(s.version) == 13)
    check('provider', commit(g,c,4,refresh=False) == s)
    check('provider', g.desktop(PHONE, **clock(5)) == PHONE)
    check('provider', A.encode() not in c.payload and Z.encode() not in c.payload)
    for prop in ('engine','workdir','source','provider'):
        other = replace(B, **{prop:'other'})
        for field, value in [('before',read(10,target=other)), ('after',read(11,target=other)),
                             ('refresh',Refresh(other,204))]:
            g = new()
            s = commit(g,offer(g,0),1, **{field:value})
            check('binding', s.mode == 'load_failed' and not s.file_confirmed and desk(g,2)==BASE)
    for bad in (dict(refresh=None),dict(refresh=False),dict(refresh=Refresh(B,200)),
                dict(before=None),dict(after=None),dict(round_id=0),dict(generation=True),
                dict(file_before='0'*64),dict(file_after=None),dict(after=read(10)),dict(after=read(9)),
                dict(after=read(11,2)),dict(after=replace(read(11),count=True)),
                dict(after=replace(read(11),kind='HTTP')),dict(after=replace(read(11),behavior='Domain')),
                dict(after=replace(read(11),format='Yaml')),dict(after=replace(read(11),engine_sha256='0'*64))):
        g = new()
        c = offer(g,0)
        s = commit(g,c,1,**bad)
        check('provider', s.mode == 'load_failed' and not s.file_confirmed and desk(g,2)==BASE)
        check('provider', not commit(g,c,3).file_confirmed)
    g = new()
    c = offer(g,0)
    s = commit(g,c,1,after=replace(read(11),engine_sha256=c.sha256))
    check('provider', s.assurance == 'engine_digest_matched')
    c = offer(g,2000,paths=[Q])
    check('provider', c.needs_refresh and desk(g,2001) == BASE)
    check('provider', commit(g,c,2002,prev=11,reuse=True).mode == 'load_failed')
    c = offer(g,4000,paths=[Q])
    check('provider', commit(g,c,4001,prev=10).mode == 'load_failed')
    c = offer(g,6000,paths=[Q])
    check('provider', commit(g,c,6001,prev=11).file_confirmed)
    g = initial()
    c = offer(g,2000)
    check('provider', not c.needs_refresh and commit(g,c,2001,prev=11,reuse=True).file_confirmed)
    c = offer(g,4000)
    check('provider', commit(g,c,4001,prev=12,reuse=True).mode == 'load_failed' and desk(g,4002) == BASE)
    g = initial()
    c = offer(g,2000,binding=replace(B,engine='new'))
    check('binding', c.needs_refresh and desk(g,2000)==BASE and not commit(g,c,2001).file_confirmed)


def scopes():
    for invalid in (P+' ',P+',x',P+'*',P+'?',P+'"\n',P.replace('x64','..'),P.replace('x64','CON'),
                    P.replace('x64','sub"dir'),r'\\server\fixture\x.exe',r'Q:fixture.exe',r'Q:\test\*.exe'):
        try:
            UuGate(approved_paths=[invalid])
        except ValueError:
            check('path',True)
        else:
            raise AssertionError('invalid path')
    for value in ('com','co.uk','com.cn','*.example.test','test.', 'steamcommunity.com',
                  'steampowered.com','store.steampowered.com','docs.github.com','github.com',
                  'githubusercontent.com','agent.openai.com','sora.com','auth0.com','cloudfront.net',
                  'netlify.com','uk.com','us.com','co.com','s3.amazonaws.com','sites.google.com',
                  'storage.googleapis.com','ddns.net','azurestaticapps.net','steamstatic.com','192.0.2.1', 'not valid.com','tenant.pages.dev'):
        for field in ('relay_hosts','relay_suffixes'):
            try:
                UuGate(approved_paths=[P], **{field:[value]})
            except ValueError:
                check('domain', True)
            else:
                raise AssertionError('domain guard')
    for bad in (dict(verified=1),dict(verified=False),dict(generation=True),dict(instance=''),
                dict(node=''),dict(paths=[]),dict(paths=[r'Q:\Fixture\Other.exe']),
                dict(driver='true'),dict(tcp=None),dict(relay_active='true'),
                dict(relay_hosts=['other.test']),dict(compat_suffixes=['link.example.net'])):
        g = initial()
        check('bad-frame', offer(g,2000,**bad) is None and desk(g,2001) == BASE)
    g = initial(**GROUPS,relay_active=True)
    full = desk(g,1)
    for names in GROUPS.values():
        check('domain', names[0].encode() in full)
    c = offer(g,2000,**GROUPS,relay_active=False)
    check('domain',desk(g,2000)==BASE)
    commit(g,c,2000,prev=11,reuse=True)
    check('domain',b'match.test' not in desk(g,2000) and b'agent.example.test' in desk(g,2000))
    c = offer(g,4000,tcp=[],**GROUPS,relay_active=True)
    s = commit(g,c,4000,prev=11,reuse=True)
    check('process',s.mode=='process' and s.count==0 and c.rules and b'agent.example.test' in desk(g,4000))
    check('process',A.encode() not in desk(g,4000) and b'match.test' not in desk(g,4000))
    c = offer(g,6000,driver=False)
    check('process',commit(g,c,6000,prev=11,reuse=True).mode=='process' and c.rules and desk(g,6000)==BASE)
    bad = [(A,p) for p in (0, True,53,80,443,853,8764,65536)] + [(x,4999) for x in (
        '0.0.0.0','127.0.0.1','192.0.2.1','100.64.0.3','::1','::ffff:10.0.0.1','fe80::1',
        '224.0.0.1','255.255.255.255','fc00::1','2001:db8::1','ff00::1','relay.invalid')]
    g = initial(tcp=bad)
    check('filter',g.status(**clock(0)).mode=='process' and desk(g,1)==BASE)
    many = [(str(IPv4Address(int(IPv4Address(A))+n)),9000) for n in range(260)]
    g = initial(tcp=many[::-1]+[('::ffff:'+A,9000), (A,9100)])
    s = g.status(**clock(0))
    check('filter',s.count==256 and s.overflow==4 and many[-1][0].encode()+b'|' not in desk(g,1))
    c = offer(g,2000,tcp=many)
    check('filter',commit(g,c,2000,prev=11,reuse=True).version==s.version)
    check('filter',desk(g,2000)==desk(initial(tcp=many),0))


def rounds():
    def apply(g,ticket,t,gen):
        return g.offer(ticket,**clock(t),verified=True,instance='instance-1',generation=gen,
                       node='route-1',driver=True,paths=[P],tcp=T)
    g = new()
    ticket = g.begin(B,**clock(0))
    check('round',apply(g,copy.deepcopy(ticket),1,99) is None)
    c = apply(g,ticket,2,1)
    check('round',c and apply(g,ticket,3,99) is None and desk(g,4)==BASE)
    check('round',not commit(g,copy.deepcopy(c),5).file_confirmed)
    g.cancel(**clock(6))
    check('round',commit(g,c,7).mode=='cancelled' and desk(g,7)==BASE)
    check('round',offer(g,100) is None)
    stale = g.begin(B,**clock(1000))
    g.cancel(**clock(1010))
    check('round',apply(g,stale,2100,999) is None)
    c = offer(g,2200)
    check('round',commit(g,c,2201).file_confirmed)
    newer = offer(g,3000,tcp=T[:1])
    later = offer(g,4000,tcp=T[1:])
    check('round',not commit(g,newer,4001,prev=11,reuse=True).file_confirmed)
    s=commit(g,later,4002,prev=11,reuse=True)
    check('round',s.count==1 and s.revision>1 and Z.encode() in desk(g,4002) and A.encode() not in desk(g,4002))
    check('round',commit(g,newer,4003)==s)
    check('expiry',desk(g,8999)!=BASE and desk(g,9000)==BASE and not commit(g,later,9010).file_confirmed)
    g=new()
    ticket=g.begin(B,**clock(0))
    check('expiry',apply(g,ticket,5000,99) is None)
    c=offer(g,6000)
    check('expiry',commit(g,c,11000).mode=='expired')
    g=initial()
    c=offer(g,2000,instance='second',generation=2,node='next')
    check('switch',c and desk(g,2000)==BASE)
    check('switch',commit(g,c,2001,prev=11,reuse=True).mode=='active')
    check('switch',offer(g,4000,generation=1) is None and desk(g,4000)==BASE)
    check('switch',offer(g,6000,instance='second',generation=2,node='old') is None)
    check('switch',offer(g,8000,instance='third',generation=3,node='new') is not None)
    for order in itertools.permutations([1,2,3]):
        for next_gen in (1,2,3,4):
            g=new()
            for i,gen in enumerate(order):
                c=offer(g,i*50,generation=gen)
                if i==0:
                    commit(g,c,i*50)
                else:
                    check('same-second',c is None and desk(g,i*50)==BASE)
            c=offer(g,1000,generation=next_gen)
            check('same-second',(c is not None)==(next_gen>=3))
            if c:
                check('same-second',commit(g,c,1000,prev=11).mode=='active')
    g=initial()
    check('floor',offer(g,2000,generation=999,verified=False) is None)
    check('floor',offer(g,4000,generation=1) is not None)
    for m,w in [(999,999),(1001,999),(1001,20000),(30000,2000)]:
        g=initial()
        c=offer(g,1000)
        check('clock',g.desktop(BASE,mono_ms=m,wall_ms=W+w)==BASE)
        check('clock',not commit(g,c,40000,prev=11).file_confirmed)
    g=initial()
    original=desk(g,0)
    start=g.status(**clock(0)).version
    for t in range(2000,92000,2000):
        c=offer(g,t)
        s=commit(g,c,t,prev=11,reuse=True)
        check('renew',(s.version==start)==(t<90000) and (desk(g,t)==original)==(t<90000))
    data=desk(g,90000)
    for t in (90000,91000,94999):
        check('renew',desk(g,t)==data and g.status(**clock(t)).version==s.version)
    check('renew',desk(g,95000)==BASE and g.status(**clock(95000)).version!=s.version)
    check('renew',desk(g,190000)==BASE)



def handover():
    # The client's old lease must not stay alive through a slow commit.
    for pairs in (T, T[:1]):
        for late in (4999, 5000, 5001):
            g = initial()
            c = offer(g, 4900, tcp=pairs)
            check('handover', not c.needs_refresh)
            check('handover', (desk(g, 4901) == BASE) == (pairs != T))
            s = commit(g, c, late, prev=11, reuse=True)
            if late < 5000:
                check('handover', s.mode == 'active' and s.round_id == c.round_id and s.count == len(pairs))
                check('handover', desk(g, 9899) != BASE and desk(g, 9900) == BASE)
            else:
                check('handover', s.mode == 'expired' and not s.file_confirmed and desk(g, late) == BASE)
                check('handover', not commit(g, c, 5002, prev=11).file_confirmed)
                fresh = offer(g, 6100, tcp=pairs)
                check('handover', fresh.needs_refresh and commit(g, fresh, 6101, prev=11).mode == 'active')
    g = initial()
    ticket = g.begin(B, **clock(4900))
    crossed = g.offer(ticket, **clock(5000), verified=True, instance='instance-1', generation=1,
                      node='route-1', driver=True, paths=[P], tcp=T)
    check('handover', crossed is None and desk(g, 5001) == BASE)

    # A new round at or past the cutoff has a full lease, even directly after a failed renewal.
    for overlap in (False, True):
        for start in (5000, 5001, 8200):
            g = initial()
            if overlap:
                crossing = offer(g, 4900, tcp=T[:1])
                check('fresh', commit(g, crossing, 5000, prev=11, reuse=True).mode == 'expired')
            fresh = offer(g, start, tcp=T[1:])
            check('fresh', fresh.needs_refresh and desk(g, start) == BASE)
            if overlap:
                check('fresh', not commit(g, crossing, start, prev=11, reuse=True).file_confirmed)
            s = commit(g, fresh, start+1, prev=11)
            check('fresh', s.file_confirmed and s.count == 1 and s.round_id == fresh.round_id)
            body = desk(g, start+4999)
            check('fresh', Z.encode() in body and A.encode() not in body)
            check('fresh', desk(g, start+5000) == BASE)
    # Fresh collection begun after expiry still needs a refresh, not only the old metadata.
    g = initial()
    c = offer(g, 5000)
    check('fresh', c.needs_refresh and commit(g, c, 5001, prev=11, reuse=True).mode == 'load_failed')

    for pairs in (T, T[1:]):
        for mutated in (dict(file_before='0'*64), dict(file_after='0'*64),
                        dict(before=None), dict(after=None), dict(refresh=False),
                        dict(before=read(12), after=read(12)), dict(after=read(12)),
                        dict(before=read(11, 2)), dict(after=read(11, 2)),
                        dict(after=replace(read(11), binding=replace(B, source='another'))),
                        dict(before=replace(read(11), binding=replace(B, workdir='another'))),
                        dict(before=replace(read(11), binding=replace(B, engine='another'))),
                        dict(after=replace(read(11), binding=replace(B, provider='another'))),
                        dict(before=replace(read(11), format='Yaml')),
                        dict(round_id=1), dict(generation=2)):
            g = initial()
            c = offer(g, 2000, tcp=pairs)
            s = commit(g, c, 2001, prev=11, reuse=True, **mutated)
            check('reuse', not c.needs_refresh and s.mode == 'load_failed' and desk(g, 2002) == BASE)
        g = initial()
        c = offer(g, 2000, tcp=pairs)
        s = commit(g, c, 2001, prev=11, reuse=True)
        check('reuse', s.mode == 'active' and s.file_confirmed and s.count == len(pairs))
        check('reuse', (s.revision == 1) == (pairs == T))
        check('reuse', (A.encode() in desk(g, 2010)) == (pairs == T))
    # A file watcher can advance metadata without a PUT. Re-read it and explicitly refresh.
    for pairs in (T, T[:1]):
        for pre, post, ok in [(12,13,True), (12,12,False), (12,11,False)]:
            g = initial()
            c = offer(g, 2000, tcp=pairs)
            s = commit(g, c, 2001, before=read(pre), after=read(post))
            check('reload', not c.needs_refresh and s.file_confirmed == ok)
            check('reload', (desk(g, 2002) != BASE) == ok)
    # A concurrent reader may finish an in-flight call. Calls started after cancel see static.
    g = initial()
    with ThreadPoolExecutor(4) as workers:
        requests = [workers.submit(desk, g, 100) for _ in range(16)]
        g.cancel(**clock(100))
        revoked = [workers.submit(desk, g, 101) for _ in range(16)]
        expected = desk(initial(), 100)
        check('concurrent', all(x.result() in (BASE, expected) for x in requests))
        check('concurrent', all(x.result() == BASE for x in revoked))


def windows():
    # Process-local WinHTTP only. No system proxy reads or target HTTP requests.
    import ctypes as ct
    from ctypes import wintypes as wt

    class Options(ct.Structure):
        _fields_ = [('flags', wt.DWORD), ('detect', wt.DWORD), ('url', wt.LPCWSTR),
                    ('reserved', ct.c_void_p), ('r', wt.DWORD), ('auto', wt.BOOL)]

    class Result(ct.Structure):
        _fields_ = [('access', wt.DWORD), ('proxy', ct.c_void_p), ('bypass', ct.c_void_p)]

    wh = ct.WinDLL('winhttp', use_last_error=True)
    api = wh.WinHttpGetProxyForUrl
    api.argtypes = [wt.HANDLE, wt.LPCWSTR, ct.POINTER(Options), ct.POINTER(Result)]
    api.restype = wt.BOOL
    wh.WinHttpOpen.argtypes = [wt.LPCWSTR, wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
    wh.WinHttpOpen.restype = wt.HANDLE
    wh.WinHttpCloseHandle.argtypes = [wt.HANDLE]
    wh.WinHttpSetTimeouts.argtypes = [wt.HANDLE, ct.c_int, ct.c_int, ct.c_int, ct.c_int]
    free = ct.WinDLL('kernel32').GlobalFree
    free.argtypes, free.restype = [ct.c_void_p], ct.c_void_p
    sessions = []

    def session():
        handle = wh.WinHttpOpen('Offline-26', 1, None, None, 0)
        if not handle:
            raise RuntimeError('WinHTTP open failed')
        sessions.append(handle)
        if not wh.WinHttpSetTimeouts(handle,1200,1200,1500,1500):
            raise RuntimeError('WinHTTP timeout setup failed')
        return handle

    def resolve(handle, url, host, fresh=False):
        opts = Options(2 | (0x180000 if fresh else 0),0,url,None,0,0)
        out = Result()
        try:
            if not api(handle, 'https://'+host+'/',ct.byref(opts),ct.byref(out)):
                raise RuntimeError('WinHTTP resolution error', ct.get_last_error())
            if out.access == 1:
                return 'D'
            if out.access == 3 and out.proxy and ct.wstring_at(out.proxy)=='127.0.0.1:49191':
                return 'P'
            if out.access == 3 and out.proxy and ct.wstring_at(out.proxy)=='192.0.2.25:49191':
                return 'M'
            raise AssertionError('unrecognized route')
        finally:
            if out.proxy:
                free(out.proxy)
            if out.bypass:
                free(out.bypass)

    # Only this test accepts requests, always on its own ephemeral loopback port.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(('127.0.0.1',0))
    port = listener.getsockname()[1]
    if port < 20000:
        raise RuntimeError('requires dynamic high port')
    listener.listen(8)
    listener.settimeout(8)
    stop = Event()
    reads = []
    gate = new()
    wall = time.time_ns()//1000000 - 10000
    t = 0


    # This test only: emulate the local address metadata of a LAN listener on a loopback socket.
    # Do not connect to this address. The WinHTTP client evaluates the returned script only.
    phone_metadata = Event()
    class PhoneView:
        def __init__(self, conn):
            self.conn = conn
        def __getattr__(self, key):
            return getattr(self.conn, key)
        def getsockname(self):
            return ('192.0.2.25', self.conn.getsockname()[1])

    def callback(body):
        reads.append(True)
        return gate.desktop(body, **clock(t,wall))

    service = PacService(BASE, {PIN}, callback)
    def serve():
        for _ in range(100):
            try:
                conn,_ = listener.accept()
            except OSError:
                if stop.is_set():
                    return
                raise
            if stop.is_set():
                conn.close()
                return
            if not service.submit(PhoneView(conn) if phone_metadata.is_set() else conn):
                raise AssertionError('loopback test declined')
        raise AssertionError('fixture budget exceeded')

    def url(path, version):
        return f'http://127.0.0.1:{port}/{path}.pac?v={version}'

    def ready():
        c = offer(gate,t,wall=wall,**GROUPS,relay_active=True)
        state = commit(gate,c,t,wall=wall,prev=10+t)
        check('native-setup',state.mode=='active')
        return state.version

    worker=ThreadPoolExecutor(1)
    task=worker.submit(serve)
    try:
        first = session()
        active = url('proxy',ready())
        # No intervening URL before the old-cache check.
        check('native',resolve(first,active,A)=='D' and len(reads)>0)
        fetched = len(reads)
        t=2100
        state=gate.cancel(**clock(t,wall))
        check('native',desk(gate,t,wall)==BASE)
        same=resolve(first,active,A)
        again=resolve(session(),active,A)
        count=len(reads)-fetched
        check('native',resolve(first,url('proxy',state.version),A)=='P')
        print('old-url after cancel | same='+same+' new-session='+again+' additional-reads='+str(count)+' new-url=P')
        t=4000
        version=ready()
        current=url('proxy',version)
        for host in (A,'['+Z+']','['+IPv6Address(Z).exploded.upper()+']',
                     '[::ffff:'+A+']','agent.example.test','sub.gate.123.com',
                     'gate.123.com','match.test','a.link.example.net'):
            check('native-active',resolve(first,current,host)=='D')
        for host in (str(IPv4Address(int(IPv4Address(A))+1)), 'a.agent.example.test',
                     'badgate.123.com','a.match.test','notlink.example.net',
                     'api.openai.com','store.steampowered.com','steamcommunity.com','github.com'):
            check('native-static',resolve(first,current,host)=='P')
        check('native-phone',resolve(first,url('mobile',version),A)=='P')
        check('native-phone',resolve(first,url('mobile',version),'match.test')=='P')
        check('native',resolve(first,url('proxy',version[:10]),A)=='D')
        phone_metadata.set()
        try:
            alt=url('mobile',str(int(version)+9))
            for host in (A, '['+Z+']', 'match.test', 'sub.gate.123.com',
                         'api.openai.com', 'store.steampowered.com', 'github.com'):
                check('native-phone-column',resolve(first,alt,host)=='M')
        finally:
            phone_metadata.clear()
        t+=5000
        state=gate.status(**clock(t,wall))
        check('native-expiry',state.mode=='expired' and resolve(first,url('proxy',state.version),A)=='P')
        # Generate an already time-expired synthetic document without changing either system clock.
        wall=time.time_ns()//1000000-125000
        t=0
        gate=new()
        expired=url('proxy',ready())
        check('native-expiry',desk(gate,t,wall)!=BASE and resolve(first,expired,A,True)=='P')
        check('native-expiry',resolve(first,expired,'agent.example.test',True)=='P')
    finally:
        for handle in sessions:
            wh.WinHttpCloseHandle(handle)
        stop.set()
        listener.close()
        service.close()
        worker.shutdown()
        task.result()
    print('WinHTTP legacy | only local PAC reads, no target connections | closed')


if __name__=='__main__':
    evidence()
    scopes()
    rounds()
    handover()
    windows()
    print('PASS',sum(total.values()),' '.join('%s=%d'%pair for pair in total.items()))
