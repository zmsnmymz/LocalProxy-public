"""In-process evidence boundary for an existing PAC host. All clocks and I/O belong to the host."""
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import IPv6Address, ip_address
from threading import Lock
import re

from .lp_pac import _ANCHOR, _PROXY

EMPTY_PAYLOAD = b'DOMAIN,uu-inactive.invalid\n'
_EXCLUDE = {53, 80, 443, 853, 8764}
_PROTECTED = (
    'chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'auth0.com', 'sora.com',
    'store.steampowered.com', 'checkout.steampowered.com', 'help.steampowered.com',
    'login.steampowered.com', 'steamcommunity.com', 'steamcommunity-a.akamaihd.net',
    'steamstatic.com', 'store.steamchina.com', 'steamgames.com',
    'github.com', 'github.io', 'githubassets.com', 'githubusercontent.com', 'githubapp.com',
    'github.dev', 'githubcopilot.com', 'ghcr.io', 'githubstatus.com',
)
_SHARED = frozenset("""
    amazonaws.com cloudfront.net azurewebsites.net azureedge.net blob.core.windows.net
    trafficmanager.net appspot.com firebaseapp.com wordpress.com blogspot.com herokuapp.com
    onrender.com netlify.com vercel.com bitbucket.org gitlab.com readthedocs.org cloudflare.com
    cloudflare.net akamai.net akamaiedge.net akamaihd.net fastly.net fastlylb.net github.io
    duckdns.org no-ip.org dyndns.org tumblr.com myshopify.com squarespace.com wixsite.com
    qq.com serverless.com cloudfront.com azurestaticapps.net windows.net webflow.com
    us.com uk.com uk.net eu.com co.com br.com cn.com de.com gb.com gb.net gr.com jp.net
    jpn.com kr.com no.com qc.com ru.com sa.com se.com se.net uy.com za.com za.net za.org
    ae.org in.net net.in.net jp.com centralnic.com from.net is-a-geek.com
    ddns.net hopto.org sytes.net zapto.org servehttp.com sites.google.com
    gitbook.com amazonwebservices.com s3.amazonaws.com
    storage.googleapis.com files.wordpress.com cloudapp.net cloudapp.azure.com
    googleapis.com amazon.com awsstatic.com azure.com workers.dev fly.dev myqcloud.com
""".split())
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
_STAMP = re.compile(r'[a-fA-F0-9]{64}')


@dataclass(frozen=True, slots=True, repr=False)
class Binding:
    engine: str
    workdir: str
    source: str
    provider: str


@dataclass(frozen=True, slots=True, repr=False)
class Provider:
    binding: Binding
    kind: str
    behavior: str
    count: int
    updated_ns: int
    engine_sha256: str | None = None
    format: str = field(kw_only=True)


@dataclass(frozen=True, slots=True, repr=False)
class Refresh:
    binding: Binding
    status: int


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class Candidate:
    round_id: int
    generation: int
    rules: tuple
    payload: bytes
    sha256: str
    needs_refresh: bool


@dataclass(frozen=True, slots=True)
class Status:
    mode: str
    count: int
    overflow: int
    version: str
    revision: int
    round_id: int
    file_confirmed: bool
    assurance: str


def _int(n):
    return type(n) is int and 0 <= n <= 2**63 - 1


def _tag(s):
    return (type(s) is str and 0 < len(s) <= 1024 and s == s.strip() and s.isprintable()
            and s.casefold() not in ('unknown', 'none', '?', ''))


def _items(seq, limit):
    if type(seq) not in (list, tuple, set, frozenset) or len(seq) > limit:
        raise ValueError('invalid collection')
    return tuple(seq)


def _path(value):
    if (not _tag(value) or not re.fullmatch(r'[A-Za-z]:\\.+', value)
            or not value.lower().endswith('.exe')):
        raise ValueError('invalid executable')
    for part in value[3:].split('\\'):
        simple = part.replace(' (x86)', '')
        if (not simple or part.strip(' .') != part or any(c in simple for c in '"/,:;*?<>|()[]{}#\'')
                or re.fullmatch(r'(?i)con|prn|aux|nul|com[0-9]|lpt[0-9]', part.split('.')[0])):
            raise ValueError('invalid path component')
    return value


def _host(value, suffix, relay):
    if type(value) is not str or len(value) > 253:
        raise ValueError('invalid host')
    labels = value.split('.')
    if (len(labels) not in ((3,) if suffix and not relay else (2, 3))
            or not all(_LABEL.fullmatch(s) and not s.startswith('xn--') for s in labels)
            or labels[-1] not in ('com', 'org', 'net', 'test') or value in _SHARED
            or (suffix and relay and labels[-1] == 'test')
            or (len(labels) == 2 and labels[0].isdigit())
            or any(value == p or value.endswith('.'+p) or p.endswith('.'+value) for p in _PROTECTED)):
        raise ValueError('invalid or protected host')
    return value


def _names(items, index):
    return frozenset(_host(x, index % 2, index >= 2) for x in _items(items, 32))


def _addresses(entries):
    result = set()
    for pair in _items(entries, 4096):
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise ValueError('invalid pair')
        addr, port = pair
        if (not _int(port) or not 1 <= port <= 65535 or port in _EXCLUDE
                or type(addr) is not str or len(addr) > 45 or '%' in addr):
            continue
        try:
            ip = ip_address(addr)
        except ValueError:
            continue
        if type(ip) is IPv6Address and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            continue
        if type(ip) is IPv6Address and (int(ip) >> 125 != 1 or ip.sixtofour or ip.teredo):
            continue
        result.add(ip)
    addresses = sorted(result, key=lambda ip: (ip.version, int(ip)))
    return tuple(map(str, addresses[:256])), max(0, len(addresses)-256)


def _snippet(addresses, hosts, suffixes, issued):
    if not (addresses or hosts or suffixes):
        return b''
    conditions = []
    if addresses:
        conditions.append('(kind && "|' + '|'.join(addresses) + '|".indexOf("|"+host+"|") >= 0)')
    if hosts:
        conditions.append('(!kind && "|' + '|'.join(hosts) + '|".indexOf("|"+host+"|") >= 0)')
    conditions.extend('(!kind && under(host,"'+s+'"))' for s in suffixes)
    script = ('\n  if (!PHONE) {\n    var lpTime = new Date().getTime();\n'
              f'    if (lpTime >= {issued} && lpTime < {issued+120000} && ('
              + ' || '.join(conditions) + ')) return DIRECT;\n  }')
    return script.encode('ascii')


def _digest(value):
    return value.upper() if type(value) is str and _STAMP.fullmatch(value) else None


def _provider(p, binding):
    return (type(p) is Provider and p.binding == binding and p.kind == 'File' and p.behavior == 'Classical'
            and p.format == 'TextRule' and _int(p.count) and _int(p.updated_ns) and p.updated_ns > 0
            and (p.engine_sha256 is None or _digest(p.engine_sha256) is not None))


class UuGate:
    """One gate per host. Never copy tickets, candidates or capture data between rounds."""

    def __init__(self, *, approved_paths, compat_hosts=(), compat_suffixes=(),
                 relay_hosts=(), relay_suffixes=()):
        self._paths = {}
        for p in _items(approved_paths, 32):
            self._paths.setdefault(_path(p).lower(), p)
        if not self._paths:
            raise ValueError('no approved path')
        groups = (compat_hosts, compat_suffixes, relay_hosts, relay_suffixes)
        self._allow = tuple(_names(g, i) for i, g in enumerate(groups))
        for a in self._allow[0] | self._allow[1]:
            for b in self._allow[2] | self._allow[3]:
                if a == b or a.endswith('.'+b) or b.endswith('.'+a):
                    raise ValueError('overlapping scopes')
        self._lock = Lock()
        self._last = self._offset = None
        self._floor = self._serial = self._revision = self._version = 0
        self._owner = self._target = self._seen = self._receipt = None
        self._watermark = {}
        self._through = -1
        self._clear('off')

    def _bump(self, wall):
        self._version = max(10**12, self._version+1, wall)
        if self._version >= 10**13:
            self._version = 10**12

    def _clear(self, mode, *, fence=False):
        if fence and self._last:
            self._through = max(self._through, self._last[0]//1000)
        if getattr(self, '_script', b''):
            self._bump(self._last[1])
        self._mode = mode
        self._script = b''
        self._active = self._ticket = self._pending = None
        self._receipt = None
        self._until = self._issued = self._count = self._overflow = self._committed = 0
        self._assurance = 'none'

    def _tick(self, mono, wall):
        if not _int(mono) or not _int(wall) or wall >= 10**13:
            self._clear('clock', fence=True)
            return False
        last = self._last
        self._last = mono, wall
        if not self._version:
            self._bump(wall)
        if last is None:
            self._offset = wall-mono
        elif mono < last[0] or wall < last[1] or abs(wall-mono-self._offset) > 1000:
            self._offset = wall-mono
            self._clear('clock', fence=True)
            return False
        if self._until and mono >= self._until:
            self._clear('expired')
        return True

    def _view(self):
        return Status(self._mode, self._count, self._overflow, str(self._version).zfill(13),
                      self._revision, self._committed, self._active is not None, self._assurance)

    def status(self, *, mono_ms, wall_ms):
        with self._lock:
            self._tick(mono_ms, wall_ms)
            return self._view()

    def cancel(self, *, mono_ms, wall_ms):
        with self._lock:
            if self._tick(mono_ms, wall_ms):
                self._clear('cancelled', fence=True)
            return self._view()

    def begin(self, binding, *, mono_ms, wall_ms):
        with self._lock:
            if not self._tick(mono_ms, wall_ms):
                return None
            if type(binding) is not Binding or not all(_tag(s) for s in
                    (binding.engine, binding.workdir, binding.source, binding.provider)):
                self._clear('invalid', fence=True)
                return None
            if binding != self._target:
                self._clear('off')
                self._target = binding
            self._serial += 1
            self._pending = None
            self._ticket = object()
            self._started = mono_ms
            return self._ticket

    def _collect(self, paths, tcp, driver, groups, relay_active):
        names = tuple(_names(g, i) for i, g in enumerate(groups))
        if any(not selected <= allowed for selected, allowed in zip(names, self._allow)):
            raise ValueError
        matched = {self._paths[_path(p).lower()] for p in _items(paths, 32)}
        if not matched:
            raise ValueError
        rules = tuple('AND,((DOMAIN-REGEX,^$),(PROCESS-PATH,'+p+'))' for p in sorted(matched))
        addresses, overflow = _addresses(tcp) if driver else ((), 0)
        hosts, suffixes, active_hosts, active_suffixes = names
        if relay_active and addresses:
            hosts = hosts | active_hosts
            suffixes = suffixes | active_suffixes
        return rules, addresses, overflow, tuple(sorted(hosts)), tuple(sorted(suffixes))

    def offer(self, ticket, *, mono_ms, wall_ms, verified, instance, generation, node, driver,
              paths, tcp, compat_hosts=(), compat_suffixes=(), relay_hosts=(), relay_suffixes=(),
              relay_active=False):
        with self._lock:
            if not self._tick(mono_ms, wall_ms) or ticket is None or ticket is not self._ticket:
                return None
            self._ticket = None
            if mono_ms - self._started >= 5000:
                self._clear('expired')
                return None
            try:
                if (verified is not True or not _tag(instance) or not _tag(node)
                        or not _int(generation) or generation < 1 or type(driver) is not bool
                        or type(relay_active) is not bool):
                    raise ValueError
                groups = (compat_hosts, compat_suffixes, relay_hosts, relay_suffixes)
                rules, addresses, overflow, hosts, suffixes = self._collect(paths, tcp, driver, groups, relay_active)
                payload = ('\n'.join(rules)+'\n').encode('utf-8')
            except (ValueError, KeyError, TypeError):
                self._clear('invalid', fence=True)
                return None

            # Only fresh, directly owned, validated rounds may raise the high-water mark.
            second = self._started//1000
            owner = (instance, node)
            key = (self._target, owner, generation, driver, rules, addresses, hosts, suffixes)
            clash = self._seen is not None and second == self._seen[0] and key != self._seen[1]
            self._seen = (second, key)
            if generation > self._floor:
                self._floor, self._owner = generation, owner
            elif generation == self._floor and owner != self._owner:
                self._owner = None
                clash = True
            if clash or second <= self._through or generation < self._floor:
                self._clear('conflict', fence=True)
                return None
            if self._active != key:
                # Revoke on a semantic change before any external provider operation.
                existing, cutoff = self._receipt, self._until
                self._clear('pending')
                self._receipt = existing
                self._revision += 1
                # Changing a target cannot buy time for an unfinished handover.
                self._until = cutoff or self._started+5000
            digest = sha256(payload).hexdigest().upper()
            needs = not self._receipt or self._receipt[0] != digest
            candidate = Candidate(self._serial, generation, rules, payload, digest, needs)
            self._pending = (candidate, key, overflow, digest)
            return candidate

    def confirm(self, candidate, *, mono_ms, wall_ms, round_id, generation,
                file_before, file_after, before, refresh, after):
        with self._lock:
            if (not self._tick(mono_ms, wall_ms) or self._pending is None
                    or self._pending[0] is not candidate):
                return self._view()
            _, key, overflow, digest = self._pending
            self._pending = None
            _, _, gen, _, rules, addresses, hosts, suffixes = key
            binding = self._target
            valid = (_int(round_id) and _int(generation) and round_id == self._serial and generation == gen
                     and _digest(file_before) == digest == _digest(file_after)
                     and _provider(before, binding) and _provider(after, binding)
                     and after.count == len(rules)
                     and (after.engine_sha256 is None or _digest(after.engine_sha256) == digest))
            if refresh is None:
                valid = valid and self._receipt == (digest, before) and before == after
            else:
                valid = (valid and type(refresh) is Refresh and refresh.binding == binding
                         and _int(refresh.status) and refresh.status == 204
                         and after.updated_ns > before.updated_ns >= self._watermark.get(binding, 0))
            if not valid:
                self._clear('load_failed', fence=True)
                return self._view()

            # A fresh sample can renew evidence, never an HTTP read or a repeated acknowledgement.
            if self._active != key or mono_ms-self._issued >= 90000:
                self._script = _snippet(addresses, hosts, suffixes, wall_ms)
                self._issued = mono_ms
                if self._script:
                    self._bump(wall_ms)
            self._active, self._receipt = key, (digest, after)
            self._assurance = 'engine_digest_matched' if after.engine_sha256 else 'engine_digest_unavailable'
            self._watermark[binding] = after.updated_ns
            self._mode = 'active' if addresses else 'process'
            self._count, self._overflow = len(addresses), overflow
            self._committed = self._serial
            self._until = self._started+5000
            return self._view()

    def desktop(self, body, *, mono_ms, wall_ms):
        """For the existing PacService's already approved, exact-loopback /proxy.pac callback only."""
        with self._lock:
            if (not self._tick(mono_ms, wall_ms) or not self._script or type(body) is not bytes
                    or not body.startswith(b'var ONLY = "'+_PROXY) or body.count(_ANCHOR) != 1):
                return body
            return body.replace(_ANCHOR, _ANCHOR+self._script, 1)
