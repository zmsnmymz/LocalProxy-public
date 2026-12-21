"""Optional in-memory adapter for a successful pac-build.v1 receipt."""
import base64
from hashlib import sha256
import json

from .lp_pac import PacService, accepted

__all__ = ('PacService', 'accepted', 'verified_body')


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def verified_body(stdout, *, approved, port, overlay=False):
    """Return bytes only for the requested mode, port and independent host pins."""
    try:
        if (type(stdout) is not bytes or not 0 < len(stdout) <= 98304
                or type(port) is not int or not 1024 <= port <= 65535 or type(overlay) is not bool):
            raise ValueError
        doc = json.loads(stdout.decode('utf-8'), object_pairs_hook=_unique)
        if (type(doc) is not dict or doc.keys() != {'schema', 'ok', 'code', 'data'}
                or doc['schema'] != 'pac-build.v1' or doc['ok'] is not True or doc['code'] != 'ok'):
            raise ValueError
        d = doc['data']
        if (type(d) is not dict or d.keys() != {'pacBase64', 'bytes', 'sha256', 'port', 'policy', 'overlay'}
                or type(d['port']) is not int or d['port'] != port or d['overlay'] is not overlay
                or type(d['bytes']) is not int or type(d['pacBase64']) is not str
                or type(d['policy']) is not str or not d['policy']):
            raise ValueError
        body = base64.b64decode(d['pacBase64'], validate=True)
        if (len(body) == d['bytes'] and sha256(body).hexdigest().upper() == d['sha256']
                and base64.b64encode(body).decode('ascii') == d['pacBase64']
                and body.startswith(f'var ONLY = "PROXY 127.0.0.1:{port}";\n'.encode('ascii'))
                and accepted(body, approved)):
            return body
    except (ValueError, RecursionError):
        pass
    raise ValueError('invalid or unapproved PAC receipt')
