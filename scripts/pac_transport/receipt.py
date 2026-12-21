"""Classify an already captured desktop response in the trusted PAC host."""
from .lp_pac import accepted
from .uu import UuGate


def desktop_reply(*, static, approved, gate, mono_ms, wall_ms, code, tag, body):
    """No fetching, learning or persistence. A successful response alone proves no owner."""
    if not accepted(static, approved) or type(gate) is not UuGate:
        return 'Unknown'
    if (type(mono_ms) is not int or mono_ms < 0 or type(wall_ms) is not int
            or not 0 <= wall_ms < 10**13 or type(code) is not int or not 100 <= code <= 599):
        return 'Unknown'
    if code != 200:
        return 'Failed'
    if type(body) is not bytes or type(tag) is not str:
        return 'Unknown'
    if tag != '2' or not 0 < len(body) <= 131072:
        return 'Failed'
    # Resolve only from the approved base and the live gate. Never strip
    # an arbitrary dynamic section and then approve the remainder.
    expected = gate.desktop(static, mono_ms=mono_ms, wall_ms=wall_ms)
    return 'Ok' if expected == body else 'Failed'
