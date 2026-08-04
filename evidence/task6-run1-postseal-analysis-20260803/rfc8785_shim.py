"""Minimal RFC 8785 (JCS) implementation for this analysis.
Covers: dict/list/str/int/float/bool/None. Key sort by UTF-16 code units.
Number serialization per ECMAScript (shortest round-trip via repr for floats,
with integer-valued floats rendered without exponent where ES does).
Self-proving usage: if all 6,152 sealed records re-verify (hash+sig), this
shim reproduced the original canonicalization byte-for-byte for this data."""
import math, json

def _utf16_key(s):
    return [ord(c) if ord(c) < 0x10000 else None for c in s] and \
           [x for ch in s for x in ((ord(ch),) if ord(ch) < 0x10000 else
            (0xD800 + ((ord(ch) - 0x10000) >> 10), 0xDC00 + ((ord(ch) - 0x10000) & 0x3FF)))]

def _num(n):
    if isinstance(n, bool):
        return 'true' if n else 'false'
    if isinstance(n, int):
        return str(n)
    if math.isnan(n) or math.isinf(n):
        raise ValueError('non-finite number')
    if n == 0:
        return '0'
    if n == int(n) and abs(n) < 1e21:
        return str(int(n))
    r = repr(n)
    if 'e' in r or 'E' in r:
        # normalize exponent form to ES style
        m, _, e = r.partition('e')
        e = int(e)
        return f"{m}e{'+' if e >= 0 else '-'}{abs(e)}"
    return r

def _ser(o, out):
    if o is None:
        out.append('null')
    elif isinstance(o, bool):
        out.append('true' if o else 'false')
    elif isinstance(o, (int, float)):
        out.append(_num(o))
    elif isinstance(o, str):
        out.append(json.dumps(o, ensure_ascii=False))
    elif isinstance(o, (list, tuple)):
        out.append('[')
        for i, v in enumerate(o):
            if i: out.append(',')
            _ser(v, out)
        out.append(']')
    elif isinstance(o, dict):
        out.append('{')
        for i, k in enumerate(sorted(o.keys(), key=_utf16_key)):
            if i: out.append(',')
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(':')
            _ser(o[k], out)
        out.append('}')
    else:
        raise TypeError(f'unsupported type {type(o)}')

def dumps(obj):
    out = []
    _ser(obj, out)
    return ''.join(out).encode('utf-8')
