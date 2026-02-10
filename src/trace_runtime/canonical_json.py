"""
Deterministic JSON canonicalization.

The TRACE paper specifies JSON Canonicalization Scheme (JCS, RFC 8785) for hashing evidence records.
This module implements a pragmatic subset sufficient for the demo:
- UTF-8
- sorted object keys
- no whitespace
- stable number formatting (ints only in the demo schemas)

If you need strict RFC 8785 compliance for arbitrary floats/decimals, swap this implementation with
a full JCS library and add regression tests.
"""
from __future__ import annotations

import json
from typing import Any


def _assert_no_floats(obj: Any) -> None:
    """Best-effort guardrail.

    This skeleton intentionally avoids full RFC 8785 number normalization.
    To prevent cross-implementation hash mismatches, we fail fast if floats
    appear in hash-covered structures.
    """
    if isinstance(obj, float):
        raise TypeError("canonicalize(): float values require full RFC 8785 JCS normalization")
    if isinstance(obj, dict):
        for v in obj.values():
            _assert_no_floats(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _assert_no_floats(v)

def canonicalize(obj: Any) -> bytes:
    """
    Deterministically serialize an object to JSON bytes:
    - sorted keys
    - compact separators
    - ensure_ascii=False
    """
    _assert_no_floats(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
