"""RFC 8785 JSON canonicalization for signed bundles and evidence records."""
from __future__ import annotations

from typing import Any

import rfc8785


def canonicalize(obj: Any) -> bytes:
    """Return the RFC 8785 canonical byte encoding of a JSON value."""
    return rfc8785.dumps(obj)
