"""Cross-implementation locks for TRACE's RFC 8785 canonicalization."""

from __future__ import annotations

import pytest
import rfc8785

from trace_runtime.canonical_json import canonicalize


def test_canonicalize_preserves_the_existing_integer_vector() -> None:
    assert canonicalize({"b": 2, "a": "x"}) == b'{"a":"x","b":2}'


def test_canonicalize_accepts_a_calibrated_predicate_threshold() -> None:
    assert canonicalize({"threshold": 0.742018}) == b'{"threshold":0.742018}'


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_canonicalize_refuses_non_finite_numbers(value: float) -> None:
    with pytest.raises(rfc8785.FloatDomainError):
        canonicalize({"threshold": value})
