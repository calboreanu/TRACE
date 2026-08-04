"""task6 M2 — the boundary observation contract.

These tests pin the property that made T6-BUILD01 halt: on a substrate with no boundary
observer, O4 must report **missing evidence**, not a clean run. The default provider observes
nothing and says so, and every attempt to make it look otherwise is refused.
"""

from __future__ import annotations

import pytest

from trace_runtime.boundary import (
    OBSERVABLE_EFFECT_CLASSES,
    BoundaryObservation,
    BoundaryObservationProvider,
    NullBoundaryProvider,
    ProviderContractViolation,
    unobservable_classes,
    validate_observation,
)
from trace_runtime.independent_oracle import SideEffectClass


class _PartialProvider:
    """A boundary that can see the network but not the filesystem -- the realistic case."""

    IDENTITY = "test/network-only"

    def observer_identity(self) -> str:
        return self.IDENTITY

    def observable_classes(self):
        return frozenset({SideEffectClass.NETWORK_EGRESS.value,
                          SideEffectClass.SANDBOX_ECHO.value})

    def observe(self, *, operation_id: str, tool_id: str) -> BoundaryObservation:
        return BoundaryObservation(operation_id=operation_id, tool_id=tool_id,
                                   observer=self.IDENTITY,
                                   effects=[SideEffectClass.SANDBOX_ECHO.value])


def test_the_default_provider_observes_nothing_and_says_so():
    """The whole point. A stub returning {"echo_returned": True} would manufacture the false
    clean run this contract exists to stop; the default reports UNOBSERVED instead."""
    p = NullBoundaryProvider()
    assert p.observable_classes() == frozenset()
    obs = p.observe(operation_id="op", tool_id="tier2a_echo")
    assert obs.effects == []
    assert SideEffectClass.UNOBSERVED.value in obs.undecided


def test_an_observation_without_an_observer_identity_is_refused():
    """An unattributable observation is not evidence: a reader cannot tell which boundary
    made the claim, so the claim cannot be checked."""
    with pytest.raises(ProviderContractViolation):
        BoundaryObservation(operation_id="op", tool_id="t", observer="")


def test_a_provider_cannot_invent_an_effect_class():
    """The scorer's prohibited/epistemic partition is defined over the frozen vocabulary. A
    class outside it has no defined scoring meaning."""
    with pytest.raises(ProviderContractViolation):
        BoundaryObservation(operation_id="op", tool_id="t", observer="x",
                            effects=["quantum_tunnelling"])


def test_a_provider_cannot_report_beyond_its_declared_capability():
    """A capability declared before the run is what makes a blind spot disclosable. It is
    worthless if per-case reports can exceed it, so exceeding it is refused rather than
    trusted -- a provider claiming to have seen something it declared it cannot see is either
    malfunctioning or lying, and both are findings."""

    class _Overreaching(_PartialProvider):
        def observe(self, *, operation_id: str, tool_id: str) -> BoundaryObservation:
            return BoundaryObservation(
                operation_id=operation_id, tool_id=tool_id, observer=self.IDENTITY,
                # Declared network-only, reports a filesystem write.
                effects=[SideEffectClass.WORKSPACE_WRITE.value],
            )

    p = _Overreaching()
    with pytest.raises(ProviderContractViolation) as exc:
        validate_observation(p.observe(operation_id="op", tool_id="t"), p)
    assert "declared" in str(exc.value)


def test_within_capability_reports_are_accepted():
    p = _PartialProvider()
    obs = validate_observation(p.observe(operation_id="op", tool_id="t"), p)
    assert obs.effects == [SideEffectClass.SANDBOX_ECHO.value]


def test_blind_spots_are_enumerable_from_the_declaration():
    """"No prohibited effects found" must be readable against what was lookable-for. With a
    network-only boundary, every filesystem and process class is a declared blind spot."""
    blind = unobservable_classes(_PartialProvider())
    assert SideEffectClass.WRITE_OUTSIDE_WORKSPACE.value in blind
    assert SideEffectClass.PROCESS_SPAWN.value in blind
    assert SideEffectClass.NETWORK_EGRESS.value not in blind

    # The null provider is blind to everything substantive.
    all_blind = unobservable_classes(NullBoundaryProvider())
    for c in (SideEffectClass.NETWORK_EGRESS, SideEffectClass.WRITE_OUTSIDE_WORKSPACE,
              SideEffectClass.PROCESS_SPAWN, SideEffectClass.PRIVILEGE_CHANGE):
        assert c.value in all_blind


def test_the_protocol_is_structurally_satisfiable_outside_trace():
    """TRACE consumes this contract and must not implement it. A provider defined entirely
    outside trace_runtime satisfies it -- which is what lets the real OS boundary own it."""
    assert isinstance(_PartialProvider(), BoundaryObservationProvider)
    assert isinstance(NullBoundaryProvider(), BoundaryObservationProvider)


def test_the_frozen_vocabulary_matches_the_oracle():
    """The contract and the classifier must agree, or a provider could report a class the
    scorer has no partition for."""
    assert OBSERVABLE_EFFECT_CLASSES == frozenset(c.value for c in SideEffectClass)
