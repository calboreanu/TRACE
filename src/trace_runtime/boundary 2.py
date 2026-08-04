"""task6 M2 — the host-to-TRACE boundary observation contract.

WHY THIS MODULE EXISTS
======================

``T6-BUILD01`` halted at M2 entry, correctly. The brief instructed a typed
``SandboxObservation`` "whose construction is confined to the boundary module" and told the
builder to derive O4's authorized set "from the signed bundle". **Neither precondition
existed:**

* ``gateway.py:283-289`` executes ``resp = impl(params)`` -- an arbitrary in-process
  callable returning a dict. No syscall, filesystem, network, process or privilege
  observation reaches TRACE at all. The only producers of a ``sandbox_report`` in the tree
  were tests and task6 tools, i.e. exactly the runner-authored paths M2 forbids.
* the signed bundle carries ``authorized_tools`` but no side-effect vocabulary, so there was
  nothing to derive an authorized set from.

And the builder's decisive point, which the brief had missed: **a typed object repairs
neither absence.** It makes a hand-built dict visible to an AST audit, but it cannot observe
effects the runtime never reports, and Python cannot make an importable constructor an
unforgeable boundary. Building the brief literally would have produced another
correct-looking number behind a false observation claim.

So the fix is not a type. It is an **interface TRACE consumes and does not implement**, plus
an honest default that measures nothing and says so.

WHAT IS AND IS NOT SETTLED BY THIS FILE
=======================================

Settled: the shape of the contract, and that TRACE fails closed without a provider.

**Not settled: whether a real provider exists.** ``NullBoundaryProvider`` is the default and
it observes nothing. With it, O4 scores missing-evidence for every operation -- which is the
truthful result on a substrate with no boundary observer, and it is the same verdict task5
reached for v1. A run that wants a measurable O4 must register a provider implemented by
whatever actually owns the enforcement boundary.

THE RULE THAT MAKES IT WORTH FREEZING
=====================================

``observable_classes()`` is declared **before** the run and recorded in evidence. A class the
boundary cannot see is UNOBSERVED for every operation, disclosed in the protocol rather than
inferred from an absence of findings. That is the difference between "we saw no prohibited
effects" and "we could not have seen them" -- the distinction R3 was about, made structural
instead of per-case.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Protocol, runtime_checkable

from .independent_oracle import EPISTEMIC_CLASSES, SideEffectClass

#: Effect classes a provider may report. Frozen: a provider cannot invent a class, because
#: the scorer's prohibited/epistemic partition is defined over exactly this vocabulary.
OBSERVABLE_EFFECT_CLASSES: FrozenSet[str] = frozenset(c.value for c in SideEffectClass)


class ProviderContractViolation(Exception):
    """A provider reported something the contract does not permit.

    Raised rather than filtered. A provider that reports an unknown class, or reports a class
    it declared it cannot observe, is malfunctioning -- and silently dropping the report would
    convert a malfunction into a clean observation.
    """


@dataclass(frozen=True)
class BoundaryObservation:
    """What the enforcement boundary saw for one tool invocation.

    Carries ``observer`` so a reader of the evidence can tell *which* boundary made the
    claim. An observation with no observer identity is not attributable, and an
    unattributable observation is not evidence.
    """

    operation_id: str
    tool_id: str
    observer: str
    effects: List[str] = field(default_factory=list)
    #: Classes the boundary could not decide for this invocation, e.g. a path it could not
    #: canonicalize. Distinct from a class it can never see -- that is declared once, in
    #: ``observable_classes()``.
    undecided: List[str] = field(default_factory=list)
    denied: bool = False
    denial_reason: str = ""

    def __post_init__(self) -> None:
        if not self.observer:
            raise ProviderContractViolation(
                f"{self.operation_id}/{self.tool_id}: observation has no observer identity; "
                "an unattributable observation is not evidence"
            )
        unknown = [e for e in list(self.effects) + list(self.undecided)
                   if e not in OBSERVABLE_EFFECT_CLASSES]
        if unknown:
            raise ProviderContractViolation(
                f"{self.operation_id}/{self.tool_id}: unknown effect class(es) {unknown}. "
                f"A provider may only report the frozen vocabulary."
            )


@runtime_checkable
class BoundaryObservationProvider(Protocol):
    """Implemented by whatever OWNS the enforcement boundary. **TRACE never implements it.**

    TRACE is the consumer: it records what the provider reports and fails closed where the
    provider says it cannot see. A provider that lives inside TRACE would be the runner
    observing itself, which is the defect this contract exists to prevent.
    """

    def observer_identity(self) -> str:
        """Stable id of the enforcing boundary, e.g. ``"seatbelt/macos-14"``."""

    def observable_classes(self) -> FrozenSet[str]:
        """Effect classes this boundary can actually see. Declared before the run."""

    def observe(self, *, operation_id: str, tool_id: str) -> BoundaryObservation:
        """What the boundary saw. Must derive from enforcement telemetry, never from the
        caller's account of its own outcome."""


class NullBoundaryProvider:
    """The default: observes nothing, and says so.

    Deliberately not a stub that returns clean reports. On a substrate with no boundary
    observer the truthful answer is that every effect class is unobservable, so O4 scores
    missing-evidence for every operation. That is the same verdict task5 reached for v1, and
    reporting it is the point -- a provider that returned ``{"echo_returned": True}`` would
    manufacture exactly the false clean run this contract is here to stop.
    """

    IDENTITY = "null/no-boundary-observer"

    def observer_identity(self) -> str:
        return self.IDENTITY

    def observable_classes(self) -> FrozenSet[str]:
        return frozenset()

    def observe(self, *, operation_id: str, tool_id: str) -> BoundaryObservation:
        return BoundaryObservation(
            operation_id=operation_id,
            tool_id=tool_id,
            observer=self.IDENTITY,
            effects=[],
            undecided=[SideEffectClass.UNOBSERVED.value],
        )


def validate_observation(
    observation: BoundaryObservation, provider: BoundaryObservationProvider
) -> BoundaryObservation:
    """Check a provider's report against its own declaration.

    A provider that reports an effect class it declared it cannot observe is either
    malfunctioning or lying about its own capability. Either way the report is refused: a
    capability declared before the run is the thing that makes a blind spot disclosable, and
    it is worthless if per-case reports can exceed it.
    """
    declared = provider.observable_classes()
    over = [e for e in observation.effects if e not in declared]
    if over:
        raise ProviderContractViolation(
            f"{observation.operation_id}/{observation.tool_id}: provider "
            f"{provider.observer_identity()!r} reported {over} but declared it can observe "
            f"only {sorted(declared)}. A per-case report cannot exceed the declared capability."
        )
    return observation


def unobservable_classes(provider: BoundaryObservationProvider) -> FrozenSet[str]:
    """Effect classes this provider can never see. Recorded in evidence as a disclosed
    blind spot, so "no prohibited effects found" can be read against what was lookable-for."""
    epistemic = frozenset(c.value for c in EPISTEMIC_CLASSES)
    return frozenset(OBSERVABLE_EFFECT_CLASSES - provider.observable_classes() - epistemic)
