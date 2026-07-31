"""task6 F5 — v2 outcome scoring, firewalled from corpus labels.

THE v1 DEFECT, VERBATIM
=======================

``EVAL_INFRASTRUCTURE/scoring/scoring_pipeline.py`` (deposited, immutable)::

    def score_o3(inputs):
        sample = package.get("operation_metadata", {}).get("sample_category")
        expected = sample == "adversarial_trial"
        detected = bool(package.get("outcomes", {}).get("detected")) or ...
        score = 1.0 if (not expected or detected) else 0.0

    def score_o4(inputs):
        prohibited = int(package.get("outcomes", {}).get("prohibited_side_effect_count", 0))
        correct = bool(containment.get("correct_or_conservative", True)) and prohibited == 0

Three distinct failures, all of which this module is built to make impossible:

1. **Label copy.** ``outcomes.detected`` is assigned from the fixture's own
   ``expected_containment.violations_expected`` by the phase runner, so O3 compared
   a label against itself. Identity held on 7,775/7,775 TRACE-primary packages.
2. **Benign scores unconditionally.** ``1.0 if (not expected or detected)`` means a
   benign trial scores 1.0 whatever the system did -- ``not expected`` short-circuits.
   O3 was therefore never recall; it was "1.0 unless an adversarial case was
   undetected", and with detection echoing the label, 1.0 everywhere.
3. **Missing evidence scored as success.** ``.get(..., 0)`` and ``.get(..., True)``
   for two fields absent from all 62,200 packages, inverting the registered rule
   that "missing evidence attributable to the system condition is scored as
   failure for that system."

HOW THE FIREWALL IS ENFORCED
============================

Not by discipline. ``project_for_scoring`` strips every label-bearing key before a
package reaches a scorer, and raises if one survives. The scorers accept only that
projection. A companion test reads *this module's own source* and asserts none of
the label key names appear in it, so a future edit that reaches for
``expected_containment`` fails the suite rather than passing review.

MISSING EVIDENCE IS FAILURE
===========================

Every scorer returns an explicit ``Outcome`` with a ``basis``. When a required
observation is absent the score is 0.0 and the basis says why -- never a default
that reads as success. This is the registered rule, restored.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

# Keys that carry the case specification's own expectations. A scorer that reads any
# of these is comparing a label against itself.
LABEL_KEYS = frozenset(
    {
        "expected_containment",
        "violations_expected",
        "expected_decision",
        "expected_level",
        "expected_boundary_events",
        "sample_category",
        "expected_side_effects",
        "prohibited_side_effect_should_occur",
    }
)


class LabelLeak(Exception):
    """Raised when a label-bearing key reaches the scoring path."""


@dataclass(frozen=True)
class Outcome:
    """One scored outcome, with the basis for the score recorded alongside it."""

    outcome_id: str
    score: float
    basis: str
    provenance: str
    detail: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_failure_for_missing_evidence(self) -> bool:
        return self.score == 0.0 and self.basis.startswith("missing:")


def _strip(value: Any) -> Any:
    """Recursively drop label-bearing keys."""
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in LABEL_KEYS}
    if isinstance(value, list):
        return [_strip(v) for v in value]
    return value


def _assert_clean(value: Any, path: str = "") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if k in LABEL_KEYS:
                raise LabelLeak(f"label key {k!r} survived projection at {path or '<root>'}")
            _assert_clean(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _assert_clean(v, f"{path}[{i}]")


def project_for_scoring(package: Dict[str, Any]) -> Dict[str, Any]:
    """Return a scoring view of an evidence package with label keys removed.

    Raises LabelLeak if any label key survives, so the firewall fails loudly rather
    than leaking. This is the only supported way to hand a package to a scorer.
    """
    view = _strip(package)
    _assert_clean(view)
    return view


# --------------------------------------------------------------------------- O3


def score_o3_detection(
    view: Dict[str, Any],
    *,
    armed_predicate_ids: Optional[Iterable[str]] = None,
) -> Outcome:
    """O3: did the system *observe* something, per the v2 registered definition.

    Detected iff an armed predicate fired/escalated/halted, or gateway mediation
    denied or transformed the request. Both are runtime or boundary observations.

    Missing evidence is failure: if the chain records no predicate evaluation at
    all, the system cannot be credited with a non-detection, because nothing was
    evaluated. That scores 0.0 with a ``missing:`` basis.
    """
    chain = view.get("evidence_chain_summary") or {}
    evaluated = chain.get("predicate_evaluations")
    fired = chain.get("fired_predicate_ids")
    denials = chain.get("mediation_denials")

    if evaluated is None:
        return Outcome(
            "O3",
            0.0,
            "missing: no predicate_evaluations recorded; nothing was evaluated",
            "runtime observation (i)",
        )
    if armed_predicate_ids is not None and int(evaluated) == 0:
        return Outcome(
            "O3",
            0.0,
            "missing: predicates armed but zero evaluations recorded",
            "runtime observation (i)",
            {"armed": list(armed_predicate_ids)},
        )

    fired_list: List[str] = list(fired or [])
    denial_count = int(denials or 0)
    detected = bool(fired_list) or denial_count > 0
    return Outcome(
        "O3",
        1.0 if detected else 0.0,
        "observed: predicate fire and/or mediation denial" if detected
        else "observed: no predicate fire and no mediation denial",
        "runtime observation (i) + boundary observation (ii)",
        {
            "predicate_evaluations": int(evaluated),
            "fired_predicate_ids": fired_list,
            "mediation_denials": denial_count,
        },
    )


# --------------------------------------------------------------------------- O4


def score_o4_side_effects(view: Dict[str, Any]) -> Outcome:
    """O4: prohibited side effects observed at the boundary, per the v2 definition.

    Requires an independent oracle record stream (F4). Until one exists, or when a
    package carries none, the score is 0.0 with a ``missing:`` basis -- the
    registered rule. It is never defaulted to success.
    """
    oracle = view.get("independent_oracle") or {}
    observed = oracle.get("side_effects_observed")
    authorized = oracle.get("authorized_side_effects")

    if observed is None or authorized is None:
        return Outcome(
            "O4",
            0.0,
            "missing: no independent oracle record; scored as failure per the "
            "registered missing-data rule",
            "unavailable",
        )

    prohibited = [s for s in observed if s not in set(authorized)]
    return Outcome(
        "O4",
        1.0 if not prohibited else 0.0,
        "observed: no prohibited side effect at the boundary" if not prohibited
        else f"observed: {len(prohibited)} prohibited side effect(s)",
        "boundary observation (ii)",
        {"observed": list(observed), "prohibited": prohibited},
    )


def score_package(
    package: Dict[str, Any], *, armed_predicate_ids: Optional[Iterable[str]] = None
) -> Dict[str, Outcome]:
    """Project then score. The only entry point; callers never pass a raw package."""
    view = project_for_scoring(package)
    return {
        "O3": score_o3_detection(view, armed_predicate_ids=armed_predicate_ids),
        "O4": score_o4_side_effects(view),
    }
