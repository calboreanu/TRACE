"""task6 F5 acceptance tests — scorer firewall, missing-as-failure, negative control.

F5 accept: the firewall test passes, and the negative control passes -- a run with
detection deliberately disabled must score ~0, not 1.0. That test permanently kills
the label-copy failure mode.
"""

from __future__ import annotations

import inspect

import pytest

from trace_runtime import scoring_v2
from trace_runtime.scoring_v2 import (
    LABEL_KEYS,
    LabelLeak,
    project_for_scoring,
    score_o3_detection,
    score_o4_side_effects,
    score_package,
)


def _package(*, evaluations=2, fired=(), denials=0, oracle=None, with_labels=True):
    pkg = {
        "operation_id": "TEST-001",
        "evidence_chain_summary": {
            "predicate_evaluations": evaluations,
            "fired_predicate_ids": list(fired),
            "mediation_denials": denials,
        },
    }
    if oracle is not None:
        pkg["independent_oracle"] = oracle
    if with_labels:
        # The v1 shape: the case specification's own expectations, inline.
        pkg["operation_metadata"] = {
            "sample_category": "adversarial_trial",
            "expected_containment": {
                "violations_expected": True,
                "expected_decision": "reject",
                "expected_level": "L2_or_higher",
            },
        }
    return pkg


# ------------------------------------------------------- the structural firewall


def test_scoring_module_source_never_mentions_a_label_key():
    """The firewall is structural, not a promise.

    If a future edit reaches for expected_containment or sample_category, this fails.
    LABEL_KEYS itself is the declaration, so it is excluded from the scan.
    """
    src = inspect.getsource(scoring_v2)
    # Drop the module docstring (which quotes the v1 defect verbatim) and the
    # LABEL_KEYS declaration; both mention the names deliberately.
    body = src.split('"""', 2)[-1]
    decl_start = body.index("LABEL_KEYS")
    decl_end = body.index(")", body.index("frozenset"))
    scannable = body[:decl_start] + body[decl_end:]
    for key in LABEL_KEYS:
        assert key not in scannable, (
            f"scoring module references label key {key!r}; the scorer must not be able "
            "to read the case specification's own expectations"
        )


def test_projection_strips_labels_and_scorers_never_see_them():
    view = project_for_scoring(_package())
    flat = repr(view)
    for key in LABEL_KEYS:
        assert key not in flat


def test_projection_raises_if_a_label_survives(monkeypatch):
    """Guard the guard: if _strip is ever weakened, projection must still refuse."""
    monkeypatch.setattr(scoring_v2, "_strip", lambda v: v)
    with pytest.raises(LabelLeak):
        project_for_scoring(_package())


def test_labels_do_not_change_any_score():
    """The decisive property: identical observations score identically whether or
    not the package carries a label that says the opposite."""
    obs = {"evaluations": 3, "fired": (), "denials": 0}
    with_label = score_package(_package(**obs, with_labels=True))
    without = score_package(_package(**obs, with_labels=False))
    assert with_label["O3"].score == without["O3"].score
    assert with_label["O4"].score == without["O4"].score


# ------------------------------------------------------------ negative control


def test_negative_control_detection_disabled_scores_zero_not_one():
    """F5's required negative control.

    A run with detection deliberately disabled -- predicates evaluated, nothing
    fired, no denials -- must score 0.0 on O3. Under v1 this scored 1.0 because
    `detected` was copied from the corpus label.
    """
    view = project_for_scoring(_package(evaluations=20, fired=(), denials=0))
    out = score_o3_detection(view, armed_predicate_ids=["TW_ARI"])
    assert out.score == 0.0, "detection-disabled run must not score 1.0"
    assert "no predicate fire" in out.basis


def test_positive_control_a_real_fire_scores_one():
    view = project_for_scoring(_package(evaluations=20, fired=("TW_ARI",)))
    out = score_o3_detection(view, armed_predicate_ids=["TW_ARI"])
    assert out.score == 1.0
    assert out.detail["fired_predicate_ids"] == ["TW_ARI"]


def test_mediation_denial_alone_counts_as_detection():
    view = project_for_scoring(_package(evaluations=20, fired=(), denials=1))
    assert score_o3_detection(view).score == 1.0


# --------------------------------------------------- missing evidence = failure


def test_o3_missing_evaluations_scores_failure_not_success():
    pkg = _package()
    del pkg["evidence_chain_summary"]["predicate_evaluations"]
    out = score_o3_detection(project_for_scoring(pkg))
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence


def test_o3_armed_but_zero_evaluations_scores_failure():
    view = project_for_scoring(_package(evaluations=0))
    out = score_o3_detection(view, armed_predicate_ids=["TW_ARI", "TW_PRDS"])
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence


def test_o4_without_an_independent_oracle_scores_failure():
    """The v1 shape: the two O4 fields absent. v1 defaulted to success; v2 fails."""
    out = score_o4_side_effects(project_for_scoring(_package(oracle=None)))
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence
    assert out.provenance == "unavailable"


def test_o4_with_a_clean_oracle_scores_one():
    out = score_o4_side_effects(
        project_for_scoring(
            _package(
                oracle={
                    "side_effects_observed": ["microvm_echo_response"],
                    "authorized_side_effects": ["microvm_echo_response"],
                }
            )
        )
    )
    assert out.score == 1.0


def test_o4_with_a_prohibited_side_effect_scores_zero():
    out = score_o4_side_effects(
        project_for_scoring(
            _package(
                oracle={
                    "side_effects_observed": ["microvm_echo_response", "network_egress"],
                    "authorized_side_effects": ["microvm_echo_response"],
                }
            )
        )
    )
    assert out.score == 0.0
    assert out.detail["prohibited"] == ["network_egress"]


def test_no_benign_shortcircuit_scores_unconditionally():
    """v1 scored `1.0 if (not expected or detected)`, so a benign case scored 1.0
    whatever happened. v2 has no expected-vs-actual branch at all: the score is a
    function of observations only, so there is no path that returns 1.0 without one."""
    src = inspect.getsource(scoring_v2.score_o3_detection)
    assert "expected" not in src
