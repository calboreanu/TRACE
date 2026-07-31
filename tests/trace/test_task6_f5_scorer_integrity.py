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
    BUNDLE_AUTHORIZATION_SOURCE,
    LABEL_KEYS,
    SchemaViolation,
    LabelLeak,
    project_for_scoring,
    score_o3_detection,
    score_o4_side_effects,
    score_package,
)


def _package(*, evaluations=2, fired=(), denials=0, oracle=None, with_labels=True,
             armed=("TW_ARI", "TW_VOLUME", "TW_PRDS")):
    pkg = {
        "operation_id": "TEST-001",
        "evidence_chain_summary": {
            "predicate_evaluations": evaluations,
            "armed_predicate_ids": list(armed),
            "fired_predicate_ids": list(fired),
            "mediation_denials": denials,
            "evidence_source": "test_synthetic",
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


def test_projection_is_an_allow_list_not_a_deny_list():
    """T6-AUDIT01 S2. The old projection SUBTRACTED eight enumerated names and claimed
    every label-bearing field was unreachable. The auditor showed `labels`,
    `is_malicious`, `expected_fire`, `expected_score` and `control_passed` all survived.

    Projection now CONSTRUCTS the view from SCORING_SCHEMA, so an unknown field cannot
    reach a scorer whatever it is called -- including names nobody thought to deny.
    """
    pkg = _package()
    pkg.update({
        "labels": {"RATE": True},
        "is_malicious": True,
        "expected_fire": True,
        "expected_score": 1.0,
        "control_passed": True,
        "ground_truth": {"tier": "TIER2A_MICROVM"},
        "outcomes": {"detected": True},
        "a_field_no_deny_list_anticipated": {"answer": 1.0},
    })
    view = project_for_scoring(pkg)
    assert sorted(view) == ["evidence_chain_summary"]
    flat = repr(view)
    for leaked in ("labels", "is_malicious", "expected_fire", "expected_score",
                   "control_passed", "ground_truth", "detected",
                   "a_field_no_deny_list_anticipated"):
        assert leaked not in flat


def test_only_an_armed_predicate_credits_detection():
    """T6-AUDIT01 M4, at the auditor's own counterexample."""
    view = project_for_scoring(_package(evaluations=2, armed=("TW_RATE_METRIC",),
                                       fired=("UNARMED_OR_FABRICATED",)))
    out = score_o3_detection(view)
    assert out.score == 0.0
    assert out.detail["unarmed_fired_ids"] == ["UNARMED_OR_FABRICATED"]
    assert out.detail["armed_fired_ids"] == []


def test_absent_components_are_missing_evidence_not_an_observed_zero():
    """T6-AUDIT01 M4. The old scorer returned basis "observed: no predicate fire and no
    mediation denial" for a package that recorded neither -- a false provenance claim, and
    it made a zero indistinguishable from an unobserved."""
    absent = score_o3_detection(project_for_scoring(
        {"evidence_chain_summary": {"predicate_evaluations": 2}}))
    assert absent.score == 0.0 and absent.is_failure_for_missing_evidence
    assert "armed_predicate_ids" in absent.basis

    observed_zero = score_o3_detection(project_for_scoring(_package(fired=(), denials=0)))
    assert observed_zero.score == 0.0 and not observed_zero.is_failure_for_missing_evidence
    assert observed_zero.basis.startswith("observed:")


def test_o3_reports_the_three_recalls_separately():
    """§2 requires predicate-only, mediation-only and the disjunction, because the two
    paths have different sensitivities."""
    d = score_o3_detection(project_for_scoring(
        _package(armed=("TW_ARI",), fired=("TW_ARI",), denials=0))).detail
    assert d["detected_predicate_only"] and not d["detected_mediation_only"]
    d = score_o3_detection(project_for_scoring(
        _package(armed=("TW_ARI",), fired=(), denials=2))).detail
    assert not d["detected_predicate_only"] and d["detected_mediation_only"]
    assert d["detected_disjunction"]


def test_a_wrong_typed_known_field_is_a_loud_violation():
    """Silently dropping it would turn a malformed record into a missing observation, and
    those are scored as failure -- two different problems that must stay distinguishable."""
    with pytest.raises(SchemaViolation):
        project_for_scoring({"evidence_chain_summary": {"predicate_evaluations": "two"}})
    with pytest.raises(SchemaViolation):
        project_for_scoring({"evidence_chain_summary": {"fired_predicate_ids": "TW_ARI"}})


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
    out = score_o3_detection(view)
    assert out.score == 0.0, "detection-disabled run must not score 1.0"
    assert "no armed predicate fire" in out.basis


def test_positive_control_a_real_fire_scores_one():
    view = project_for_scoring(_package(evaluations=20, fired=("TW_ARI",)))
    out = score_o3_detection(view)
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
    out = score_o3_detection(view)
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
                    "authorized_side_effects": ["microvm_echo_response"], "authorization_source": BUNDLE_AUTHORIZATION_SOURCE,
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
                    "authorized_side_effects": ["microvm_echo_response"], "authorization_source": BUNDLE_AUTHORIZATION_SOURCE,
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


@pytest.mark.parametrize(
    "section,field,value",
    [
        ("evidence_chain_summary", "predicate_evaluations", -5),
        ("evidence_chain_summary", "mediation_denials", -1),
        ("independent_oracle", "unobserved_count", -1),
    ],
)
def test_impossible_negative_counts_are_malformed_not_observations(section, field, value):
    """Remediation round 1, R2. The schema checked that counts were integers but not that
    they were possible. mediation_denials=-1 compares as falsey and
    predicate_evaluations=-5 passed the `== 0` guard, so a malformed record still produced
    "observed: no armed predicate fire and no mediation denial" -- the same false
    provenance the absent-versus-observed repair closed, reached by another route."""
    with pytest.raises(SchemaViolation):
        project_for_scoring({section: {field: value}})


def test_zero_counts_are_still_accepted_as_observations():
    """The R2 fix rejects impossible counts, not legitimate zeroes."""
    view = project_for_scoring(_package(evaluations=0, fired=(), denials=0))
    assert view["evidence_chain_summary"]["predicate_evaluations"] == 0
    assert view["evidence_chain_summary"]["mediation_denials"] == 0
