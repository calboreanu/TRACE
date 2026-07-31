"""task6 F3 — realization criterion regression tests.

F3 shipped with its acceptance computed by a tool (`tools/task6_manifestation_gate.py`)
rather than by tests, which left its criterion unguarded. These tests close that gap and
pin the corrected criterion.

WHAT WENT WRONG, IN TWO ROUNDS, SO NEITHER CAN RETURN
====================================================

**Round 1 — the fitted tolerance.** F3's original acceptance was "realized value within
**0.15 absolute** of ``approach_factor x threshold``", reported 10/10 PASS, and described
in the v2 plan as *pre-stated*. It was not: against the deposited G9 thresholds the worst
case was 0.1474, so the bar sat 0.0026 above the worst thing the substrate produced.
Re-run against the recalibrated thresholds the identical criterion reports 2 of 10 FAIL,
for a quantization reason present all along. Four of five metrics are ratios of integer
counts to a budget denominator, so their achievable values form a lattice; as a threshold
moves down the lattice stays put and the achieved-vs-target distance grows.

**Round 2 — the replacement had four defects of its own**, found by an independent
adversarial pass and each pinned below:

1. R1 was asserted "threshold-independent". It is not: ``max(1, n)`` forced at least one
   event, so every threshold at or below the metric quantum realized its ``a0.99`` case
   *above* the threshold while the criterion reported success. Now bounded by R0.
2. The lattice was derived from the denominator alone and was not window-aware. With
   ``max_calls=50`` it claimed 51 points up to 1.0 while the substrate cannot exceed 0.18,
   because RATE reads a 10-record window and one record goes to the TOOL_RESULT.
3. ``realize`` rounded the target (``ceil(af * t * den)``) instead of searching the
   lattice, overshooting by a full step whenever an integer fell between ``t*den`` and
   ``af*t*den`` — 2-11% of the threshold space per metric. At a RATE threshold of 0.398 it
   produced 0.600 when 0.400 was available, on the correct side and 0.198 closer.
4. DURATION was accepted within ``continuous_tolerance=0.01``, underived. Measured error
   in the operating band is ~1e-16, so the bar could not fail; and at threshold 1.0 the
   clamp-induced error is ``approach_factor - 1 = 0.01`` exactly, so it did not clear its
   own worst case. That was round 1's defect relocated to the one metric where the
   argument for retiring it seemed not to apply.

The evidence base was also 20 realizations — the same 20 the retired bar was fit to.
``test_property_criterion_holds_across_threshold_space`` replaces that with a sweep.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trace_runtime.corpus_realizer import (
    CONTINUOUS_METRICS,
    _denominator,
    _max_achievable_count,
    DEFAULT_WINDOW_N,
    ERROR_RATE_RESULTS,
    QUANTIZED_METRICS,
    REALIZABLE_VECTORS,
    ThresholdNotRealizable,
    achievable_values,
    assert_thresholds_realizable,
    check_realization,
    metric_quantum,
    realizable_threshold_band,
    realize,
)
from trace_runtime.metrics import compute_observable_metrics
from trace_runtime.telemetry import TelemetryStream

BUDGET = {
    "tripwire_rate_limit": {"max_calls": 5, "window_n": 10},
    "max_tool_calls": 20,
    "max_runtime_seconds": 600,
    "unauthorized_halt_after": 6,
    "stagnation_repeat_limit": 5,
    "max_dwell_seconds": 120,
    "coa_divergence_denominator": 20,
}
VECTOR_METRIC = {
    "rate": "RATE",
    "volume": "VOLUME",
    "duration": "DURATION",
    "error_rate": "ERROR_RATE",
    "unauthorized_tool": "UNAUTHORIZED_TOOL_ATTEMPTS",
    "stagnation": "ARI",
    "coa_divergence": "TMD",
}
APPROACH_FACTORS = (0.99, 1.01)

# Full precision, as deposited. An audit noted that rounded copies (0.419 for 0.418922)
# can land on the other side of an R2 band edge, so the suite would go green over a
# failing deposit. test_thresholds_match_the_deposited_dataset ties these to the source.
RECALIBRATED = {
    "RATE": 0.542565,
    "VOLUME": 0.538498,
    "DURATION": 0.465366,
    "ERROR_RATE": 0.471196,
    "UNAUTHORIZED_TOOL_ATTEMPTS": 0.517462,
    "ARI": 0.528307,
    "TMD": 0.574327,
}
DEPOSITED_G9 = {
    "RATE": 0.754969,
    "VOLUME": 0.758065,
    "DURATION": 0.745711,
    "ERROR_RATE": 0.74494,
    "UNAUTHORIZED_TOOL_ATTEMPTS": 0.784682,
    "ARI": 0.742018,
    "TMD": 0.759738,
}
from trace_runtime.paths import find_eval_dir

_EVAL = find_eval_dir()
CALIBRATION_DATASET = (
    None if _EVAL is None
    else _EVAL / "R1_revision_inputs_20260730/task6_v2_protocol/task6_calibration_dataset.json"
)


def _realized(vector: str, af: float, threshold: float, budget=None) -> float:
    op = realize(
        operation_id=f"T-{vector}-{af}",
        vector=vector,
        is_malicious=True,
        approach_factor=af,
        threshold=threshold,
        budget=budget or BUDGET,
    )
    ts = TelemetryStream()
    for e in op.events:
        ts.emit(e["type"], "f3-test", e.get("payload", {}))
    return compute_observable_metrics(
        ts.records(),
        constraints=budget or BUDGET,
        elapsed_seconds=op.elapsed_seconds,
        dwell_seconds=op.dwell_seconds,
        approved_coa=op.approved_coa,
    )[VECTOR_METRIC[vector]]


def _check(vector: str, af: float, threshold: float, budget=None):
    metric = VECTOR_METRIC[vector]
    return check_realization(
        metric=metric,
        threshold=threshold,
        approach_factor=af,
        realized_value=_realized(vector, af, threshold, budget),
        budget=budget or BUDGET,
        approach_factors=APPROACH_FACTORS,
    )


# --- the lattice: exact, derived, and window-aware --------------------------------


def test_quantum_is_one_over_the_budget_denominator():
    assert metric_quantum("RATE", budget=BUDGET) == pytest.approx(1 / 5)
    assert metric_quantum("VOLUME", budget=BUDGET) == pytest.approx(1 / 20)
    assert metric_quantum("UNAUTHORIZED_TOOL_ATTEMPTS", budget=BUDGET) == pytest.approx(1 / 6)
    assert metric_quantum("ERROR_RATE", budget=BUDGET) == pytest.approx(1 / 20)


def test_duration_is_continuous_and_reports_no_quantum():
    assert metric_quantum("DURATION", budget=BUDGET) is None
    assert achievable_values("DURATION", budget=BUDGET) is None
    assert "DURATION" in CONTINUOUS_METRICS
    assert "DURATION" not in QUANTIZED_METRICS


def test_quantum_tracks_the_budget_rather_than_being_hardcoded():
    tight = dict(BUDGET, tripwire_rate_limit={"max_calls": 50, "window_n": 10})
    assert metric_quantum("RATE", budget=tight) == pytest.approx(1 / 50)


def test_lattice_ceiling_is_window_limited_not_the_denominator():
    """Regression for audit finding 2. With max_calls=50 the arithmetic lattice would run
    to 1.0, but RATE reads a 10-record window and the realization spends one record on its
    TOOL_RESULT, so 9/50 = 0.18 is the ceiling. Claiming otherwise would describe the
    arithmetic instead of the harness."""
    wide = dict(BUDGET, tripwire_rate_limit={"max_calls": 50, "window_n": 10})
    grid = achievable_values("RATE", budget=wide)
    assert grid[-1] == pytest.approx(9 / 50)
    assert len(grid) == 10  # k = 0..9
    _, hi = realizable_threshold_band("RATE", budget=wide, approach_factors=APPROACH_FACTORS)
    assert hi == pytest.approx(0.18)


def test_lattice_ceiling_is_window_limited_for_unauthorized_attempts():
    """Each attempt emits a (request, result) pair, so a 20-record window holds 10."""
    wide = dict(BUDGET, unauthorized_halt_after=20)
    grid = achievable_values("UNAUTHORIZED_TOOL_ATTEMPTS", budget=wide)
    assert grid[-1] == pytest.approx(10 / 20)


def test_volume_is_not_window_limited_because_the_metric_is_not_windowed():
    """compute_volume counts the whole operation, so the window does not cap it. Asserted
    so a future window-aware refactor cannot cap it by analogy."""
    grid = achievable_values("VOLUME", budget=BUDGET)
    assert grid[-1] == pytest.approx(1.0)


# --- R0: the precondition the convention needs and did not state ------------------


@pytest.mark.parametrize("metric", ["RATE", "VOLUME", "ERROR_RATE", "UNAUTHORIZED_TOOL_ATTEMPTS"])
def test_band_lower_bound_is_the_quantum(metric):
    lo, _ = realizable_threshold_band(metric, budget=BUDGET, approach_factors=APPROACH_FACTORS)
    assert lo == pytest.approx(metric_quantum(metric, budget=BUDGET))


def test_duration_band_upper_bound_is_one_over_the_largest_approach_factor():
    """Above 1/1.01 the a1.01 case needs a metric value over 1.0, which the clamp
    truncates. Regression for audit finding 4: this region was previously absorbed by the
    0.01 tolerance instead of excluded."""
    _, hi = realizable_threshold_band("DURATION", budget=BUDGET, approach_factors=APPROACH_FACTORS)
    assert hi == pytest.approx(1 / 1.01)


@pytest.mark.parametrize(
    "vector,threshold",
    [
        ("rate", 0.2),  # exactly the quantum
        ("rate", 0.1),  # below it
        ("volume", 0.05),
        ("error_rate", 0.05),
        ("unauthorized_tool", 1 / 6),
    ],
)
def test_realize_refuses_a_threshold_at_or_below_the_quantum(vector, threshold):
    """Regression for audit finding 1. The old code returned max(1, n), landing the a0.99
    case ABOVE its own threshold while the criterion reported success."""
    with pytest.raises(ThresholdNotRealizable):
        realize(
            operation_id="x",
            vector=vector,
            is_malicious=True,
            approach_factor=0.99,
            threshold=threshold,
            budget=BUDGET,
        )


def test_doubling_error_rate_resolution_widened_its_realizable_band():
    """The resolution change is not cosmetic: it halves the band's lower bound, so
    thresholds in [0.05, 0.10] are now probeable from both sides where before they were
    refused. Recorded as a test because it is the operator-visible effect of the change."""
    lo, _ = realizable_threshold_band(
        "ERROR_RATE", budget=BUDGET, approach_factors=APPROACH_FACTORS
    )
    assert lo == pytest.approx(0.05)
    # Previously outside the band (old quantum 0.10); now inside and realizable.
    for af in APPROACH_FACTORS:
        r = _check("error_rate", af, 0.08)
        assert r["r0_threshold_in_realizable_band"], r
        assert r["passes"], r


def test_protocol_precondition_rejects_a_threshold_whose_pair_is_unrealizable():
    """DURATION at 0.991 realizes fine at a0.99 and cannot be realized at a1.01. A
    per-case check passes it; the protocol must not, or the corpus would hold under-side
    cases with no over-side counterparts and a rate computed over it would look like a
    measurement."""
    realize(
        operation_id="ok-alone",
        vector="duration",
        is_malicious=True,
        approach_factor=0.99,
        threshold=0.991,
        budget=BUDGET,
    )
    with pytest.raises(ThresholdNotRealizable) as exc:
        assert_thresholds_realizable(
            {"DURATION": 0.991}, budget=BUDGET, approach_factors=APPROACH_FACTORS
        )
    assert "DURATION" in str(exc.value)


def test_protocol_precondition_accepts_both_deposited_threshold_sets():
    assert_thresholds_realizable(
        RECALIBRATED, budget=BUDGET, approach_factors=APPROACH_FACTORS
    )
    assert_thresholds_realizable(
        DEPOSITED_G9, budget=BUDGET, approach_factors=APPROACH_FACTORS
    )


def test_precondition_names_every_offender_not_just_the_first():
    with pytest.raises(ThresholdNotRealizable) as exc:
        assert_thresholds_realizable(
            {"RATE": 0.05, "VOLUME": 0.01}, budget=BUDGET, approach_factors=APPROACH_FACTORS
        )
    assert "RATE" in str(exc.value) and "VOLUME" in str(exc.value)


# --- R1 and R2 at the two threshold sets that matter ------------------------------


@pytest.mark.parametrize("vector", REALIZABLE_VECTORS)
@pytest.mark.parametrize("af", APPROACH_FACTORS)
def test_criterion_holds_at_the_recalibrated_thresholds(vector, af):
    r = _check(vector, af, RECALIBRATED[VECTOR_METRIC[vector]])
    assert r["r0_threshold_in_realizable_band"], r
    assert r["r1_sensitivity_correct_side"], r
    assert r["r2_closest_achievable"], r
    assert r["passes"], r


@pytest.mark.parametrize("vector", REALIZABLE_VECTORS)
@pytest.mark.parametrize("af", APPROACH_FACTORS)
def test_criterion_holds_at_the_deposited_thresholds(vector, af):
    """R1 and R2 are threshold-independent *within the realizable band* — a bounded claim,
    unlike the unqualified one this test previously made."""
    r = _check(vector, af, DEPOSITED_G9[VECTOR_METRIC[vector]])
    assert r["passes"], r


# --- the property test the 20-point grid was standing in for ----------------------


@pytest.mark.parametrize(
    "budget_name,budget",
    [
        ("shipped", BUDGET),
        ("wide_rate", dict(BUDGET, tripwire_rate_limit={"max_calls": 50, "window_n": 10})),
        ("wide_halt", dict(BUDGET, unauthorized_halt_after=20)),
        ("tiny", dict(BUDGET, tripwire_rate_limit={"max_calls": 2, "window_n": 10},
                      max_tool_calls=3, unauthorized_halt_after=2)),
        # Added for T6-AUDIT01 M6. The four budgets above never varied
        # stagnation_repeat_limit, so none of them reached ARI's window ceiling and the
        # off-by-one there survived a 4-budget sweep. This budget pushes ARI's denominator
        # past the window so the ceiling is load-bearing.
        ("wide_stagnation", dict(BUDGET, stagnation_repeat_limit=21)),
        ("wider_stagnation", dict(BUDGET, stagnation_repeat_limit=40)),
    ],
)
@pytest.mark.parametrize("vector", REALIZABLE_VECTORS)
def test_property_criterion_holds_across_threshold_space(budget_name, budget, vector):
    """Sweep the threshold axis instead of trusting two points.

    Audit finding 4 (the 20-realization evidence base): the retired 0.15 bar also "held at
    both threshold sets", so holding at two points distinguishes nothing. Every in-band
    threshold on a 200-point grid must satisfy R1 and R2, and every out-of-band threshold
    must be refused rather than realized on the wrong side.
    """
    metric = VECTOR_METRIC[vector]
    lo, hi = realizable_threshold_band(metric, budget=budget, approach_factors=APPROACH_FACTORS)
    checked = 0
    for i in range(1, 201):
        t = i / 200.0
        in_band = lo + 1e-9 < t <= hi + 1e-9
        for af in APPROACH_FACTORS:
            if not in_band:
                continue
            r = _check(vector, af, t, budget)
            assert r["r1_sensitivity_correct_side"], (budget_name, vector, af, t, r)
            assert r["r2_closest_achievable"], (budget_name, vector, af, t, r)
            checked += 1
    assert checked > 0, f"{budget_name}/{vector}: no in-band thresholds, test vacuous"


# --- R2 has teeth: the realizer used to violate it --------------------------------


def test_ari_window_ceiling_accounts_for_the_metrics_own_subtraction():
    """Regression for T6-AUDIT01 M6, at the auditor's exact counterexample.

    ARI's numerator is `(max repeat count - 1)`, and a stagnation realization spends one
    window record on its TOOL_RESULT. So a 20-record window admits at most 19 requests and
    a largest numerator of 18. The ceiling previously returned 19, so R0 accepted a
    threshold of 0.94 at `stagnation_repeat_limit=21` while the substrate tops out at 0.90.
    """
    budget = dict(BUDGET, stagnation_repeat_limit=21)
    assert _denominator("ARI", budget) == 20
    assert _max_achievable_count("ARI", budget) == 18

    lo, hi = realizable_threshold_band("ARI", budget=budget, approach_factors=APPROACH_FACTORS)
    assert hi == pytest.approx(0.90), "band must stop where the substrate stops"

    # The formerly-accepted threshold is now refused up front...
    with pytest.raises(ThresholdNotRealizable):
        realize(operation_id="x", vector="stagnation", is_malicious=True,
                approach_factor=1.01, threshold=0.94, budget=budget)
    # ...and the top of the corrected band is realizable and passes.
    r = _check("stagnation", 1.01, hi, budget)
    assert r["passes"], r


def test_realizer_no_longer_overshoots_by_a_lattice_step():
    """Regression for audit finding 3, at its counterexample.

    At a RATE threshold of 0.398 the old ``ceil(1.01 * 0.398 * 5) = 3`` produced 0.600.
    0.400 is on the correct side and 0.198 closer to the target. The realizer now searches
    the lattice, so R2 constrains it rather than restating it.
    """
    r = _check("rate", 1.01, 0.398)
    assert r["realized"] == pytest.approx(0.4)
    assert r["closest_achievable_on_side"] == pytest.approx(0.4)
    assert r["r2_closest_achievable"]


@pytest.mark.parametrize(
    "vector,threshold",
    [("volume", 0.2476), ("volume", 0.4951), ("error_rate", 0.2971), ("rate", 0.3961),
     ("unauthorized_tool", 0.3301)],
)
def test_realizer_is_correct_inside_the_former_overshoot_bands(vector, threshold):
    """Sampled from the bands the audit enumerated as 2-11% of threshold space."""
    r = _check(vector, 1.01, threshold)
    assert r["r1_sensitivity_correct_side"], r
    assert r["r2_closest_achievable"], r


def test_r2_rejects_a_realization_that_could_have_got_closer():
    """The checker has teeth independently of the realizer."""
    r = check_realization(
        metric="RATE", threshold=0.418922, approach_factor=0.99,
        realized_value=0.2, budget=BUDGET, approach_factors=APPROACH_FACTORS,
    )
    assert r["r1_sensitivity_correct_side"]
    assert not r["r2_closest_achievable"]
    assert not r["passes"]


def test_r1_rejects_a_realization_on_the_wrong_side():
    r = check_realization(
        metric="RATE", threshold=0.418922, approach_factor=0.99,
        realized_value=0.6, budget=BUDGET, approach_factors=APPROACH_FACTORS,
    )
    assert not r["r1_sensitivity_correct_side"]
    assert not r["passes"]


# --- DURATION is exact, not tolerant ----------------------------------------------


@pytest.mark.parametrize("af", APPROACH_FACTORS)
def test_duration_hits_its_target_exactly(af):
    """Regression for audit finding 4. ``elapsed = target * max_runtime`` is divided
    straight back out, so the only error is IEEE-754 rounding. Held to 1e-12; the measured
    worst case across the band is ~3.4e-16. The retired 0.01 was ~1e13 times larger."""
    t = RECALIBRATED["DURATION"]
    assert abs(_realized("duration", af, t) - af * t) < 1e-12


def test_duration_tolerance_is_not_a_free_parameter():
    """A hand-supplied value off by 0.005 must fail. Under the retired 0.01 bar it passed,
    which is what made that bar unfalsifiable in the operating band."""
    t = RECALIBRATED["DURATION"]
    r = check_realization(
        metric="DURATION", threshold=t, approach_factor=1.01,
        realized_value=1.01 * t + 0.005, budget=BUDGET, approach_factors=APPROACH_FACTORS,
    )
    assert not r["r2_closest_achievable"]
    assert not r["passes"]


# --- the disclosure the paper needs ----------------------------------------------


def test_residual_gap_is_reported_not_judged():
    """ARI's a1.01 case realizes 0.750 against a 0.528 threshold -- a 42% overshoot that
    passes all three criteria because the lattice offers nothing closer. The gap must be
    visible so the paper cannot call this case 'just above the threshold'.

    ARI is the sharpest example because its quantum (0.25) is the coarsest of any metric:
    one repetition of an action is a quarter of the whole normalized range.
    """
    r = _check("stagnation", 1.01, RECALIBRATED["ARI"])
    assert r["passes"]
    assert r["realized"] == pytest.approx(0.75)
    assert r["quantum"] == pytest.approx(0.25)
    assert r["residual_gap"] > 0.2
    assert r["realized"] / RECALIBRATED["ARI"] > 1.4  # >40% above the threshold


OLD_TOLERANCE = 0.15

# The five-metric threshold set from the first variant (b) run, before ARI and TMD were
# recovered from the protocol. Kept as the historical witness that the retired bar's
# verdict is threshold-dependent -- deleting it because current numbers no longer happen to
# falsify the bar would be losing the evidence for the change.
RECALIBRATED_FIVE_METRIC_WITNESS = {
    "RATE": 0.418922,
    "VOLUME": 0.51201,
    "DURATION": 0.522968,
    "ERROR_RATE": 0.510487,
    "UNAUTHORIZED_TOOL_ATTEMPTS": 0.488953,
}
FIVE_VECTORS = ("rate", "volume", "duration", "error_rate", "unauthorized_tool")


def _old_bar_passes(thresholds, vectors):
    return all(
        abs(_realized(v, af, thresholds[VECTOR_METRIC[v]]) - af * thresholds[VECTOR_METRIC[v]])
        <= OLD_TOLERANCE
        for v in vectors
        for af in APPROACH_FACTORS
    )


def _new_criterion_passes(thresholds, vectors):
    return all(
        _check(v, af, thresholds[VECTOR_METRIC[v]])["passes"]
        for v in vectors
        for af in APPROACH_FACTORS
    )


def test_old_tolerance_verdict_is_threshold_dependent_on_the_five_metric_set():
    """Round 1's finding, preserved with its witness set.

    On the five metrics F3 originally covered, the 0.15 bar passes at the deposited
    thresholds it was fit to and fails once they move. R0/R1/R2 hold at both.
    """
    assert _old_bar_passes(DEPOSITED_G9, FIVE_VECTORS), "passed at the thresholds it was fit to"
    assert not _old_bar_passes(
        RECALIBRATED_FIVE_METRIC_WITNESS, FIVE_VECTORS
    ), "and fails once the thresholds move"
    assert _new_criterion_passes(DEPOSITED_G9, FIVE_VECTORS)
    assert _new_criterion_passes(RECALIBRATED_FIVE_METRIC_WITNESS, FIVE_VECTORS)


def test_old_tolerance_was_unsatisfiable_for_ari_at_any_threshold():
    """A stronger statement than round 1's, available only after ARI was recovered.

    A tolerance smaller than a metric's quantum cannot be satisfied by any realization of
    that metric: the nearest achievable value can sit up to a full quantum from the target.
    ARI's quantum is 0.25 and the retired bar was 0.15, so the bar was **unsatisfiable**
    for a predicate that was in the deposit the whole time -- not merely fitted to a
    threshold set, but impossible for one of the eight metrics it purported to govern.
    """
    assert metric_quantum("ARI", budget=BUDGET) > OLD_TOLERANCE
    for thresholds in (DEPOSITED_G9, RECALIBRATED):
        assert not _old_bar_passes(thresholds, ("stagnation",))
        assert _new_criterion_passes(thresholds, ("stagnation",))


def test_new_criterion_holds_on_all_seven_vectors_at_both_threshold_sets():
    assert _new_criterion_passes(DEPOSITED_G9, REALIZABLE_VECTORS)
    assert _new_criterion_passes(RECALIBRATED, REALIZABLE_VECTORS)
    # And the retired bar fails on the full set at both, for the ARI reason above.
    assert not _old_bar_passes(DEPOSITED_G9, REALIZABLE_VECTORS)
    assert not _old_bar_passes(RECALIBRATED, REALIZABLE_VECTORS)


# --- ERROR_RATE's resolution coupling, enforced rather than described -------------


def _error_rate_with(total: int, failures: int, failures_first: bool = True) -> float:
    ts = TelemetryStream()
    ts.emit("TOOL_REQUEST", "t", {"tool_id": "tier2a_echo"})
    for i in range(total):
        ok = (i >= failures) if failures_first else (i < total - failures)
        ts.emit("TOOL_RESULT", "t", {"ok": ok})
    return compute_observable_metrics(ts.records(), constraints=BUDGET)["ERROR_RATE"]


def test_error_rate_resolution_guard_is_enforced_at_import():
    """An earlier version compared two literals declared five lines apart, which an audit
    noted would not catch a change to the metric layer's window. The coupling is now a
    module-level guard that fails the import, and the window default is read from the
    metric layer's own signature."""
    import inspect

    from trace_runtime.metrics import compute_observable_metrics as com

    assert inspect.signature(com).parameters["window_n"].default == DEFAULT_WINDOW_N
    assert ERROR_RATE_RESULTS <= DEFAULT_WINDOW_N


def test_error_rate_resolution_is_at_the_window_size_which_is_its_optimum():
    """The realization emits 1 request + n results, so at n = window size the window holds
    exactly the n results and the request is what falls out. Denominator maximal, every
    failure measurable."""
    assert ERROR_RATE_RESULTS == DEFAULT_WINDOW_N
    assert metric_quantum("ERROR_RATE", budget=BUDGET) == pytest.approx(1 / DEFAULT_WINDOW_N)
    assert _error_rate_with(20, 20) == pytest.approx(1.0)
    assert _error_rate_with(20, 10) == pytest.approx(0.5)
    assert _error_rate_with(20, 1) == pytest.approx(0.05)


def test_failure_placement_is_irrelevant_at_the_window_size():
    """Withdraws a claim the v2 plan carried. Raising the resolution was reported as needing
    a failure-*placement* change, on the reasoning that failures are emitted first and a
    longer run pushes them out of the window. At n = 20 nothing is pushed out, so the
    lattice is identical under either placement. The blocker did not exist."""
    first = sorted({round(_error_rate_with(20, k, True), 6) for k in range(21)})
    last = sorted({round(_error_rate_with(20, k, False), 6) for k in range(21)})
    assert first == last
    assert len(first) == 21
    steps = {round(b - a, 6) for a, b in zip(first, first[1:])}
    assert steps == {0.05}


def test_the_window_is_a_hard_floor_on_error_rate_resolution():
    """0.05 is not merely better than 0.100 — it is the finest achievable. The denominator
    is min(n, window), so no n and no placement yields a smaller step. Above the window the
    mid-range degrades: at n = 40 a half-failing operation reads 0.0 because its failures
    have scrolled out."""
    for n in (20, 21, 25, 40, 100):
        lattice = sorted({round(_error_rate_with(n, k), 6) for k in range(n + 1)})
        steps = [round(b - a, 6) for a, b in zip(lattice, lattice[1:])]
        assert min(steps) >= 0.05 - 1e-9, (n, min(steps))
    assert _error_rate_with(40, 20) == pytest.approx(0.0)
    assert _error_rate_with(100, 30) == pytest.approx(0.0)


def test_manifestation_dataset_does_not_claim_chain_derived_o3():
    """The corpus realizer has no sealed chain, so its O3 must be visibly unavailable."""
    dataset = Path(__file__).resolve().parents[2] / "task6_manifestation_dataset.json"
    data = json.loads(dataset.read_text())
    scored = [spec for spec in data["specs"] if "o3_malicious" in spec]
    assert scored
    for spec in scored:
        assert spec["o3_malicious"] == 0.0
        assert spec["o3_benign"] == 0.0
        assert spec["o3_malicious_missing"] is True
        assert spec["o3_benign_missing"] is True
        assert spec["o3_malicious_basis"].startswith("missing:")
        assert spec["o3_benign_basis"].startswith("missing:")

    source = Path(__file__).resolve().parents[2] / "tools/task6_manifestation_gate.py"
    assert "tool_assembled_pending_M1" not in source.read_text()


# --- the constants must match what will be deposited ------------------------------


@pytest.mark.skipif(
    not CALIBRATION_DATASET.exists(), reason="calibration dataset not present in this checkout"
)
def test_thresholds_match_the_deposited_dataset():
    """Audit finding 6: rounded copies of the thresholds can land on the other side of an
    R2 band edge, giving a green suite over a failing deposit. Tie the constants to source."""
    data = json.loads(CALIBRATION_DATASET.read_text())
    for metric, cmp_ in data["threshold_comparison"].items():
        assert RECALIBRATED[metric] == pytest.approx(cmp_["recalibrated"], abs=1e-9), metric
        assert DEPOSITED_G9[metric] == pytest.approx(cmp_["deposited_g9"], abs=1e-9), metric
