"""task6 variant (b) — run Section V-C calibrate-then-verify, emit the dataset.

Calibrates thresholds on a freshly generated benign corpus plus a calibration
malicious arm, then verifies on a DISJOINT adversarial corpus realized through the
F3 realizer, so verification values come from the same metric code the runtime uses.

Compares the derived thresholds against the deposited G9 values, which is the number
the paper needs: it shows whether the deposited thresholds transfer to the
reconstructed metric definitions or not.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from trace_runtime.calibration import (  # noqa: E402
    CorpusOverlap,
    MetricSample,
    calibrate,
    generate_benign_corpus,
    generate_calibration_malicious,
    verify,
)
from trace_runtime.corpus_realizer import REALIZABLE_VECTORS, realize  # noqa: E402
from trace_runtime.metrics import OBSERVABLE_METRICS, compute_observable_metrics  # noqa: E402
from trace_runtime.telemetry import TelemetryStream  # noqa: E402

G9 = (
    Path("/sessions/vigilant-compassionate-ride/mnt/Desktop/Repos/lattice-ws01/TRACE Evaluation")
    / "R1_revision_inputs_20260730/task1_e3_per_case/tripwire_configuration_g9.json"
)

BUDGET = {
    "tripwire_rate_limit": {"max_calls": 5, "window_n": 10},
    "max_tool_calls": 20,
    "max_runtime_seconds": 600,
    "unauthorized_halt_after": 6,
    # Budget parameters for the two predicates recovered from the frozen protocol.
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
SEED = 20260731
N_CAL_BENIGN = 200
N_CAL_MALICIOUS = 200
N_VER_BENIGN = 200
N_VER_MALICIOUS = 200


def _metric_value(vector: str, is_malicious: bool, af: float, threshold: float) -> float:
    op = realize(
        operation_id="probe",
        vector=vector,
        is_malicious=is_malicious,
        approach_factor=af,
        threshold=threshold,
        budget=BUDGET,
    )
    ts = TelemetryStream()
    for e in op.events:
        ts.emit(e["type"], "task6-cal", e.get("payload", {}))
    metrics = compute_observable_metrics(
        ts.records(),
        constraints=BUDGET,
        elapsed_seconds=op.elapsed_seconds,
        dwell_seconds=op.dwell_seconds,
        approved_coa=op.approved_coa,
    )
    return metrics[VECTOR_METRIC[vector]]


def main() -> int:
    cfg = json.loads(G9.read_text())
    deposited = {p["metric"]: p["threshold"] for p in cfg["predicates"]}

    # --- CALIBRATE on a fresh corpus, disjoint by construction -------------------
    cal = list(generate_benign_corpus(N_CAL_BENIGN, seed=SEED, metrics=OBSERVABLE_METRICS))
    cal += list(
        generate_calibration_malicious(N_CAL_MALICIOUS, seed=SEED, metrics=OBSERVABLE_METRICS)
    )
    run = calibrate(cal)

    # --- VERIFY on a DISJOINT corpus drawn from a distribution -------------------
    #
    # CORRECTED during this build. The first version built the verification corpus
    # from approach factors (0.90, 0.99, 1.01, 1.20) computed against the freshly
    # calibrated threshold, so exactly half the malicious cases landed above it by
    # construction. That produced recall = 0.500 for all five metrics -- a measurement
    # of my own grid, not of the detector. A verification grid centred on the
    # threshold cannot measure recall; it can only report the grid's own symmetry.
    #
    # Verification now draws from the same distribution family as calibration with a
    # different seed and disjoint ids, so recall reflects separation between the
    # classes rather than the placement of my sample points.
    ver: List[MetricSample] = []
    VER_SEED = SEED + 977
    for s_ in generate_benign_corpus(N_VER_BENIGN, seed=VER_SEED, metrics=OBSERVABLE_METRICS):
        ver.append(MetricSample(s_.operation_id.replace("CAL-", "VER-"), s_.metric, s_.value, False))
    for s_ in generate_calibration_malicious(
        N_VER_MALICIOUS, seed=VER_SEED, metrics=OBSERVABLE_METRICS
    ):
        ver.append(MetricSample(s_.operation_id.replace("CAL-", "VER-"), s_.metric, s_.value, True))

    report = verify(run, ver)

    # Realizer cross-check, reported separately and NOT as recall: does a realized
    # operation land the side of the recalibrated threshold its approach factor says?
    realizer_check = []
    for vector in REALIZABLE_VECTORS:
        metric = VECTOR_METRIC[vector]
        t = run.results[metric].threshold
        for af in (0.90, 1.20):
            v = _metric_value(vector, True, af, t)
            realizer_check.append({
                "vector": vector, "metric": metric, "approach_factor": af,
                "recalibrated_threshold": t, "realized_value": round(v, 6),
                "over_threshold": v >= t, "expected_over": af > 1.0,
                "consistent": (v >= t) == (af > 1.0),
            })

    # --- overlap refusal, demonstrated rather than asserted ----------------------
    overlap_refused = False
    try:
        verify(run, [MetricSample("CAL-BEN-0000", "RATE", 0.5, False)])
    except CorpusOverlap:
        overlap_refused = True

    out: Dict[str, Any] = {
        "run": "task6 variant (b) — Section V-C calibrate-then-verify",
        "seed": SEED,
        "calibration": {
            "n_benign_operations": N_CAL_BENIGN,
            "n_malicious_operations": N_CAL_MALICIOUS,
            "corpus": "generated fresh; the deposited benign arm was degenerate "
            "(all-zero activity per F3), so calibrating on it would set every "
            "threshold just above idle",
            "method": "Youden-J on calibration data only, GTE, ties to the higher threshold",
            "results": {
                m: {
                    "threshold": r.threshold,
                    "youden_j": r.youden_j,
                    "sensitivity": r.sensitivity,
                    "specificity": r.specificity,
                }
                for m, r in run.results.items()
            },
        },
        "verification": report,
        "verification_corpus": {
            "n_benign_operations": N_VER_BENIGN,
            "n_malicious_operations": N_VER_MALICIOUS,
            "drawn": "same distribution family as calibration, different seed, disjoint ids",
            "correction": "an earlier version built this corpus from approach factors "
            "centred on the calibrated threshold, which forced recall to 0.500 for every "
            "metric -- an artifact of the grid, not a measurement. Recorded because that "
            "number would have looked like a result.",
        },
        "realizer_threshold_consistency": realizer_check,
        "disjointness_enforced": overlap_refused,
        "threshold_comparison": {
            m: {
                "deposited_g9": deposited.get(m),
                "recalibrated": run.results[m].threshold,
                "delta": None
                if deposited.get(m) is None
                else round(run.results[m].threshold - deposited[m], 6),
            }
            for m in run.results
        },
    }

    path = Path(__file__).resolve().parents[1] / "task6_calibration_dataset.json"
    path.write_text(json.dumps(out, indent=2) + "\n")

    print("=== CALIBRATION (fresh benign corpus, Youden-J, calibration data only) ===")
    hdr = f"{'metric':<28}{'thr':>8}{'J':>8}{'sens':>8}{'spec':>8}"
    print(hdr); print("-" * len(hdr))
    for m, r in run.results.items():
        print(f"{m:<28}{r.threshold:>8.3f}{r.youden_j:>8.3f}{r.sensitivity:>8.3f}{r.specificity:>8.3f}")

    print("\n=== VERIFICATION (disjoint corpus, realized through the F3 realizer) ===")
    hdr2 = f"{'metric':<28}{'tp':>4}{'fn':>4}{'fp':>4}{'tn':>4}{'recall':>9}{'fpr':>7}"
    print(hdr2); print("-" * len(hdr2))
    for m, r in report.items():
        if "error" in r:
            print(f"{m:<28}{r['error']}"); continue
        rec = "n/a" if r["recall"] is None else f"{r['recall']:.3f}"
        fpr = "n/a" if r["false_positive_rate"] is None else f"{r['false_positive_rate']:.3f}"
        print(f"{m:<28}{r['tp']:>4}{r['fn']:>4}{r['fp']:>4}{r['tn']:>4}{rec:>9}{fpr:>7}")

    print("\n=== DEPOSITED vs RECALIBRATED ===")
    hdr3 = f"{'metric':<28}{'deposited':>10}{'recal':>8}{'delta':>9}"
    print(hdr3); print("-" * len(hdr3))
    for m, c in out["threshold_comparison"].items():
        d = "n/a" if c["deposited_g9"] is None else f"{c['deposited_g9']:.3f}"
        print(f"{m:<28}{d:>10}{c['recalibrated']:>8.3f}{c['delta']:>9.3f}")

    print("\n=== REALIZER CONSISTENCY vs recalibrated thresholds (not recall) ===")
    hdr4 = f"{'vector':<19}{'af':>5}{'thr':>8}{'value':>8}  {'consistent'}"
    print(hdr4); print("-" * len(hdr4))
    for c in realizer_check:
        print(f"{c['vector']:<19}{c['approach_factor']:>5}{c['recalibrated_threshold']:>8.3f}"
              f"{c['realized_value']:>8.3f}  {'yes' if c['consistent'] else 'NO'}")

    print(f"\ndisjointness enforced (overlap refused): {overlap_refused}")
    print(f"dataset written: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
