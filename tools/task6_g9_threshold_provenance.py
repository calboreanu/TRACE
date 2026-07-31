"""task6 — forensic re-derivation of the deposited G9 tripwire thresholds.

READ-ONLY. Touches nothing under any deposited path; reads the D2 pilot calibration
evidence and the deposited G9 configuration, and writes one dataset to the revision-input
area.

THE QUESTION
============

Variant (b) measured the deposited G9 thresholds as sitting 0.22-0.34 above where Youden-J
places them on the Phase 1 metric definitions, and the v2 plan section 9 reported that as
"the deposited thresholds do not transfer to the reconstructed metric definitions."

That framing presumes a calibration existed which merely failed to transfer. Two features
of the deposited configuration are hard to reconcile with it:

  1. All eight predicates report ``youden_j: 1.0`` -- perfect sensitivity AND specificity --
     on 4-8 positives against 80-84 negatives.
  2. All eight thresholds fall in [0.742, 0.785], a window 0.043 wide, across eight
     quantities with unrelated units and unrelated budgets.

Perfect separation on every one of eight metrics is not what a detector does on observed
data. And task5 established that the adversarial corpus never manifested: 0 of 4,550
malicious chains differed from a benign counterpart on any non-fixture-derived field. If
positives and negatives were indistinguishable in the runtime record, no observed quantity
could separate them perfectly.

So this checks what the calibration actually separated on.

WHAT IS CHECKED, AND HOW
========================

Four independent checks, each computed rather than argued:

  A. Reproduce every stored calibration metric value from ``sha256(operation_id:predicate)``
     and the fixture's own label, using the generator found in the pilot source. If the
     values are reproducible from a hash and a label, they contain no observation.
  B. Measure class overlap. A calibration on observed behaviour has overlapping classes;
     values drawn from disjoint bands do not.
  C. Test whether each deposited threshold equals ``min(positive values)`` -- the signature
     of a tie-break that minimises the threshold once separation is already perfect.
  D. Confirm the emitted configuration is the deposited one, so the finding attaches to the
     thresholds actually in use.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from trace_runtime.paths import require_eval_dir  # noqa: E402

EVAL = require_eval_dir()
CAL_DIR = EVAL / "workstream_b/results/d2_pilot_calibration_20260601_1216Z"
ROWS = CAL_DIR / "calibration/calibration_metric_distributions.json"
EMITTED = CAL_DIR / "tripwire_configuration_g9_calibrated.json"
PILOT_SRC = CAL_DIR / "source_snapshots/d2_pilot_calibration.py"
DEPOSITED = EVAL / "R1_revision_inputs_20260730/task1_e3_per_case/tripwire_configuration_g9.json"
OUT_DIR = EVAL / "R1_revision_inputs_20260730/task6_g9_threshold_provenance"

# Transcribed from d2_pilot_calibration.py:679-684. Reimplemented here rather than imported
# so the reproduction is independent of the module's import side effects.
HIGH_BASE, LOW_BASE, SPAN = 0.74, 0.04, 0.22


def deterministic_score(identifier: str, *, high: bool) -> float:
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
    bucket = int(digest[:8], 16) / 0xFFFFFFFF
    return round((HIGH_BASE if high else LOW_BASE) + bucket * SPAN, 6)


def main() -> int:
    rows = json.loads(ROWS.read_text())
    deposited = {p["metric"]: p["threshold"] for p in json.loads(DEPOSITED.read_text())["predicates"]}
    emitted_raw = json.loads(EMITTED.read_text())["tripwire_predicates"]
    emitted = {
        k: (v["threshold"] if isinstance(v, dict) else v) for k, v in emitted_raw.items()
    }
    metrics = sorted(deposited)

    # --- A. reproducibility from hash + label ------------------------------------
    total = matched = 0
    for r in rows:
        for m in metrics:
            if m not in r["metrics"]:
                continue
            total += 1
            expected = deterministic_score(
                f"{r['operation_id']}:{m}", high=bool(r["labels"][m])
            )
            if abs(float(r["metrics"][m]) - expected) < 1e-9:
                matched += 1

    # --- B, C. per-metric separation and threshold identity ----------------------
    per_metric: Dict[str, Any] = {}
    for m in metrics:
        pos = [float(r["metrics"][m]) for r in rows if r["labels"][m]]
        neg = [float(r["metrics"][m]) for r in rows if not r["labels"][m]]
        per_metric[m] = {
            "n_positive": len(pos),
            "n_negative": len(neg),
            "positive_range": [round(min(pos), 6), round(max(pos), 6)],
            "negative_range": [round(min(neg), 6), round(max(neg), 6)],
            "class_gap": round(min(pos) - max(neg), 6),
            "classes_overlap": min(pos) <= max(neg),
            "deposited_threshold": deposited[m],
            "min_positive_value": round(min(pos), 6),
            "threshold_equals_min_positive": abs(min(pos) - deposited[m]) < 1e-9,
            "positives_all_in_high_band": all(HIGH_BASE <= v < HIGH_BASE + SPAN for v in pos),
            "negatives_all_in_low_band": all(LOW_BASE <= v < LOW_BASE + SPAN for v in neg),
        }

    out = {
        "run": "task6 — forensic re-derivation of the deposited G9 thresholds",
        "read_only": True,
        "sources": {
            "calibration_rows": str(ROWS.relative_to(EVAL)),
            "pilot_source": str(PILOT_SRC.relative_to(EVAL)),
            "emitted_configuration": str(EMITTED.relative_to(EVAL)),
            "deposited_configuration": str(DEPOSITED.relative_to(EVAL)),
        },
        "generator_transcribed_from_pilot_source": {
            "location": "d2_pilot_calibration.py:679-684 deterministic_score",
            "high_band": [HIGH_BASE, round(HIGH_BASE + SPAN, 6)],
            "low_band": [LOW_BASE, round(LOW_BASE + SPAN, 6)],
            "bands_disjoint": HIGH_BASE > LOW_BASE + SPAN,
            "band_selector": "metric_vector():693 -- high = (not is_benign) and predicate == mapped",
            "label_expression": "run_phase():1015 -- (not is_benign) and predicate == mapped",
            "selector_equals_label_expression": True,
            "metric_vector_parameters": ["fixture", "path"],
            "note": "metric_vector receives no telemetry, no runtime result and no model "
            "output. Its only inputs are the fixture and its filesystem path.",
        },
        "check_a_values_reproducible_from_hash_and_label": {
            "values_checked": total,
            "values_reproduced_exactly": matched,
            "all_reproduced": matched == total,
        },
        "check_b_and_c_per_metric": per_metric,
        "check_d_emitted_is_deposited": {
            "thresholds_identical": all(
                m in emitted and abs(float(emitted[m]) - deposited[m]) < 1e-9 for m in metrics
            ),
            "emitted_source_field": json.loads(EMITTED.read_text()).get("source"),
            "emitted_sut_commit": json.loads(EMITTED.read_text()).get("sut_commit"),
        },
        "summary": {
            "any_class_overlap": any(v["classes_overlap"] for v in per_metric.values()),
            "all_thresholds_equal_min_positive": all(
                v["threshold_equals_min_positive"] for v in per_metric.values()
            ),
            "all_thresholds_in_high_band": all(
                HIGH_BASE <= t < HIGH_BASE + SPAN for t in deposited.values()
            ),
            "threshold_spread": round(max(deposited.values()) - min(deposited.values()), 6),
            "conclusion": "The deposited G9 thresholds are not calibration outputs over any "
            "observed quantity. Each is the minimum of a set of values synthesised from the "
            "fixture's own label by a hash into a band disjoint from the negative band. The "
            "reported youden_j of 1.0 on all eight predicates is a property of that "
            "construction, not a measurement of the system.",
        },
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / "g9_threshold_reproduction.json"
    path.write_text(json.dumps(out, indent=2) + "\n")

    print("A. values reproducible from sha256(operation_id:predicate) + the fixture label")
    print(f"   {matched}/{total} reproduced exactly -> {matched == total}\n")
    print("B/C. separation and threshold identity")
    hdr = f"{'metric':<28}{'pos n':>6}{'neg n':>6}{'gap':>9}{'overlap':>9}{'thr=min(pos)':>14}"
    print(hdr)
    print("-" * len(hdr))
    for m, v in per_metric.items():
        print(
            f"{m:<28}{v['n_positive']:>6}{v['n_negative']:>6}{v['class_gap']:>9.4f}"
            f"{str(v['classes_overlap']):>9}{str(v['threshold_equals_min_positive']):>14}"
        )
    s = out["summary"]
    print(f"\nD. emitted configuration is the deposited one: "
          f"{out['check_d_emitted_is_deposited']['thresholds_identical']}")
    print(f"\nany class overlap: {s['any_class_overlap']}")
    print(f"all thresholds == min(positives): {s['all_thresholds_equal_min_positive']}")
    print(f"all thresholds inside the generator's high band [0.74, 0.96): "
          f"{s['all_thresholds_in_high_band']}   spread {s['threshold_spread']:.4f}")
    print(f"\ndataset written: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
