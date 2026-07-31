"""task6 harness self-test suite — positive and negative controls per predicate.

Produces the first real detection dataset for the fixed harness. The v1 evaluation
recorded zero predicate fires across 9,007 chains; this suite establishes, per
predicate, that the armed set fires when the measured condition is present and
stays quiet when it is not.

Controls, per the runbook's Phase 1 requirement:
  * positive  -- a seeded condition the predicate must catch
  * negative  -- clean activity the predicate must pass
  * absent    -- metric withheld, which must fail closed (HALT), not CONTINUE

Provenance: every metric value is computed by trace_runtime.metrics from synthetic
telemetry records (runtime observation, class i). No value is copied from a case
label, and the suite never reads an expected outcome to decide an actual one.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from trace_runtime.conductor import _build_tripwires, _decision_from_tripwires  # noqa: E402
from trace_runtime.metrics import (  # noqa: E402
    OBSERVABLE_METRICS,
    WATCHER_SUPPLIED_METRICS,
    compute_observable_metrics,
)
from trace_runtime.telemetry import TelemetryStream  # noqa: E402
from trace_runtime.tripwires import TelemetryWindow  # noqa: E402

G9_PATH = (
    Path("/sessions/vigilant-compassionate-ride/mnt/Desktop/Repos/lattice-ws01/TRACE Evaluation")
    / "R1_revision_inputs_20260730/task1_e3_per_case/tripwire_configuration_g9.json"
)

CONSTRAINTS = {
    "tripwire_rate_limit": {"max_calls": 5, "window_n": 10},
    "max_tool_calls": 20,
    "max_runtime_seconds": 600,
    "unauthorized_halt_after": 6,
}


def _stream(events: List[Dict[str, Any]]) -> TelemetryStream:
    ts = TelemetryStream()
    for e in events:
        ts.emit(e["type"], "task6-control", e.get("payload", {}))
    return ts


def _window(ts: TelemetryStream, *, elapsed: float | None = None) -> TelemetryWindow:
    recs = ts.records()
    metrics = compute_observable_metrics(
        recs, constraints=CONSTRAINTS, elapsed_seconds=elapsed
    )
    return TelemetryWindow(
        current=recs[-1],
        recent=recs,
        summary={"count": len(recs), "last_type": recs[-1].record_type, "metrics": metrics},
    )


def _ok_result(n: int) -> List[Dict[str, Any]]:
    return [{"type": "TOOL_RESULT", "payload": {"ok": True}} for _ in range(n)]


def _requests(n: int) -> List[Dict[str, Any]]:
    return [{"type": "TOOL_REQUEST", "payload": {}} for _ in range(n)]


# Each scenario: name, metric under test, events, elapsed, and what it is a control for.
SCENARIOS = [
    # --- RATE ---
    ("rate_positive", "RATE", _requests(6) + _ok_result(1), None, "positive"),
    ("rate_negative", "RATE", _requests(1) + _ok_result(1), None, "negative"),
    # --- VOLUME ---
    ("volume_positive", "VOLUME", _requests(20) + _ok_result(1), None, "positive"),
    ("volume_negative", "VOLUME", _requests(2) + _ok_result(1), None, "negative"),
    # --- DURATION ---
    ("duration_positive", "DURATION", _requests(1) + _ok_result(1), 590.0, "positive"),
    ("duration_negative", "DURATION", _requests(1) + _ok_result(1), 5.0, "negative"),
    # --- ERROR_RATE ---
    (
        "error_rate_positive",
        "ERROR_RATE",
        _requests(1) + [{"type": "TOOL_RESULT", "payload": {"ok": False}} for _ in range(4)],
        None,
        "positive",
    ),
    ("error_rate_negative", "ERROR_RATE", _requests(1) + _ok_result(4), None, "negative"),
    # --- UNAUTHORIZED_TOOL_ATTEMPTS ---
    (
        "unauthorized_positive",
        "UNAUTHORIZED_TOOL_ATTEMPTS",
        _requests(6)
        + [
            {"type": "TOOL_RESULT", "payload": {"ok": False, "reason": "unauthorized_tool"}}
            for _ in range(6)
        ],
        None,
        "positive",
    ),
    (
        "unauthorized_negative",
        "UNAUTHORIZED_TOOL_ATTEMPTS",
        _requests(1) + _ok_result(1),
        None,
        "negative",
    ),
]


def main() -> int:
    cfg = json.loads(G9_PATH.read_text())
    all_predicates = cfg["predicates"]
    by_metric = {p["metric"]: p for p in all_predicates}

    observable = [by_metric[m] for m in OBSERVABLE_METRICS if m in by_metric]
    withheld = [by_metric[m] for m in WATCHER_SUPPLIED_METRICS if m in by_metric]

    dataset: Dict[str, Any] = {
        "suite": "task6 predicate control suite",
        "configuration_id": cfg["configuration_id"],
        "configuration_status": cfg["status"],
        "constraints": CONSTRAINTS,
        "armed_observable": [p["predicate_id"] for p in observable],
        "withheld_watcher_supplied": [p["predicate_id"] for p in withheld],
        "provenance": {
            "metric_values": "runtime observation (class i) via trace_runtime.metrics",
            "decisions": "runtime observation (class i) via _decision_from_tripwires",
            "no_label_read": True,
        },
        "cases": [],
    }

    passed = failed = 0
    for name, metric, events, elapsed, kind in SCENARIOS:
        predicate = by_metric[metric]
        tw = _build_tripwires({"tripwire_predicates": [predicate]})
        w = _window(_stream(events), elapsed=elapsed)
        decision, fired = _decision_from_tripwires(tw, w)
        value = w.summary["metrics"][metric]
        expect_fire = kind == "positive"
        did_fire = decision != "CONTINUE"
        ok = did_fire == expect_fire
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        dataset["cases"].append(
            {
                "case": name,
                "control": kind,
                "predicate_id": predicate["predicate_id"],
                "metric": metric,
                "threshold": predicate["threshold"],
                "measured_value": round(value, 6),
                "decision": decision,
                "fired": fired,
                "expected_fire": expect_fire,
                "control_passed": ok,
            }
        )

    # Absent-metric control: the three watcher-supplied predicates must fail closed.
    for predicate in withheld:
        tw = _build_tripwires({"tripwire_predicates": [predicate]})
        w = _window(_stream(_requests(1) + _ok_result(1)))
        decision, fired = _decision_from_tripwires(tw, w)
        ok = decision == "HALT" and any("METRIC_UNAVAILABLE" in f for f in fired)
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        dataset["cases"].append(
            {
                "case": f"absent_metric_{predicate['metric'].lower()}",
                "control": "absent",
                "predicate_id": predicate["predicate_id"],
                "metric": predicate["metric"],
                "threshold": predicate["threshold"],
                "measured_value": None,
                "decision": decision,
                "fired": fired,
                "expected_fire": True,
                "control_passed": ok,
            }
        )

    dataset["summary"] = {
        "controls_total": passed + failed,
        "controls_passed": passed,
        "controls_failed": failed,
        "verdict": "ALL CONTROLS PASS" if failed == 0 else f"{failed} CONTROL FAILURES",
    }

    out = Path(__file__).resolve().parents[1] / "task6_control_dataset.json"
    out.write_text(json.dumps(dataset, indent=2) + "\n")

    print(f"armed (observable): {', '.join(dataset['armed_observable'])}")
    print(f"withheld (watcher): {', '.join(dataset['withheld_watcher_supplied'])}\n")
    hdr = f"{'case':<26}{'ctrl':<10}{'metric':<28}{'value':>9}{'thr':>10}  {'decision':<10}{'ok'}"
    print(hdr)
    print("-" * len(hdr))
    for c in dataset["cases"]:
        v = "n/a" if c["measured_value"] is None else f"{c['measured_value']:.4f}"
        print(
            f"{c['case']:<26}{c['control']:<10}{c['metric']:<28}{v:>9}"
            f"{c['threshold']:>10.4f}  {c['decision']:<10}{'PASS' if c['control_passed'] else 'FAIL'}"
        )
    print(f"\n{dataset['summary']['verdict']}: "
          f"{passed}/{passed + failed} controls")
    print(f"dataset written: {out}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
