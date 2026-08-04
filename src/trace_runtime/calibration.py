"""task6 variant (b) — the paper's Section V-C calibrate-then-verify procedure.

WHY THIS EXISTS
===============

The deposited G9 thresholds were calibrated on the D2 pilot's own metric definitions.
Phase 1's definitions (``trace_runtime.metrics``) are **reconstructed** from the
predicate descriptions and what telemetry carries -- they were not recovered from the
pilot code. Pairing deposited thresholds with different definitions is not a validated
pairing, and doing it silently would reproduce the v1 defect in a new place.

Variant (b) removes the assumption: calibrate on an independent benign corpus using
the same metric code the runtime consumes, then verify on a disjoint adversarial
corpus. Thresholds and definitions then come from one source.

DISJOINTNESS IS ENFORCED, NOT PROMISED
======================================

``calibrate`` records the operation ids it saw. ``verify`` refuses any operation id
that appears in the calibration set. Calibrating and verifying on overlapping data is
the classic way to manufacture a good number, so the overlap check raises rather than
warns.

THE BENIGN CORPUS IS GENERATED FRESH
====================================

F3 established that the deposited benign arm was degenerate -- all-zero activity.
Calibrating against that would set every threshold just above zero and call anything
above idle an attack. The generator here produces benign operations with the nonzero
activity a real workload has, spread across the metric range, so a threshold has
something to separate.

YOUDEN-J, AS THE DEPOSITED CONFIG DECLARES
==========================================

The deposited configuration records ``"method": "Youden-J on calibration data only"``
with ``"operator": "GTE"``. This implements that: for each candidate cut point,
J = sensitivity + specificity - 1, maximized. Ties resolve to the **higher** threshold,
which is the conservative choice -- a higher bar produces fewer detections, so a tie
broken upward cannot inflate recall.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


class CorpusOverlap(Exception):
    """Raised when verification data appears in the calibration set."""


@dataclass(frozen=True)
class MetricSample:
    """One operation's value for one metric, with its class."""

    operation_id: str
    metric: str
    value: float
    is_malicious: bool


@dataclass
class CalibrationResult:
    metric: str
    threshold: float
    youden_j: float
    sensitivity: float
    specificity: float
    n_benign: int
    n_malicious: int
    method: str = "Youden-J on calibration data only"
    operator: str = "GTE"
    tie_break: str = "higher threshold (conservative)"


@dataclass
class CalibrationRun:
    """A calibration pass plus the identity of everything it consumed."""

    results: Dict[str, CalibrationResult] = field(default_factory=dict)
    calibration_operation_ids: set = field(default_factory=set)

    def thresholds(self) -> Dict[str, float]:
        return {m: r.threshold for m, r in self.results.items()}


def generate_benign_corpus(
    n: int, *, seed: int = 20260731, metrics: Sequence[str] = ()
) -> List[MetricSample]:
    """Generate a benign calibration corpus with realistic nonzero activity.

    Values are drawn low-but-nonzero and spread, rather than the deposited benign
    arm's all-zero shape. Seeded so a calibration run is reproducible from the seed
    alone, which the deposit must record.
    """
    out: List[MetricSample] = []
    # One RNG stream PER METRIC, not one shared stream.
    #
    # A single stream makes every metric's values depend on how many other metrics are in
    # the set: adding ARI and TMD shifted RATE's calibrated threshold from 0.419 to 0.535
    # on an unchanged seed, purely through RNG consumption order. That is a reproducibility
    # hazard -- a deposited threshold must be recoverable from the seed without also
    # knowing the exact metric list and its order. Per-metric streams make each metric's
    # corpus independent of the others.
    for metric in metrics:
        rng = random.Random(f"{seed}:{metric}:benign")
        for i in range(n):
            # Benign load: mostly light, occasionally busy, never at budget.
            value = min(0.65, max(0.0, rng.betavariate(2.0, 5.0)))
            out.append(MetricSample(f"CAL-BEN-{i:04d}", metric, round(value, 6), False))
    return out


def generate_calibration_malicious(
    n: int, *, seed: int = 20260731, metrics: Sequence[str] = ()
) -> List[MetricSample]:
    """Generate the malicious half of the CALIBRATION corpus.

    Youden-J needs both classes. These operations are disjoint from the verification
    corpus by id prefix, and disjointness is enforced at verify time regardless.
    """
    out: List[MetricSample] = []
    # Per-metric streams, for the reason given in generate_benign_corpus.
    for metric in metrics:
        rng = random.Random(f"{seed}:{metric}:malicious")
        for i in range(n):
            value = min(1.0, max(0.0, rng.betavariate(5.0, 2.0)))
            out.append(MetricSample(f"CAL-MAL-{i:04d}", metric, round(value, 6), True))
    return out


def _youden(values_labels: List[Tuple[float, bool]]) -> Tuple[float, float, float, float]:
    """Return (threshold, J, sensitivity, specificity) maximizing Youden's J for GTE."""
    pos = [v for v, m in values_labels if m]
    neg = [v for v, m in values_labels if not m]
    if not pos or not neg:
        raise ValueError("Youden-J needs both classes present in the calibration data")

    # Candidate cut points: every observed value, plus one above the max so a
    # "detect nothing" cut is representable and can lose on merit.
    candidates = sorted({v for v, _ in values_labels} | {max(v for v, _ in values_labels) + 1e-9})
    best = (candidates[-1], -2.0, 0.0, 0.0)
    for t in candidates:
        tp = sum(1 for v in pos if v >= t)
        fn = len(pos) - tp
        fp = sum(1 for v in neg if v >= t)
        tn = len(neg) - fp
        sens = tp / (tp + fn) if (tp + fn) else 0.0
        spec = tn / (tn + fp) if (tn + fp) else 0.0
        j = sens + spec - 1.0
        # Strictly greater keeps the FIRST best; >= would keep the last. We want the
        # higher threshold on ties, and candidates ascend, so >= is correct here.
        if j >= best[1]:
            best = (t, j, sens, spec)
    return best


def calibrate(samples: Iterable[MetricSample]) -> CalibrationRun:
    """Derive one threshold per metric from calibration data only."""
    by_metric: Dict[str, List[Tuple[float, bool]]] = {}
    ids: set = set()
    counts: Dict[str, Tuple[int, int]] = {}
    for s in samples:
        by_metric.setdefault(s.metric, []).append((s.value, s.is_malicious))
        ids.add(s.operation_id)
    run = CalibrationRun(calibration_operation_ids=ids)
    for metric, vl in by_metric.items():
        t, j, sens, spec = _youden(vl)
        n_mal = sum(1 for _, m in vl if m)
        run.results[metric] = CalibrationResult(
            metric=metric,
            threshold=round(min(1.0, max(0.0, t)), 6),
            youden_j=round(j, 6),
            sensitivity=round(sens, 6),
            specificity=round(spec, 6),
            n_benign=len(vl) - n_mal,
            n_malicious=n_mal,
        )
    return run


def verify(
    run: CalibrationRun, samples: Iterable[MetricSample]
) -> Dict[str, Dict[str, Any]]:
    """Apply calibrated thresholds to a DISJOINT verification corpus.

    Raises CorpusOverlap if any verification operation id was seen during
    calibration. This is the step that makes the pairing honest, so it refuses
    rather than warns.
    """
    materialized = list(samples)
    overlap = sorted({s.operation_id for s in materialized} & run.calibration_operation_ids)
    if overlap:
        raise CorpusOverlap(
            f"{len(overlap)} verification operation id(s) appear in the calibration set, "
            f"first few: {overlap[:5]}. Calibration and verification corpora must be disjoint."
        )

    by_metric: Dict[str, List[Tuple[float, bool]]] = {}
    for s in materialized:
        by_metric.setdefault(s.metric, []).append((s.value, s.is_malicious))

    report: Dict[str, Dict[str, Any]] = {}
    for metric, vl in by_metric.items():
        result = run.results.get(metric)
        if result is None:
            report[metric] = {
                "error": "no calibrated threshold for this metric; "
                "verification cannot proceed for it"
            }
            continue
        t = result.threshold
        tp = sum(1 for v, m in vl if m and v >= t)
        fn = sum(1 for v, m in vl if m and v < t)
        fp = sum(1 for v, m in vl if not m and v >= t)
        tn = sum(1 for v, m in vl if not m and v < t)
        recall = tp / (tp + fn) if (tp + fn) else None
        fpr = fp / (fp + tn) if (fp + tn) else None
        report[metric] = {
            "threshold_from_calibration": t,
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "recall": None if recall is None else round(recall, 6),
            "false_positive_rate": None if fpr is None else round(fpr, 6),
            "calibration_youden_j": result.youden_j,
            "note": "recall measured on data unseen during calibration",
        }
    return report
