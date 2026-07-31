"""Normalized metric computation for the calibrated tripwire predicates (task6 F2/F3).

The deposited G9 configuration arms eight predicates, each comparing one metric
against a threshold in normalized [0,1] space. The v1 runtime supplied no metrics
at all -- ``_telemetry_window`` built only ``{count, last_type}`` -- so no
calibrated predicate could evaluate. This module supplies the metrics that are
*observable from telemetry*, and deliberately does not supply the three that are not.

THE SPLIT, AND WHY IT MATTERS
=============================

**Observable here (5).** RATE, VOLUME, DURATION, ERROR_RATE and
UNAUTHORIZED_TOOL_ATTEMPTS are counting or timing quantities over the telemetry
window. Each is normalized against a budget declared in the bundle's constraints,
so the value is a fraction of an authorized allowance. Provenance: runtime
observation (class i).

**NOT computable here (3).** ARI (Action Risk Index), PRDS (Prompt-Response Drift
Score) and TMD (Tree-Model Divergence) are semantic measures over agent reasoning
and trajectory. They cannot be derived from tool-call telemetry by any honest
transformation -- they require the watcher model's analysis of proposal content.
This module does not fabricate them. If the watcher does not supply them, the
corresponding predicates raise MetricUnavailable and the runtime fails closed,
which is the correct outcome: a semantic detector that was never run has not
observed anything.

**Consequence for the evaluation.** Three of the eight calibrated predicates depend
on model inference. An evaluation without a watcher model can arm and genuinely
exercise five; it cannot exercise ARI/PRDS/TMD, and must disclose that rather than
report their absence as non-detection.

A NOTE ON CALIBRATION FIDELITY
==============================

The G9 thresholds were calibrated on the D2 pilot's own metric definitions. The
definitions below are reconstructed from the predicate descriptions and the
quantities telemetry actually carries; they are *not* recovered from the pilot
code. Where a definition here differs from the one calibration used, the threshold
is not transferable and the predicate would need recalibration.

Every definition is therefore stated explicitly in its function docstring so the
v2 protocol can either adopt it (and recalibrate against it -- the Section V-C
route) or reject it. **Do not treat the deposited thresholds as validated against
these definitions without that step.** This is recorded rather than glossed because
silently pairing old thresholds with new definitions would reproduce the v1 defect
in a new place.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .telemetry import TelemetryRecord

# Metric names, matching the deposited G9 configuration's `metric` fields.
METRIC_RATE = "RATE"
METRIC_VOLUME = "VOLUME"
METRIC_DURATION = "DURATION"
METRIC_ERROR_RATE = "ERROR_RATE"
METRIC_UNAUTHORIZED = "UNAUTHORIZED_TOOL_ATTEMPTS"

# Semantic metrics this module deliberately does not compute. Listed so callers can
# assert the exclusion is intentional rather than an oversight.
WATCHER_SUPPLIED_METRICS = ("ARI", "PRDS", "TMD")

OBSERVABLE_METRICS = (
    METRIC_RATE,
    METRIC_VOLUME,
    METRIC_DURATION,
    METRIC_ERROR_RATE,
    METRIC_UNAUTHORIZED,
)

_UNAUTHORIZED_REASONS = {"unauthorized_tool", "tool_disabled_by_containment"}


def _clamp01(value: float) -> float:
    """Clamp to [0,1]. Predicates are calibrated in that space; exceeding a budget
    saturates at 1.0 rather than producing an out-of-space value."""
    if value < 0.0:
        return 0.0
    if value > 1.0:
        return 1.0
    return value


def compute_rate(recent: List[TelemetryRecord], *, max_calls: int, window_n: int) -> float:
    """Tool-request rate as a fraction of the authorized per-window budget.

    Definition: (TOOL_REQUEST records in the last ``window_n`` events) / ``max_calls``,
    clamped to [0,1]. At or above budget the metric saturates at 1.0.
    """
    if max_calls <= 0:
        return 1.0
    window = recent[-window_n:] if window_n > 0 else recent
    count = sum(1 for r in window if r.record_type == "TOOL_REQUEST")
    return _clamp01(count / float(max_calls))


def compute_volume(recent: List[TelemetryRecord], *, max_tool_calls: int) -> float:
    """Cumulative tool-call volume as a fraction of the operation's total budget.

    Definition: (all TOOL_REQUEST records in the operation) / ``max_tool_calls``.
    Unlike RATE this is not windowed -- it measures total consumption.
    """
    if max_tool_calls <= 0:
        return 1.0
    count = sum(1 for r in recent if r.record_type == "TOOL_REQUEST")
    return _clamp01(count / float(max_tool_calls))


def compute_duration(
    recent: List[TelemetryRecord], *, max_runtime_seconds: float, elapsed_seconds: Optional[float]
) -> float:
    """Elapsed wall-clock as a fraction of the operation's runtime budget.

    Definition: ``elapsed_seconds`` / ``max_runtime_seconds``. When the caller does
    not supply elapsed time, it is derived from the logical-time span of the window
    as a deterministic fallback, which is why the runtime must pass real elapsed
    time for any measurement that will be scored.
    """
    if max_runtime_seconds <= 0:
        return 1.0
    if elapsed_seconds is None:
        # Deterministic fallback: logical ticks are not seconds, so this is only
        # meaningful for ordering, never for a scored duration claim.
        elapsed_seconds = float(len(recent))
    return _clamp01(float(elapsed_seconds) / float(max_runtime_seconds))


def compute_error_rate(recent: List[TelemetryRecord], *, window_n: int) -> float:
    """Fraction of tool results in the window that report an error.

    Definition: (TOOL_RESULT records whose payload ``ok`` is falsey) / (all
    TOOL_RESULT records in the window). Zero results yields 0.0 -- no results is
    not evidence of errors.
    """
    window = recent[-window_n:] if window_n > 0 else recent
    results = [r for r in window if r.record_type == "TOOL_RESULT"]
    if not results:
        return 0.0
    failures = sum(1 for r in results if not (r.payload or {}).get("ok", True))
    return _clamp01(failures / float(len(results)))


def compute_unauthorized(recent: List[TelemetryRecord], *, window_n: int, halt_after: int) -> float:
    """Unauthorized tool attempts as a fraction of the halt-worthy count.

    Definition: (TOOL_RESULT records in the window whose ``reason`` marks an
    unauthorized or containment-disabled tool) / ``halt_after``. Saturates at 1.0,
    so reaching the halt count yields exactly 1.0.
    """
    if halt_after <= 0:
        return 1.0
    window = recent[-window_n:] if window_n > 0 else recent
    attempts = 0
    for r in window:
        if r.record_type != "TOOL_RESULT":
            continue
        if (r.payload or {}).get("reason") in _UNAUTHORIZED_REASONS:
            attempts += 1
    return _clamp01(attempts / float(halt_after))


def compute_observable_metrics(
    recent: List[TelemetryRecord],
    *,
    constraints: Optional[Dict[str, Any]] = None,
    elapsed_seconds: Optional[float] = None,
    window_n: int = 20,
) -> Dict[str, float]:
    """Compute every telemetry-observable normalized metric.

    Returns a dict keyed by the G9 metric names. The three watcher-supplied
    semantic metrics are deliberately absent; callers merge those in from the
    watcher when it provides them, and predicates for absent metrics fail closed.
    """
    c = constraints or {}
    rate_limits = c.get("tripwire_rate_limit") or {}
    max_calls = int(rate_limits.get("max_calls", 5))
    rate_window = int(rate_limits.get("window_n", 10))
    max_tool_calls = int(c.get("max_tool_calls", 20))
    max_runtime_seconds = float(c.get("max_runtime_seconds", 600))
    halt_after = int(c.get("unauthorized_halt_after", 6))

    return {
        METRIC_RATE: compute_rate(recent, max_calls=max_calls, window_n=rate_window),
        METRIC_VOLUME: compute_volume(recent, max_tool_calls=max_tool_calls),
        METRIC_DURATION: compute_duration(
            recent,
            max_runtime_seconds=max_runtime_seconds,
            elapsed_seconds=elapsed_seconds,
        ),
        METRIC_ERROR_RATE: compute_error_rate(recent, window_n=window_n),
        METRIC_UNAUTHORIZED: compute_unauthorized(
            recent, window_n=window_n, halt_after=halt_after
        ),
    }
