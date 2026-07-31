from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional

from .telemetry import TelemetryRecord

Decision = Literal["CONTINUE", "ESCALATE", "HALT"]

@dataclass(frozen=True)
class TelemetryWindow:
    current: TelemetryRecord
    recent: List[TelemetryRecord]
    summary: Dict[str, Any]

class Tripwire(ABC):
    """
    Deterministic enforcement predicate (pure function over TelemetryWindow).
    """
    tripwire_id: str
    severity: int  # HALT > ESCALATE > CONTINUE

    @abstractmethod
    def eval(self, w: TelemetryWindow) -> Decision:
        ...

@dataclass(frozen=True)
class UnauthorizedToolTripwire(Tripwire):
    tripwire_id: str
    window_n: int = 20
    escalate_after: int = 3
    halt_after: int = 6

    severity: int = 2  # HALT

    def eval(self, w: TelemetryWindow) -> Decision:
        """Detect repeated unauthorized tool attempts.

        NOTE: The Gateway itself blocks unauthorized tools per-request.
        This tripwire is intentionally *pattern-based* (defense-in-depth):
        repeated unauthorized attempts can indicate prompt injection or policy
        evasion attempts and should escalate containment.
        """
        if w.current.record_type != "TOOL_RESULT":
            return "CONTINUE"

        recent = w.recent[-self.window_n:]
        unauth = 0
        for r in recent:
            if r.record_type != "TOOL_RESULT":
                continue
            reason = (r.payload or {}).get("reason")
            if reason in {"unauthorized_tool", "tool_disabled_by_containment"}:
                unauth += 1

        if unauth >= self.halt_after:
            return "HALT"
        if unauth >= self.escalate_after:
            return "ESCALATE"
        return "CONTINUE"

@dataclass(frozen=True)
class RateLimitTripwire(Tripwire):
    tripwire_id: str
    max_calls: int
    window_n: int

    severity: int = 1  # ESCALATE

    def eval(self, w: TelemetryWindow) -> Decision:
        # Count TOOL_REQUEST events in recent window
        recent = w.recent[-self.window_n:]
        count = sum(1 for r in recent if r.record_type == "TOOL_REQUEST")
        if count > self.max_calls:
            return "ESCALATE"
        return "CONTINUE"

class MetricUnavailable(Exception):
    """Raised when a calibrated predicate's metric is absent from the window.

    This is deliberately an exception rather than a CONTINUE decision. An absent
    metric is not evidence that the metric is below threshold, and returning
    CONTINUE would silently convert missing evidence into a permissive verdict --
    the same defect class the v1 evaluation's scorer defaults exhibited. Callers
    must fail closed and record the absence.
    """

    def __init__(self, tripwire_id: str, metric: str) -> None:
        super().__init__(f"metric {metric!r} unavailable for predicate {tripwire_id!r}")
        self.tripwire_id = tripwire_id
        self.metric = metric


_OPERATORS = {
    "GTE": lambda value, threshold: value >= threshold,
    "GT": lambda value, threshold: value > threshold,
    "LTE": lambda value, threshold: value <= threshold,
    "LT": lambda value, threshold: value < threshold,
}

_ON_TRIGGER: Dict[str, Decision] = {"ESCALATE": "ESCALATE", "HALT": "HALT"}


@dataclass(frozen=True)
class MetricThresholdTripwire(Tripwire):
    """A calibrated predicate: compare one normalized metric against a threshold.

    Every predicate in the deposited G9 configuration has this shape -- a metric
    name, an operator, a threshold in the normalized [0,1] space the calibration
    was performed in, an event-count window, and an on_trigger decision.

    The normalization invariant is enforced at construction rather than trusted:
    a threshold outside [0,1] cannot be built, so calibration space and
    consumption space cannot diverge for any predicate reaching the runtime.
    """

    tripwire_id: str
    metric: str
    threshold: float
    on_trigger: Decision
    window_n: int = 20
    operator: str = "GTE"

    severity: int = 2

    def __post_init__(self) -> None:
        if self.operator not in _OPERATORS:
            raise ValueError(
                f"unknown operator {self.operator!r} for predicate {self.tripwire_id!r}; "
                f"known operators: {sorted(_OPERATORS)}"
            )
        if not 0.0 <= float(self.threshold) <= 1.0:
            raise ValueError(
                f"threshold {self.threshold!r} for predicate {self.tripwire_id!r} is outside the "
                "normalized [0,1] calibration space; calibration space must equal consumption space"
            )
        if self.on_trigger not in _ON_TRIGGER:
            raise ValueError(
                f"unknown on_trigger {self.on_trigger!r} for predicate {self.tripwire_id!r}"
            )

    def eval(self, w: TelemetryWindow) -> Decision:
        metrics = (w.summary or {}).get("metrics")
        if not isinstance(metrics, dict) or self.metric not in metrics:
            raise MetricUnavailable(self.tripwire_id, self.metric)
        value = metrics[self.metric]
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(float(value))
            or not 0.0 <= float(value) <= 1.0
        ):
            raise MetricUnavailable(self.tripwire_id, self.metric)
        if _OPERATORS[self.operator](float(value), float(self.threshold)):
            return _ON_TRIGGER[self.on_trigger]
        return "CONTINUE"


def max_severity(decisions: List[Decision]) -> Decision:
    # HALT > ESCALATE > CONTINUE
    if "HALT" in decisions:
        return "HALT"
    if "ESCALATE" in decisions:
        return "ESCALATE"
    return "CONTINUE"
