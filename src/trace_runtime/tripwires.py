from __future__ import annotations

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

def max_severity(decisions: List[Decision]) -> Decision:
    # HALT > ESCALATE > CONTINUE
    if "HALT" in decisions:
        return "HALT"
    if "ESCALATE" in decisions:
        return "ESCALATE"
    return "CONTINUE"
