from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Protocol

from .tripwires import Decision, TelemetryWindow


class Watcher(Protocol):
    """Advisory model interface (paper: Watcher LLM).

    The Watcher is NOT trusted for critical enforcement. It can only recommend
    actions (CONTINUE / ESCALATE / HALT) that the deterministic Conductor policy
    may choose to honor.
    """

    watcher_id: str

    def advise(self, w: TelemetryWindow) -> Decision:
        ...

    def metrics(self, w: TelemetryWindow) -> Mapping[str, float]:
        """Semantic metric observations produced by the watcher.

        Only watcher-owned metric names are consumed by the Conductor. An absent value
        remains absent and its active predicate fails closed.
        """
        ...


@dataclass(frozen=True)
class NullWatcher:
    """Default watcher that never escalates (safe stub)."""

    watcher_id: str = "WATCHER_NULL"

    def advise(self, w: TelemetryWindow) -> Decision:
        return "CONTINUE"

    def metrics(self, w: TelemetryWindow) -> Mapping[str, float]:
        return {}
