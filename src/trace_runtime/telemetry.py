from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

@dataclass
class TelemetryRecord:
    record_type: str
    wall_time_iso: Optional[str]
    logical_time: int
    sequence_id: int
    source_component: str
    payload: Dict[str, Any]

class TelemetryStream:
    """
    Minimal deterministic telemetry stream.

    In the full TRACE design, Y runs outside the sandbox and emits boundary telemetry with
    ordering guarantees. Here we produce telemetry records for gateway-visible events.
    """
    def __init__(self) -> None:
        self._seq = 0
        self._logical_time = 0
        self._records: List[TelemetryRecord] = []

    def emit(
        self,
        record_type: str,
        source_component: str,
        payload: Dict[str, Any],
        *,
        wall_time_iso: Optional[str] = None,
    ) -> TelemetryRecord:
        self._seq += 1
        self._logical_time += 1
        if wall_time_iso is None:
            wall_time_iso = datetime.now(timezone.utc).isoformat()
        rec = TelemetryRecord(
            record_type=record_type,
            wall_time_iso=wall_time_iso,
            logical_time=self._logical_time,
            sequence_id=self._seq,
            source_component=source_component,
            payload=payload,
        )
        self._records.append(rec)
        return rec

    def records(self) -> List[TelemetryRecord]:
        return list(self._records)
