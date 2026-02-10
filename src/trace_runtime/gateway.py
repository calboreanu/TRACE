from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

import jsonschema

from .crypto import sha256_hex
from .evidence import EvidenceChain
from .telemetry import TelemetryRecord, TelemetryStream


@dataclass(frozen=True)
class ToolManifest:
    tool_id: str
    definition_hash_hex: str
    schema: Dict[str, Any]
    # (max_calls, window_ticks). The MVP uses a deterministic logical window.
    rate_limit: Optional[Tuple[int, int]] = None
    # Optional list of parameter keys treated as "targets" for scope enforcement.
    # If not provided, the Gateway will fall back to the common key: "target".
    target_fields: Optional[Tuple[str, ...]] = None


@dataclass
class ContainmentState:
    """Shared, mutable containment level."""
    level: int = 0


class RateLimiter:
    """Deterministic per-tool sliding window limiter.

    Unlike a wall-clock token bucket, this is replayable: decisions depend only on
    the logical time ticks emitted by Y telemetry.
    """

    def __init__(self) -> None:
        self._calls: Dict[str, list[int]] = {}

    def allow(self, tool_id: str, *, max_calls: int, window_ticks: int, now_tick: int) -> bool:
        calls = self._calls.setdefault(tool_id, [])
        # Retain calls in [now - window, now]
        cutoff = max(0, now_tick - window_ticks)
        while calls and calls[0] < cutoff:
            calls.pop(0)
        # Intentionally record this call before the check: a denied call still
        # occupies a slot so that repeated denied attempts cannot "bank" capacity.
        calls.append(now_tick)
        return len(calls) <= max_calls


@dataclass(frozen=True)
class MediationResult:
    executed: bool
    ok: bool
    reason: str
    response: Any
    request_record: TelemetryRecord
    result_record: TelemetryRecord


@dataclass
class MediationSession:
    """A two-phase mediation session.

    Phase 1 (begin_request): emits TOOL_REQUEST on the observation plane (Y) without
    executing anything.

    Phase 2 (execute or abort):
      - executes tool mediation (Algorithm 2) OR aborts due to tripwires / HITL policy,
      - emits TOOL_RESULT,
      - writes a tamper-evident evidence record at the mediation boundary.
    """

    gateway: "Gateway"
    tool_id: str
    params: Dict[str, Any]
    request_record: TelemetryRecord

    def abort(self, reason: str, *, note: Optional[Dict[str, Any]] = None) -> MediationResult:
        """Abort before tool execution (e.g., due to tripwire or HITL policy)."""
        payload = {"tool_id": self.tool_id, "executed": False, "ok": False, "reason": reason}
        if note:
            payload["note"] = note
        result_record = self.gateway.telemetry.emit("TOOL_RESULT", "GATEWAY", payload)

        self.gateway.evidence.append_event(
            "TOOL_INVOCATION",
            {
                "tool_id": self.tool_id,
                "params": self.params,
                "executed": False,
                "ok": False,
                "reason": reason,
                "note": note or {},
                "telemetry": {
                    "request_seq": self.request_record.sequence_id,
                    "result_seq": result_record.sequence_id,
                },
            },
            containment_level=self.gateway.containment.level,
            timestamp_iso=result_record.wall_time_iso,
            logical_time=result_record.logical_time,
        )

        return MediationResult(
            executed=False,
            ok=False,
            reason=reason,
            response=None,
            request_record=self.request_record,
            result_record=result_record,
        )

    def execute(self) -> MediationResult:
        """Run Algorithm 2 mediation + tool execution."""
        executed, ok, resp, reason = self.gateway._handle_request_core(
            self.tool_id,
            self.params,
            now_tick=self.request_record.logical_time,
        )
        result_record = self.gateway.telemetry.emit(
            "TOOL_RESULT",
            "GATEWAY",
            {"tool_id": self.tool_id, "executed": executed, "ok": ok, "reason": reason},
        )

        body: Dict[str, Any] = {
            "tool_id": self.tool_id,
            "params": self.params,
            "executed": executed,
            "ok": ok,
            "reason": reason,
            "telemetry": {
                "request_seq": self.request_record.sequence_id,
                "result_seq": result_record.sequence_id,
            },
        }
        if executed:
            body["response"] = resp

        self.gateway.evidence.append_event(
            "TOOL_INVOCATION",
            body,
            containment_level=self.gateway.containment.level,
            timestamp_iso=result_record.wall_time_iso,
            logical_time=result_record.logical_time,
        )

        return MediationResult(
            executed=executed,
            ok=ok,
            reason=reason,
            response=resp if executed else None,
            request_record=self.request_record,
            result_record=result_record,
        )



class Gateway:
    """TRACE Interface Gateway (Algorithm 2, MVP).

    Key properties (as implemented here):
    - Mediation is deterministic given the same bundle + the same Y telemetry ordering.
    - Evidence records are emitted at the mediation boundary (not by the Conductor).
    - TOOL_REQUEST telemetry is emitted *before* execution to allow preemption.
    """

    def __init__(
        self,
        *,
        manifests: Dict[str, ToolManifest],
        tool_impls: Dict[str, Callable[[Dict[str, Any]], Any]],
        telemetry: TelemetryStream,
        evidence: EvidenceChain,
        containment: ContainmentState,
        allowed_targets: Optional[set[str]] = None,
    ) -> None:
        self._manifests = manifests
        self._tool_impls = tool_impls
        self.telemetry = telemetry
        self.evidence = evidence
        self.containment = containment
        self._rl = RateLimiter()
        self._allowed_targets = allowed_targets

        # Containment-driven policy switches
        self._enabled_tools: Optional[set[str]] = None
        self._hitl_required: bool = False

    def set_containment_policy(self, *, enabled_tools: Optional[set[str]] = None, hitl_required: bool = False) -> None:
        """Apply containment-driven policy changes.

        - enabled_tools=None means "use normal manifests"
        - hitl_required=True means no tool execution is allowed
        """
        self._enabled_tools = enabled_tools
        self._hitl_required = hitl_required

    def begin_request(self, tool_id: str, params: Dict[str, Any]) -> MediationSession:
        """Emit TOOL_REQUEST and return a session.

        The Conductor (or decision tree runner) can evaluate deterministic tripwires
        against Y telemetry after this call and decide to execute or abort.
        """
        req = self.telemetry.emit(
            "TOOL_REQUEST",
            "GATEWAY",
            {
                "tool_id": tool_id,
                "params": params,
                "containment_level": self.containment.level,
            },
        )
        return MediationSession(gateway=self, tool_id=tool_id, params=params, request_record=req)

    def _fetch_tool_definition_bytes(self, tool_id: str) -> bytes:
        """MVP: the tool "definition" is the canonicalized schema."""
        manifest = self._manifests[tool_id]
        return json.dumps(manifest.schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _handle_request_core(
        self,
        tool_id: str,
        params: Dict[str, Any],
        *,
        now_tick: int,
    ) -> tuple[bool, bool, Any, str]:
        """Core mediation logic (Algorithm 2).

        Returns (executed, ok, response, reason).

        executed:
          - False when the request is rejected *before* tool execution (authorization, scope,
            rug-pull, schema, rate limit, HITL gate, etc.).
          - True once the tool implementation is invoked (even if it raises).
        """

        # Containment gate: HITL required means "deny-by-default" at runtime.
        if self._hitl_required:
            return False, False, None, "hitl_required"

        # Optional containment restriction: tool disabled even if in manifest.
        if self._enabled_tools is not None and tool_id not in self._enabled_tools:
            return False, False, None, "tool_disabled_by_containment"

        # Algorithm 2 lines 2-4: authorization check
        if tool_id not in self._manifests:
            return False, False, None, "unauthorized_tool"

        manifest = self._manifests[tool_id]

        # Optional scope enforcement: if the bundle (or embedded LATTICE policy) provides an allowlist,
        # ensure any "target" parameter is in scope.
        if self._allowed_targets is not None:
            fields = manifest.target_fields or ("target",)
            for k in fields:
                if k in params:
                    if str(params[k]) not in self._allowed_targets:
                        return False, False, None, "target_out_of_scope"

        # Algorithm 2 lines 7-12: rug-pull detection
        current_hash = sha256_hex(self._fetch_tool_definition_bytes(tool_id))
        if current_hash != manifest.definition_hash_hex:
            return False, False, None, "rug_pull_detected"

        # Algorithm 2 lines 13-16: schema validation
        try:
            jsonschema.validate(params, manifest.schema)
        except jsonschema.ValidationError:
            return False, False, None, "invalid_parameters"

        # Algorithm 2 lines 17-20: deterministic rate limit
        if manifest.rate_limit is not None:
            max_calls, window_ticks = manifest.rate_limit
            if not self._rl.allow(tool_id, max_calls=max_calls, window_ticks=window_ticks, now_tick=now_tick):
                return False, False, None, "rate_limit"

        # Execute tool
        impl = self._tool_impls[tool_id]
        try:
            resp = impl(params)
            return True, True, resp, "ok"
        except Exception as e:
            # Fail closed: tool exceptions are treated as executed-but-failed.
            return True, False, {"error": str(e), "exception_type": type(e).__name__}, "tool_exception"
