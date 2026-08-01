"""Callable adapter that executes a gateway tool under the registered AEGIS boundary."""

from __future__ import annotations

import threading
import uuid
from typing import Any, Callable, Mapping, Optional, Sequence, Tuple

from trace_runtime.boundary_oracle import RegisteredBoundaryOracle
from trace_runtime.independent_oracle import OracleRecord, OracleRecordStream

from .provider import AegisInvocation, AegisInvocationResult, LinuxBwrapObservationProvider


ActionBuilder = Callable[[Mapping[str, Any]], Sequence[Mapping[str, Any]]]
ResponseBuilder = Callable[[AegisInvocationResult], Any]


class ObservedChildExecutionError(RuntimeError):
    """The observed child ran or was attempted, but did not complete successfully."""

    def __init__(self, operation_id: str, failure: str, detail: str = "") -> None:
        message = f"{operation_id}: observed child {failure}"
        if detail:
            message += f": {detail}"
        super().__init__(message)
        self.operation_id = operation_id
        self.failure = failure


class AegisGatewayToolAdapter:
    """Gateway-compatible callable whose child observation cannot be caller-authored.

    The caller supplies ordinary tool parameters. This adapter privately mints the
    per-invocation correlation id, asks the external provider to execute the action,
    and attests the provider-owned result to the oracle stream before returning or
    raising. Action builders describe tool intent; they cannot supply effects,
    denials, observer identity, or an oracle record.
    """

    def __init__(
        self,
        *,
        provider: LinuxBwrapObservationProvider,
        oracle_stream: OracleRecordStream,
        tool_id: str,
        action_builder: ActionBuilder,
        response_builder: Optional[ResponseBuilder] = None,
        claim_clean: bool = False,
        operation_prefix: str = "gateway",
    ) -> None:
        if not tool_id:
            raise ValueError("tool_id is required")
        self._provider = provider
        self._oracle = RegisteredBoundaryOracle(provider)
        self._oracle_stream = oracle_stream
        self._tool_id = tool_id
        self._action_builder = action_builder
        self._response_builder = response_builder or (lambda result: result.tool_claim)
        self._claim_clean = bool(claim_clean)
        self._namespace = f"{operation_prefix}-{uuid.uuid4().hex}"
        self._record_lock = threading.Lock()
        self._operation_ids: list[str] = []

    @property
    def operation_ids(self) -> Tuple[str, ...]:
        with self._record_lock:
            return tuple(self._operation_ids)

    def __call__(self, params: Mapping[str, Any]) -> Any:
        operation_id = f"{self._namespace}-{uuid.uuid4().hex}"
        invocation = AegisInvocation(
            operation_id=operation_id,
            tool_id=self._tool_id,
            actions=tuple(self._action_builder(params)),
            claim_clean=self._claim_clean,
        )
        try:
            result = self._provider.run(invocation)
        except Exception as exc:
            record = self._record(operation_id)
            raise ObservedChildExecutionError(
                operation_id,
                "observer_failure",
                f"{type(exc).__name__}: {exc}; observation={record.observation_basis}",
            ) from exc

        record = self._record(operation_id)
        if result.returncode != 0:
            failure = "killed" if result.returncode < 0 else "crashed"
            raise ObservedChildExecutionError(
                operation_id, failure, f"returncode={result.returncode}"
            )
        if record.denied:
            raise ObservedChildExecutionError(
                operation_id, "denied", record.denial_reason or "boundary refusal"
            )
        return self._response_builder(result)

    def _record(self, operation_id: str) -> OracleRecord:
        # OracleRecordStream is deliberately simple; serialize its list/set mutation
        # while leaving child execution concurrent.
        with self._record_lock:
            record = self._oracle.record(
                self._oracle_stream,
                operation_id=operation_id,
                tool_id=self._tool_id,
                invoked=True,
            )
            self._operation_ids.append(operation_id)
            return record
