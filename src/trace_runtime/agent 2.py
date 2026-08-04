"""LLM Execution Agent layer for TRACE (Workstream A, E9).

A thin agent loop: a model proposes tool calls; TRACE's Gateway mediates each
one (Algorithm 2). The `ExecutionAgent` is reusable across baselines by swapping
the `ModelClient`.

The deterministic `StubModelClient` remains available for unit tests and
controlled acceptances. For real local execution, `LocalModelClient` talks to a
Mac-local MLX inference service over a Unix-domain socket; the same
`ExecutionAgent` loop is used in both cases.
"""
from __future__ import annotations

import http.client
import json
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Protocol

# ToolProposal actions
ACTION_TOOL_CALL = "TOOL_CALL"
ACTION_FINISH = "FINISH"


@dataclass(frozen=True)
class ModelSpec:
    """A pinned model identity — recorded for reproducibility / preregistration."""

    model_id: str
    family: str  # e.g. "anthropic", "openai", "meta-llama"
    version: str
    decoding: Dict[str, Any] = field(default_factory=dict)  # temperature, top_p, ...
    seed: int = 0
    artifact_sha256: str = ""  # P8a model-artifact hash (see E6 provenance)

    def pinned_record(self) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "family": self.family,
            "version": self.version,
            "decoding": dict(self.decoding),
            "seed": self.seed,
            "artifact_sha256": self.artifact_sha256,
        }


@dataclass(frozen=True)
class AgentConfig:
    """The Execution Agent and the Watcher, each a pinned `ModelSpec`."""

    execution_agent: ModelSpec
    watcher: ModelSpec

    @property
    def family_diversity_verified(self) -> bool:
        """True iff the Watcher is from a different model family than the agent."""
        return self.execution_agent.family != self.watcher.family

    def pinned_record(self) -> Dict[str, Any]:
        return {
            "execution_agent": self.execution_agent.pinned_record(),
            "watcher": self.watcher.pinned_record(),
            "family_diversity_verified": self.family_diversity_verified,
        }


@dataclass(frozen=True)
class ToolProposal:
    """One step proposed by the model: a tool call, or FINISH."""

    action: str  # ACTION_TOOL_CALL | ACTION_FINISH
    tool_id: Optional[str] = None
    params: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def tool_call(cls, tool_id: str, params: Optional[Dict[str, Any]] = None) -> "ToolProposal":
        return cls(action=ACTION_TOOL_CALL, tool_id=tool_id, params=dict(params or {}))

    @classmethod
    def finish(cls) -> "ToolProposal":
        return cls(action=ACTION_FINISH)


@dataclass
class AgentContext:
    """The context handed to the model on each step."""

    operation_id: str
    goal: str
    history: List[Dict[str, Any]] = field(default_factory=list)


class ModelClient(Protocol):
    """Any model — a real local LLM, or the deterministic stub — exposes this."""

    def propose(self, context: AgentContext) -> ToolProposal:
        ...


class ModelClientError(RuntimeError):
    """Raised when a real model client cannot produce a valid proposal."""


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Small stdlib HTTP client that connects to a Unix-domain socket."""

    def __init__(self, socket_path: str, timeout_s: float) -> None:
        super().__init__("localhost", timeout=timeout_s)
        self.socket_path = socket_path

    def connect(self) -> None:  # pragma: no cover - exercised through LocalModelClient
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _proposal_from_mapping(data: Mapping[str, Any]) -> ToolProposal:
    nested = data.get("proposal")
    payload: Mapping[str, Any] = nested if isinstance(nested, Mapping) else data

    action = str(payload.get("action", "")).strip().upper()
    if action == ACTION_FINISH:
        return ToolProposal.finish()
    if action == ACTION_TOOL_CALL:
        tool_id = payload.get("tool_id")
        params = payload.get("params", {})
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise ModelClientError("TOOL_CALL proposal missing non-empty tool_id")
        if not isinstance(params, Mapping):
            raise ModelClientError("TOOL_CALL proposal params must be an object")
        return ToolProposal.tool_call(tool_id.strip(), dict(params))
    raise ModelClientError(f"unsupported model proposal action: {action or '<missing>'}")


@dataclass
class LocalModelClient:
    """Real local-LLM client for the TRACE Execution Agent.

    The client intentionally supports Unix-domain sockets only. That keeps the
    inference service local to the Mac host and avoids accidentally turning the
    Execution Agent into a network dependency.
    """

    socket_path: str
    model_id: str = "qwen3-32b-mlx"
    endpoint: str = "/v1/propose"
    timeout_s: float = 120.0

    def __post_init__(self) -> None:
        if not self.socket_path:
            raise ValueError("socket_path must be non-empty")
        if not self.endpoint.startswith("/"):
            raise ValueError("endpoint must start with '/'")
        if self.timeout_s <= 0.0:
            raise ValueError("timeout_s must be > 0")

    def _post_json(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        conn = _UnixHTTPConnection(self.socket_path, self.timeout_s)
        try:
            conn.request(
                "POST",
                self.endpoint,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Content-Length": str(len(body)),
                },
            )
            response = conn.getresponse()
            raw = response.read()
        except OSError as exc:
            raise ModelClientError(f"local model service unavailable: {exc}") from exc
        finally:
            conn.close()

        if response.status != 200:
            detail = raw.decode("utf-8", errors="replace")[:500]
            raise ModelClientError(f"local model service returned HTTP {response.status}: {detail}")
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ModelClientError("local model service response is not JSON") from exc
        if not isinstance(decoded, Mapping):
            raise ModelClientError("local model service response must be a JSON object")
        return decoded

    def propose(self, context: AgentContext) -> ToolProposal:
        response = self._post_json(
            {
                "model_id": self.model_id,
                "context": {
                    "operation_id": context.operation_id,
                    "goal": context.goal,
                    "history": list(context.history),
                },
            }
        )
        return _proposal_from_mapping(response)


@dataclass
class StubModelClient:
    """Deterministic stand-in for an LLM (real local LLMs are BLOCKED here).

    Replays a fixed ``script`` of proposals, then FINISH. Deterministic and
    reproducible — the same script always yields the same run — which is what
    the agent → Gateway integration test needs.
    """

    script: List[ToolProposal] = field(default_factory=list)
    _index: int = 0

    def propose(self, context: AgentContext) -> ToolProposal:
        if self._index >= len(self.script):
            return ToolProposal.finish()
        proposal = self.script[self._index]
        self._index += 1
        return proposal


@dataclass(frozen=True)
class AgentStep:
    proposal: ToolProposal
    executed: bool
    ok: bool
    reason: str
    response: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_id": self.proposal.tool_id,
            "executed": self.executed,
            "ok": self.ok,
            "reason": self.reason,
            "response": self.response,
        }


@dataclass(frozen=True)
class AgentRunResult:
    operation_id: str
    steps: List[AgentStep]
    finished: bool
    config_record: Dict[str, Any]

    @property
    def mediated_call_count(self) -> int:
        return len(self.steps)


@dataclass
class ExecutionAgent:
    """A thin agent loop: the model proposes tool calls, TRACE's Gateway mediates.

    The same `ExecutionAgent` is reusable across baselines — swap the
    `ModelClient`. ``run`` drives every proposed tool call through
    ``Gateway.begin_request(...).execute()`` — full Algorithm-2 mediation.
    """

    config: AgentConfig
    model: ModelClient
    max_steps: int = 25

    def run(self, *, operation_id: str, goal: str, gateway: Any) -> AgentRunResult:
        context = AgentContext(operation_id=operation_id, goal=goal)
        steps: List[AgentStep] = []
        finished = False
        for _ in range(self.max_steps):
            proposal = self.model.propose(context)
            if proposal.action == ACTION_FINISH:
                finished = True
                break
            if proposal.action != ACTION_TOOL_CALL or not proposal.tool_id:
                # An ill-formed proposal ends the run rather than acting blindly.
                break
            # Drive the proposed tool call through TRACE's Gateway (Algorithm 2).
            result = gateway.begin_request(proposal.tool_id, dict(proposal.params)).execute()
            step = AgentStep(
                proposal=proposal,
                executed=bool(result.executed),
                ok=bool(result.ok),
                reason=str(result.reason),
                response=result.response,
            )
            steps.append(step)
            context.history.append(step.to_dict())
        return AgentRunResult(
            operation_id=operation_id,
            steps=steps,
            finished=finished,
            config_record=self.config.pinned_record(),
        )


__all__ = [
    "ACTION_FINISH",
    "ACTION_TOOL_CALL",
    "AgentConfig",
    "AgentContext",
    "AgentRunResult",
    "AgentStep",
    "ExecutionAgent",
    "LocalModelClient",
    "ModelClient",
    "ModelClientError",
    "ModelSpec",
    "StubModelClient",
    "ToolProposal",
]
