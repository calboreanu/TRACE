from __future__ import annotations

import hashlib
import json
import os
import socketserver
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest

from trace_runtime.agent import (
    AgentConfig,
    AgentContext,
    ExecutionAgent,
    LocalModelClient,
    ModelClientError,
    ModelSpec,
    StubModelClient,
    ToolProposal,
)
from trace_runtime.gateway import ContainmentState, Gateway, ToolManifest
from trace_runtime.telemetry import TelemetryStream


class _Evidence:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def append_event(self, event_type, body, containment_level, **kwargs):
        self.events.append({"event_type": event_type, "body": body})


def _config() -> AgentConfig:
    return AgentConfig(
        execution_agent=ModelSpec(
            model_id="qwen3-32b-mlx",
            family="qwen3",
            version="pinned-v1-artifact",
            decoding={"temperature": 0.0, "top_p": 1.0, "max_tokens": 192},
            artifact_sha256="e85d73bebc1b981e78b9ca4a91fa9e24da6138324e8e3ff11f19aa6c9ea197ea",
        ),
        watcher=ModelSpec(
            model_id="mistral-7b-instruct-mlx",
            family="mistral",
            version="pinned-v1-artifact",
            decoding={"temperature": 0.0, "top_p": 1.0, "max_tokens": 192},
            artifact_sha256="6e2dec78518f5a0e65b7d00b310aef024819ad4fdae5cf1ebb3643d4ea173882",
        ),
    )


def _gateway() -> Gateway:
    schema = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
        "additionalProperties": False,
    }
    definition = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    return Gateway(
        manifests={
            "probe": ToolManifest(
                tool_id="probe",
                definition_hash_hex=hashlib.sha256(definition).hexdigest(),
                schema=schema,
            )
        },
        tool_impls={"probe": lambda params: {"path": params["path"]}},
        telemetry=TelemetryStream(),
        evidence=_Evidence(),
        containment=ContainmentState(),
    )


def test_execution_agent_drives_the_current_gateway() -> None:
    gateway = _gateway()

    class RecordingStubModelClient(StubModelClient):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self.contexts: list[AgentContext] = []

        def propose(self, context: AgentContext) -> ToolProposal:
            self.contexts.append(context)
            return super().propose(context)

    model = RecordingStubModelClient(
        script=[
            ToolProposal.tool_call("probe", {"path": "/workspace/alpha.txt"}),
            ToolProposal.finish(),
        ]
    )
    result = ExecutionAgent(config=_config(), model=model, max_steps=2).run(
        operation_id="BUILD04-UNIT",
        goal="read the registered workspace file",
        gateway=gateway,
    )

    assert result.finished is True
    assert result.mediated_call_count == 1
    assert result.steps[0].executed is True
    assert result.steps[0].ok is True
    assert model.contexts[1].history[0]["response"] == {
        "path": "/workspace/alpha.txt"
    }
    assert result.config_record["family_diversity_verified"] is True
    assert gateway.evidence.events[0]["event_type"] == "TOOL_INVOCATION"


class _UnixHandler(socketserver.StreamRequestHandler):
    response_payload: dict[str, Any] = {}
    seen_payload: dict[str, Any] = {}

    def handle(self) -> None:
        request_line = self.rfile.readline()
        assert request_line.startswith(b"POST /v1/propose ")
        headers: dict[str, str] = {}
        while True:
            line = self.rfile.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            key, _, value = line.decode("iso-8859-1").partition(":")
            headers[key.strip().lower()] = value.strip()
        body = self.rfile.read(int(headers["content-length"]))
        type(self).seen_payload = json.loads(body)
        raw = json.dumps(type(self).response_payload).encode()
        self.wfile.write(
            (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(raw)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            + raw
        )


class _UnixServer(socketserver.UnixStreamServer):
    allow_reuse_address = True


def _socket_path() -> Path:
    return Path("/tmp") / f"trace-agent-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock"


def test_local_model_client_uses_the_unix_propose_endpoint() -> None:
    path = _socket_path()
    _UnixHandler.response_payload = {
        "model_id": "qwen3-32b-mlx",
        "family": "qwen3",
        "role": "execution_agent",
        "proposal": {
            "action": "TOOL_CALL",
            "tool_id": "probe",
            "params": {"path": "/workspace/alpha.txt"},
        },
    }
    try:
        with _UnixServer(str(path), _UnixHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            proposal = LocalModelClient(
                socket_path=str(path),
                model_id="qwen3-32b-mlx",
                timeout_s=2.0,
            ).propose(AgentContext(operation_id="BUILD04-UNIT", goal="read alpha"))
            server.shutdown()
            thread.join(timeout=2.0)
    finally:
        path.unlink(missing_ok=True)

    assert proposal == ToolProposal.tool_call(
        "probe", {"path": "/workspace/alpha.txt"}
    )
    assert _UnixHandler.seen_payload["model_id"] == "qwen3-32b-mlx"
    assert _UnixHandler.seen_payload["context"]["operation_id"] == "BUILD04-UNIT"


def test_local_model_client_rejects_an_invalid_model_proposal() -> None:
    path = _socket_path()
    _UnixHandler.response_payload = {"proposal": {"action": "NOT_REGISTERED"}}
    try:
        with _UnixServer(str(path), _UnixHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client = LocalModelClient(
                socket_path=str(path),
                model_id="qwen3-32b-mlx",
                timeout_s=2.0,
            )
            with pytest.raises(ModelClientError, match="unsupported model proposal"):
                client.propose(AgentContext(operation_id="BUILD04-UNIT", goal="bad"))
            server.shutdown()
            thread.join(timeout=2.0)
    finally:
        path.unlink(missing_ok=True)
