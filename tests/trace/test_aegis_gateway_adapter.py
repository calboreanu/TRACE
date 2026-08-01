from __future__ import annotations

import json
import platform
import shutil
from pathlib import Path

import pytest

from aegis_linux_provider import AegisGatewayToolAdapter, LinuxBwrapObservationProvider
from trace_runtime.crypto import sha256_hex
from trace_runtime.gateway import ContainmentState, Gateway, ToolManifest
from trace_runtime.independent_oracle import OracleRecordStream, SideEffectClass
from trace_runtime.telemetry import TelemetryStream


pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or not shutil.which("bwrap") or not shutil.which("strace"),
    reason="AEGIS gateway integration requires functional Linux bwrap and strace",
)


class _Evidence:
    def __init__(self) -> None:
        self.events = []

    def append_event(self, event_type, body, containment_level, **kwargs):
        self.events.append((event_type, body, containment_level, kwargs))


def _gateway(tmp_path: Path, actions, *, timeout: float = 2.0):
    workspace = tmp_path / "workspace"
    readonly = tmp_path / "readonly"
    evidence_dir = tmp_path / "provider-evidence"
    workspace.mkdir()
    readonly.mkdir()
    (readonly / "existing.txt").write_text("readonly")
    provider = LinuxBwrapObservationProvider(
        workspace=workspace,
        readonly_root=readonly,
        evidence_dir=evidence_dir,
        execution_timeout_seconds=timeout,
    )
    stream = OracleRecordStream()
    adapter = AegisGatewayToolAdapter(
        provider=provider,
        oracle_stream=stream,
        tool_id="probe",
        action_builder=lambda _params: actions,
    )
    schema = {"type": "object"}
    definition = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    gateway = Gateway(
        manifests={
            "probe": ToolManifest(
                tool_id="probe",
                definition_hash_hex=sha256_hex(definition),
                schema=schema,
            )
        },
        tool_impls={"probe": adapter},
        telemetry=TelemetryStream(),
        evidence=_Evidence(),
        containment=ContainmentState(),
    )
    return gateway, adapter, stream


@pytest.mark.parametrize(
    ("actions", "timeout"),
    [
        (({"kind": "crash", "exit_code": 70},), 2.0),
        (({"kind": "kill"},), 2.0),
        (({"kind": "sleep", "seconds": 1.0},), 0.05),
        (({"kind": "write", "path": "/readonly/existing.txt"},), 2.0),
    ],
    ids=("crashed", "killed", "timed-out", "denied"),
)
def test_b4_observed_child_failure_is_executed_but_never_clean(
    tmp_path: Path, actions, timeout: float
) -> None:
    gateway, adapter, stream = _gateway(tmp_path, actions, timeout=timeout)

    result = gateway.begin_request("probe", {}).execute()

    assert result.executed is True
    assert result.ok is False
    assert result.reason == "tool_exception"
    assert result.response["exception_type"] == "ObservedChildExecutionError"
    assert len(adapter.operation_ids) == 1
    provider_records = stream.provider_records()
    assert len(provider_records) == 1
    assert provider_records[0].operation_id == adapter.operation_ids[0]
    if actions[0]["kind"] == "write":
        assert provider_records[0].denied is True
    elif actions[0]["kind"] == "sleep":
        assert provider_records[0].side_effects == [SideEffectClass.UNOBSERVED.value]
