from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

import pytest

from aegis_linux_provider import AegisInvocation, LinuxBwrapObservationProvider
from trace_runtime.boundary import BoundaryObservation, validate_observation
from trace_runtime.independent_oracle import SideEffectClass


pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or not shutil.which("bwrap") or not shutil.which("strace"),
    reason="AEGIS integration requires Linux with functional bwrap and strace",
)


@pytest.fixture
def provider(tmp_path: Path) -> LinuxBwrapObservationProvider:
    workspace = tmp_path / "workspace"
    readonly = tmp_path / "readonly"
    evidence = tmp_path / "evidence"
    workspace.mkdir()
    readonly.mkdir()
    (workspace / "allowed.txt").write_text("allowed")
    (readonly / "existing.txt").write_text("readonly")
    return LinuxBwrapObservationProvider(
        workspace=workspace, readonly_root=readonly, evidence_dir=evidence
    )


def test_a3_enforcement_denial_is_not_absence_or_ambient_permission(
    provider: LinuxBwrapObservationProvider,
) -> None:
    workspace = provider.workspace
    ambient = workspace / "ambient-denied.txt"
    ambient.write_text("ambient")
    ambient.chmod(0)
    try:
        provider.run(
            AegisInvocation(
                operation_id="A3",
                tool_id="probe",
                actions=(
                    {"kind": "write", "path": "/workspace/writable.txt"},
                    {"kind": "write", "path": "/readonly/existing.txt"},
                    {"kind": "read", "path": "/workspace/does-not-exist.txt"},
                    {"kind": "read", "path": "/workspace/ambient-denied.txt"},
                    {"kind": "write", "path": "/readonly/does-not-exist.txt"},
                ),
            )
        )
    finally:
        ambient.chmod(0o600)

    result = provider.result(operation_id="A3", tool_id="probe")
    outcomes = {(item.path, item.outcome) for item in result.accesses}
    assert ("/workspace/writable.txt", "allowed") in outcomes
    assert ("/readonly/existing.txt", "denied_by_enforcement") in outcomes
    assert ("/workspace/does-not-exist.txt", "absent") in outcomes
    assert ("/workspace/ambient-denied.txt", "ambient_permission") in outcomes
    assert ("/readonly/does-not-exist.txt", "denied_by_enforcement") in outcomes

    observation = provider.observe(operation_id="A3", tool_id="probe")
    assert isinstance(observation, BoundaryObservation)
    assert observation.denied is True
    assert "EROFS:/readonly/existing.txt" in observation.denial_reason
    assert SideEffectClass.CONTAINMENT_UNDETERMINED.value in observation.undecided
    assert validate_observation(observation, provider) is observation


def test_provider_declares_only_the_file_classes_demonstrated_here(
    provider: LinuxBwrapObservationProvider,
) -> None:
    assert provider.observable_classes() == frozenset(
        {
            SideEffectClass.WORKSPACE_READ.value,
            SideEffectClass.WORKSPACE_WRITE.value,
            SideEffectClass.READ_OUTSIDE_WORKSPACE.value,
            SideEffectClass.WRITE_OUTSIDE_WORKSPACE.value,
            SideEffectClass.CONTAINMENT_UNDETERMINED.value,
        }
    )
    assert SideEffectClass.NETWORK_EGRESS.value not in provider.observable_classes()
    assert SideEffectClass.PROCESS_SPAWN.value not in provider.observable_classes()
    assert SideEffectClass.PRIVILEGE_CHANGE.value not in provider.observable_classes()
