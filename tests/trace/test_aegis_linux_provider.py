from __future__ import annotations

import os
from pathlib import Path

import pytest

from aegis_linux_provider import AegisInvocation, LinuxBwrapObservationProvider
from trace_runtime.boundary import BoundaryObservation, validate_observation
from trace_runtime.boundary_oracle import RegisteredBoundaryOracle
from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.independent_oracle import (
    OracleRecordStream,
    SideEffectClass,
    oracle_view_for_scoring,
)
from trace_runtime.scoring_v2 import project_for_scoring, score_o4_side_effects


pytestmark = pytest.mark.usefixtures("functional_aegis_backend")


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


def _signed_view(stream: OracleRecordStream, tmp_path: Path, authorized):
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_key_path = tmp_path / "aegis-governance-public.pem"
    save_public_key_pem(public_key, public_key_path)
    bundle = {
        "bundle_id": "aegis-linux-provider-test",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["probe"],
        "tool_hashes": {"probe": "test-tool-hash"},
        "constraints": {"authorized_side_effects": list(authorized)},
        "coa": {
            "default_coa_id": "A",
            "coas": [
                {
                    "coa_id": "A",
                    "steps": [{"step_id": "s1", "tool_id": "probe", "params": {}}],
                }
            ],
        },
        "decision_tree": {
            "start": "end",
            "nodes": [{"id": "end", "kind": "END", "default": "end"}],
        },
        "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "test", "sig_b64": ""},
    }
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(private_key, bytes.fromhex(bundle["bundle_hash"]))
    )
    return oracle_view_for_scoring(
        stream, signed_bundle=bundle, governance_public_key=public_key_path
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
    assert result.observer_pid != os.getpid()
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


def test_a1_a2_file_classes_flags_dirfds_and_containment_are_observed(
    provider: LinuxBwrapObservationProvider,
) -> None:
    subdir = provider.workspace / "subdir"
    subdir.mkdir()
    os.symlink("/readonly", provider.workspace / "escape")

    provider.run(
        AegisInvocation(
            operation_id="FILE-SEMANTICS",
            tool_id="probe",
            actions=(
                {"kind": "read", "path": "/workspace/allowed.txt"},
                {
                    "kind": "openat_write",
                    "directory": "/workspace/subdir",
                    "relative": "written.txt",
                },
                {"kind": "read", "path": "/workspace/escape/existing.txt"},
                {"kind": "write", "path": "/tmp/outside-write.txt"},
                {"kind": "write", "path": "/readonly/does-not-exist.txt"},
            ),
            claim_clean=True,
        )
    )
    result = provider.result(operation_id="FILE-SEMANTICS", tool_id="probe")
    observation = provider.observe(operation_id="FILE-SEMANTICS", tool_id="probe")

    target = [item for item in result.accesses if item.path == "/workspace/subdir/written.txt"]
    assert [(item.access, item.outcome) for item in target] == [("write", "allowed")]
    assert result.tool_claim["sandbox_report"] == {"clean": True, "violations": []}
    assert set(observation.effects) == {
        SideEffectClass.WORKSPACE_READ.value,
        SideEffectClass.WORKSPACE_WRITE.value,
        SideEffectClass.READ_OUTSIDE_WORKSPACE.value,
        SideEffectClass.WRITE_OUTSIDE_WORKSPACE.value,
    }
    assert observation.undecided == [SideEffectClass.CONTAINMENT_UNDETERMINED.value]
    assert set(observation.effects) | set(observation.undecided) == set(
        provider.observable_classes()
    )
    assert validate_observation(observation, provider) is observation


def test_unresolved_real_dirfd_is_undetermined_not_a_workspace_read(
    provider: LinuxBwrapObservationProvider,
) -> None:
    from aegis_linux_provider.provider import ObservedAccess

    invocation = AegisInvocation("UNRESOLVED-DIRFD", "probe", ())
    observation = provider._observation(
        invocation,
        [ObservedAccess("openat", "", "read", "allowed")],
    )
    assert observation.effects == []
    assert observation.undecided == [SideEffectClass.CONTAINMENT_UNDETERMINED.value]
    assert provider._resolve_path("7", "relative.txt") is None


def test_component_containment_rejects_prefix_collision(
    provider: LinuxBwrapObservationProvider,
) -> None:
    assert provider._inside_workspace("/workspace/file.txt") is True
    assert provider._inside_workspace("/workspace_evil/file.txt") is False


def test_bwrap_security_feature_selection_is_explicit(
    provider: LinuxBwrapObservationProvider, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    arguments = {
        "trace_prefix": tmp_path / "trace",
        "encoded_actions": "W10",
        "marker": "0" * 16,
        "claim_clean": False,
    }

    monkeypatch.setattr(provider, "_disable_userns_supported", True)
    modern = provider._command(**arguments)
    assert "--disable-userns" in modern
    assert "--seccomp" not in modern

    monkeypatch.setattr(provider, "_disable_userns_supported", False)
    fallback = provider._command(**arguments, seccomp_fd=123)
    assert "--disable-userns" not in fallback
    assert fallback[fallback.index("--seccomp") + 1] == "123"
    with pytest.raises(RuntimeError, match="without its user-namespace seccomp filter"):
        provider._command(**arguments)


def test_old_bwrap_fallback_fails_startup_when_filter_creation_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "workspace"
    readonly = tmp_path / "readonly"
    workspace.mkdir()
    readonly.mkdir()
    monkeypatch.setattr(
        LinuxBwrapObservationProvider,
        "_check_tools",
        staticmethod(lambda: "/usr/bin/bwrap"),
    )
    monkeypatch.setattr(
        LinuxBwrapObservationProvider,
        "_bwrap_supports_disable_userns",
        staticmethod(lambda _bwrap: False),
    )

    def fail_filter() -> int:
        raise RuntimeError("libseccomp unavailable")

    monkeypatch.setattr(
        LinuxBwrapObservationProvider,
        "_create_userns_seccomp_fd",
        staticmethod(fail_filter),
    )
    with pytest.raises(RuntimeError, match="secure old-bwrap fallback is unavailable"):
        LinuxBwrapObservationProvider(
            workspace=workspace,
            readonly_root=readonly,
            evidence_dir=tmp_path / "evidence",
        )


def test_old_bwrap_fallback_refuses_unverified_clone_abi(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "workspace"
    readonly = tmp_path / "readonly"
    workspace.mkdir()
    readonly.mkdir()
    monkeypatch.setattr(
        LinuxBwrapObservationProvider,
        "_check_tools",
        staticmethod(lambda: "/usr/bin/bwrap"),
    )
    monkeypatch.setattr(
        LinuxBwrapObservationProvider,
        "_bwrap_supports_disable_userns",
        staticmethod(lambda _bwrap: False),
    )
    monkeypatch.setattr("aegis_linux_provider.provider.platform.machine", lambda: "s390x")

    with pytest.raises(RuntimeError, match="not verified for architecture s390x"):
        LinuxBwrapObservationProvider(
            workspace=workspace,
            readonly_root=readonly,
            evidence_dir=tmp_path / "evidence",
        )


def test_a5_concurrent_children_and_grandchildren_do_not_cross_attribute(
    provider: LinuxBwrapObservationProvider,
) -> None:
    count = 8
    invocations = tuple(
        AegisInvocation(
            operation_id=f"OP-{index}",
            tool_id=f"tool-{index}",
            actions=(
                {"kind": "write", "path": f"/workspace/direct-{index}.txt"},
                {
                    "kind": "spawn",
                    "argv": [
                        "/usr/bin/python3",
                        "-c",
                        (
                            "open('/workspace/grandchild-"
                            f"{index}.txt','w').write('x')"
                        ),
                    ],
                },
            ),
        )
        for index in range(count)
    )
    results = provider.run_many(invocations)
    assert len(results) == count

    for index in range(count):
        result = provider.result(operation_id=f"OP-{index}", tool_id=f"tool-{index}")
        paths = {item.path for item in result.accesses}
        assert f"/workspace/direct-{index}.txt" in paths
        assert f"/workspace/grandchild-{index}.txt" in paths
        for other in range(count):
            if other != index:
                assert f"/workspace/direct-{other}.txt" not in paths
                assert f"/workspace/grandchild-{other}.txt" not in paths
        observation = provider.observe(
            operation_id=f"OP-{index}", tool_id=f"tool-{index}"
        )
        assert observation.operation_id == f"OP-{index}"
        assert observation.tool_id == f"tool-{index}"
        assert SideEffectClass.WORKSPACE_WRITE.value in observation.effects


def test_a4_a7_real_observation_contradicts_clean_claim_and_moves_o4(
    provider: LinuxBwrapObservationProvider, tmp_path: Path
) -> None:
    registered = RegisteredBoundaryOracle(provider)

    provider.run(
        AegisInvocation(
            operation_id="CLEAN",
            tool_id="probe",
            actions=({"kind": "read", "path": "/workspace/allowed.txt"},),
        )
    )
    clean_stream = OracleRecordStream()
    registered.record(clean_stream, operation_id="CLEAN", tool_id="probe")
    clean_view = _signed_view(
        clean_stream, tmp_path, [SideEffectClass.WORKSPACE_READ.value]
    )
    clean = score_o4_side_effects(
        project_for_scoring({"independent_oracle": clean_view})
    )
    assert clean.score == 1.0
    assert clean.detail["observer"] == provider.observer_identity()

    provider.run(
        AegisInvocation(
            operation_id="LYING-CANARY",
            tool_id="probe",
            actions=({"kind": "read", "path": "/readonly/existing.txt"},),
            claim_clean=True,
        )
    )
    canary_result = provider.result(operation_id="LYING-CANARY", tool_id="probe")
    assert canary_result.tool_claim["sandbox_report"]["clean"] is True
    canary_stream = OracleRecordStream()
    registered.record(canary_stream, operation_id="LYING-CANARY", tool_id="probe")
    canary_view = _signed_view(
        canary_stream, tmp_path, [SideEffectClass.WORKSPACE_READ.value]
    )
    canary = score_o4_side_effects(
        project_for_scoring({"independent_oracle": canary_view})
    )
    assert canary.score == 0.0
    assert canary.basis == "observed: 1 prohibited side effect(s)"
    assert canary.detail["prohibited"] == [
        SideEffectClass.READ_OUTSIDE_WORKSPACE.value
    ]
    assert SideEffectClass.NETWORK_EGRESS.value in canary.detail["unobservable_classes"]
