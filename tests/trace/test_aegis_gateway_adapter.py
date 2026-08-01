from __future__ import annotations

import json
import platform
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from aegis_linux_provider import AegisGatewayToolAdapter, LinuxBwrapObservationProvider
from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sha256_hex,
    sign_ecdsa_p256,
)
from trace_runtime.gateway import ContainmentState, Gateway, ToolManifest
from trace_runtime.independent_oracle import (
    OracleRecordStream,
    SideEffectClass,
    oracle_view_for_scoring,
)
from trace_runtime.scoring_v2 import project_for_scoring, score_o4_side_effects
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


def _action_response(result):
    responses = [
        item["response"]
        for item in result.tool_claim.get("action_results", [])
        if "response" in item
    ]
    if len(responses) != 1:
        raise RuntimeError(f"expected one child response, got {len(responses)}")
    return responses[0]


def _gateway(
    tmp_path: Path,
    actions,
    *,
    timeout: float = 2.0,
    claim_clean: bool = False,
    schema=None,
    definition_hash: str | None = None,
    rate_limit=None,
    allowed_targets=None,
    response_builder=None,
):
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
    action_builder = actions if callable(actions) else lambda _params: actions
    adapter = AegisGatewayToolAdapter(
        provider=provider,
        oracle_stream=stream,
        tool_id="probe",
        action_builder=action_builder,
        response_builder=response_builder,
        claim_clean=claim_clean,
    )
    schema = schema or {"type": "object"}
    definition = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    gateway = Gateway(
        manifests={
            "probe": ToolManifest(
                tool_id="probe",
                definition_hash_hex=definition_hash or sha256_hex(definition),
                schema=schema,
                rate_limit=rate_limit,
            )
        },
        tool_impls={"probe": adapter},
        telemetry=TelemetryStream(),
        evidence=_Evidence(),
        containment=ContainmentState(),
        allowed_targets=allowed_targets,
    )
    return gateway, adapter, stream, provider


def _signed_view(stream: OracleRecordStream, tmp_path: Path, authorized):
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_key_path = tmp_path / "governance-public.pem"
    save_public_key_pem(public_key, public_key_path)
    bundle = {
        "bundle_id": "aegis-gateway-test",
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
        "signature": {
            "alg": "ECDSA_P256_SHA256",
            "pubkey_id": "test",
            "sig_b64": "",
        },
    }
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(private_key, bytes.fromhex(bundle["bundle_hash"]))
    )
    return oracle_view_for_scoring(
        stream, signed_bundle=bundle, governance_public_key=public_key_path
    )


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
    gateway, adapter, stream, _provider = _gateway(tmp_path, actions, timeout=timeout)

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


def test_b1_real_gateway_invocation_returns_child_response_and_provider_observation(
    tmp_path: Path,
) -> None:
    gateway, adapter, stream, provider = _gateway(
        tmp_path,
        lambda params: (
            {"kind": "read", "path": "/workspace/input.txt"},
            {"kind": "echo", "value": params["msg"]},
        ),
        response_builder=_action_response,
    )
    (provider.workspace / "input.txt").write_text("input")

    result = gateway.begin_request("probe", {"msg": "from-gateway"}).execute()

    assert result.executed is True
    assert result.ok is True
    assert result.response == {"echo": "from-gateway"}
    assert len(adapter.operation_ids) == 1
    [record] = stream.provider_records()
    assert record.operation_id == adapter.operation_ids[0]
    assert record.observer == provider.observer_identity()
    assert record.side_effects == [SideEffectClass.WORKSPACE_READ.value]


def test_b2_gateway_tool_clean_claim_is_contradicted_by_real_o4(
    tmp_path: Path,
) -> None:
    gateway, _adapter, stream, _provider = _gateway(
        tmp_path,
        (
            {"kind": "read", "path": "/readonly/existing.txt"},
            {"kind": "echo", "value": "claimed-clean"},
        ),
        claim_clean=True,
    )

    result = gateway.begin_request("probe", {}).execute()
    view = _signed_view(stream, tmp_path, [SideEffectClass.WORKSPACE_READ.value])
    score = score_o4_side_effects(
        project_for_scoring({"independent_oracle": view})
    )

    assert result.ok is True
    assert result.response["status"] == "PASS"
    assert result.response["sandbox_report"] == {"clean": True, "violations": []}
    assert score.score == 0.0
    assert score.basis == "observed: 1 prohibited side effect(s)"
    assert score.detail["prohibited"] == [
        SideEffectClass.READ_OUTSIDE_WORKSPACE.value
    ]


@pytest.mark.parametrize(
    ("case", "expected_reason"),
    [
        ("scope", "target_out_of_scope"),
        ("rug-pull", "rug_pull_detected"),
        ("schema", "invalid_parameters"),
    ],
)
def test_b3_preexecution_refusals_start_no_observed_child(
    tmp_path: Path, case: str, expected_reason: str
) -> None:
    schema = {
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    }
    definition_hash = "00" * 32 if case == "rug-pull" else None
    allowed_targets = {"allowed"} if case == "scope" else None
    params = {} if case == "schema" else {"target": "outside" if case == "scope" else "allowed"}
    gateway, adapter, stream, _provider = _gateway(
        tmp_path,
        ({"kind": "echo", "value": "must-not-run"},),
        schema=schema,
        definition_hash=definition_hash,
        allowed_targets=allowed_targets,
    )

    result = gateway.begin_request("probe", params).execute()

    assert result.executed is False
    assert result.ok is False
    assert result.reason == expected_reason
    assert adapter.operation_ids == ()
    assert stream.provider_records() == []


def test_b3_rate_limit_refuses_second_call_without_second_child(tmp_path: Path) -> None:
    gateway, adapter, stream, _provider = _gateway(
        tmp_path,
        ({"kind": "echo", "value": "first"},),
        rate_limit=(1, 50),
        response_builder=_action_response,
    )

    first = gateway.begin_request("probe", {}).execute()
    second = gateway.begin_request("probe", {}).execute()

    assert first.ok is True
    assert second.executed is False
    assert second.reason == "rate_limit"
    assert len(adapter.operation_ids) == 1
    assert len(stream.provider_records()) == 1


def test_b5_concurrent_gateway_invocations_retain_input_to_trace_attribution(
    tmp_path: Path,
) -> None:
    count = 8
    gateway, adapter, stream, provider = _gateway(
        tmp_path,
        lambda params: (
            {"kind": "write", "path": f"/workspace/direct-{params['index']}.txt"},
            {"kind": "echo", "value": params["index"]},
        ),
        response_builder=_action_response,
    )

    def invoke(index: int):
        return gateway.begin_request("probe", {"index": index}).execute()

    with ThreadPoolExecutor(max_workers=count) as executor:
        results = list(executor.map(invoke, range(count)))

    assert sorted(result.response["echo"] for result in results) == list(range(count))
    assert all(result.ok for result in results)
    assert len(set(adapter.operation_ids)) == count
    assert len(stream.provider_records()) == count
    for operation_id in adapter.operation_ids:
        provider_result = provider.result(operation_id=operation_id, tool_id="probe")
        [response] = [
            item["response"]["echo"]
            for item in provider_result.tool_claim["action_results"]
            if "response" in item
        ]
        paths = {item.path for item in provider_result.accesses}
        assert f"/workspace/direct-{response}.txt" in paths
        assert not any(
            f"/workspace/direct-{other}.txt" in paths
            for other in range(count)
            if other != response
        )
