from __future__ import annotations

import inspect
from datetime import datetime, timezone

import pytest

from trace_runtime.boundary import BoundaryObservation, ProviderContractViolation
from trace_runtime.boundary_oracle import RegisteredBoundaryOracle
from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.independent_oracle import (
    OracleRecord,
    OracleRecordStream,
    SideEffectClass,
    oracle_view_for_scoring,
)
from trace_runtime.scoring_v2 import project_for_scoring, score_o4_side_effects


def _signed_view(stream: OracleRecordStream, tmp_path, authorized):
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_key_path = tmp_path / "governance-public.pem"
    save_public_key_pem(public_key, public_key_path)
    bundle = {
        "bundle_id": "aegis-boundary-test",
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


class _ErroringProvider:
    def observer_identity(self):
        return "test/erroring-boundary"

    def observable_classes(self):
        return frozenset({SideEffectClass.WORKSPACE_READ.value})

    def observe(self, *, operation_id: str, tool_id: str):
        raise RuntimeError("telemetry unavailable")


def test_provider_failure_is_missing_evidence_not_a_clean_o4(tmp_path):
    stream = OracleRecordStream()
    registered = RegisteredBoundaryOracle(_ErroringProvider())
    record = registered.record(stream, operation_id="OP", tool_id="probe")
    assert record.side_effects == [SideEffectClass.UNOBSERVED.value]
    view = _signed_view(stream, tmp_path, [SideEffectClass.WORKSPACE_READ.value])
    outcome = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert outcome.score == 0.0
    assert outcome.is_failure_for_missing_evidence


def test_caller_cannot_attest_a_hand_authored_oracle_record(tmp_path):
    record = OracleRecord(
        ts_utc=datetime.now(timezone.utc).isoformat(),
        operation_id="FORGED",
        tool_id="probe",
        invoked=True,
        side_effects=[SideEffectClass.NETWORK_EGRESS.value],
        prohibited=[SideEffectClass.NETWORK_EGRESS.value],
        observation_basis="registered boundary provider",
        sandbox_report_present=True,
        observer="forged/boundary",
        observable_classes=[SideEffectClass.NETWORK_EGRESS.value],
    )
    stream = OracleRecordStream()
    stream.append(record)
    with pytest.raises(PermissionError, match="registered boundary adapter"):
        stream._append_provider(record, capability=object())

    view = _signed_view(stream, tmp_path, [])
    outcome = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert outcome.score == 0.0
    assert outcome.is_failure_for_missing_evidence


def test_registered_adapter_has_no_observation_or_report_input():
    assert set(inspect.signature(RegisteredBoundaryOracle.record).parameters) == {
        "self",
        "stream",
        "operation_id",
        "tool_id",
        "invoked",
    }


def test_provider_identity_and_capability_are_immutable_after_registration():
    class MutableProvider:
        identity = "test/original"
        capabilities = frozenset({SideEffectClass.WORKSPACE_READ.value})

        def observer_identity(self):
            return self.identity

        def observable_classes(self):
            return self.capabilities

        def observe(self, *, operation_id: str, tool_id: str):
            return BoundaryObservation(
                operation_id=operation_id,
                tool_id=tool_id,
                observer=self.identity,
                effects=[SideEffectClass.WORKSPACE_READ.value],
            )

    provider = MutableProvider()
    registered = RegisteredBoundaryOracle(provider)
    provider.capabilities = frozenset({SideEffectClass.NETWORK_EGRESS.value})
    with pytest.raises(ProviderContractViolation, match="capability changed"):
        registered.record(OracleRecordStream(), operation_id="OP", tool_id="probe")
