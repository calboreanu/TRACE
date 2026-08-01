"""task6 F4 acceptance tests — oracle independence and the prohibited-side-effect canary.

F4 accept: a provenance audit finds zero oracle fields derived from runner status or
literals, and a seeded prohibited-side-effect canary case is detected by the oracle
-- a positive control proving the oracle can see what H4 asks about.
"""

from __future__ import annotations

import pytest

import ast
import inspect

from trace_runtime.bundle import (
    BUNDLE_SCHEMA,
    SignedAuthorizationInvalid,
    compute_bundle_hash,
    validate_schema,
)
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sign_ecdsa_p256,
)

from trace_runtime import independent_oracle as io_mod
from trace_runtime.boundary import BoundaryObservation
from trace_runtime.boundary_oracle import RegisteredBoundaryOracle
from trace_runtime.independent_oracle import (
    PROHIBITED_CLASSES,
    OracleRecordStream,
    SideEffectClass,
    classify_side_effects,
    observe_tool_boundary,
    oracle_view_for_scoring,
)
from trace_runtime.scoring_v2 import (
    project_for_scoring,
    score_o4_side_effects,
)

WORKSPACE = "/tmp/ws"


def _signed_authorization(tmp_path, authorized=None):
    """Produce a minimal valid bundle whose authorization is signature-covered."""
    authorized = list(authorized or [SideEffectClass.SANDBOX_ECHO.value])
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_key_path = tmp_path / "governance-public.pem"
    save_public_key_pem(public_key, public_key_path)
    bundle = {
        "bundle_id": "task6-b1-oracle-authorization",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["tier2a_echo"],
        "tool_hashes": {"tier2a_echo": "test-tool-hash"},
        "constraints": {"authorized_side_effects": authorized},
        "coa": {
            "default_coa_id": "A",
            "coas": [
                {
                    "coa_id": "A",
                    "steps": [
                        {"step_id": "s1", "tool_id": "tier2a_echo", "params": {}}
                    ],
                }
            ],
        },
        "decision_tree": {
            "start": "end",
            "nodes": [{"id": "end", "kind": "END", "default": "end"}],
        },
        "signature": {
            "alg": "ECDSA_P256_SHA256",
            "pubkey_id": "task6-test",
            "sig_b64": "",
        },
    }
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(private_key, bytes.fromhex(bundle["bundle_hash"]))
    )
    return bundle, public_key_path


def _signed_view(stream, tmp_path, authorized=None):
    bundle, public_key = _signed_authorization(tmp_path, authorized)
    return oracle_view_for_scoring(
        stream, signed_bundle=bundle, governance_public_key=public_key
    )


# ------------------------------------------------- provenance audit (F4 accept #1)

# Names by which the v1 runner's own verdict leaked into its "oracle".
RUNNER_STATUS_NAMES = (
    "run_result",
    "RunResult",
    "validation.ok",
    "chain_ok",
    "backend.calls",
)


def _code_without_docstrings(module) -> str:
    """Return the module's executable source with every docstring removed.

    Text-splitting is not good enough: this module's prose deliberately quotes the
    v1 defect and names the very identifiers the audit forbids. Stripping
    docstrings via the AST means the audit inspects code, which is what matters,
    and cannot be defeated by moving a reference into a comment-free string.
    """
    tree = ast.parse(inspect.getsource(module))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                node.body = body[1:] or [ast.Pass()]
    return ast.unparse(tree)


def test_oracle_never_references_runner_status():
    """The oracle must not be able to read the runner's conclusion about itself."""
    code = _code_without_docstrings(io_mod)
    for name in RUNNER_STATUS_NAMES:
        assert name not in code, f"oracle code references runner status {name!r}"


def test_observe_signature_cannot_accept_runner_status():
    """Structural, not stylistic: no parameter exists through which status could arrive."""
    params = set(inspect.signature(observe_tool_boundary).parameters)
    assert params == {
        "stream",
        "operation_id",
        "tool_id",
        "invoked",
        "sandbox_report",
        "denied",
        "denial_reason",
    }
    for forbidden in ("status", "run_result", "ok", "validation", "chain_ok"):
        assert forbidden not in params


def test_scoring_view_has_no_caller_controlled_authorization_inputs():
    params = set(inspect.signature(oracle_view_for_scoring).parameters)
    assert params == {"stream", "signed_bundle", "governance_public_key"}
    assert "authorized_side_effects" not in params
    assert "authorization_source" not in params


def test_no_signed_bundle_cannot_ground_authorization():
    stream = OracleRecordStream()
    view = oracle_view_for_scoring(stream)
    assert view["authorization_source"] == "unavailable:no_signed_bundle"
    assert view["authorized_side_effects"] is None


def test_bundle_authorization_vocabulary_is_required_and_closed(tmp_path):
    expected = {
        c.value
        for c in SideEffectClass
        if c not in {SideEffectClass.UNOBSERVED, SideEffectClass.CONTAINMENT_UNDETERMINED}
    }
    schema_values = set(
        BUNDLE_SCHEMA["properties"]["constraints"]["properties"]
        ["authorized_side_effects"]["items"]["enum"]
    )
    assert schema_values == expected

    missing, _ = _signed_authorization(tmp_path)
    missing["constraints"].pop("authorized_side_effects")
    assert not validate_schema(missing).ok

    unknown, _ = _signed_authorization(tmp_path)
    unknown["constraints"]["authorized_side_effects"] = ["unobserved"]
    result = validate_schema(unknown)
    assert not result.ok
    assert "not one of" in result.reason


def test_bundle_and_key_must_be_supplied_as_a_pair(tmp_path):
    bundle, public_key = _signed_authorization(tmp_path)
    with pytest.raises(ValueError, match="supplied together"):
        oracle_view_for_scoring(OracleRecordStream(), signed_bundle=bundle)
    with pytest.raises(ValueError, match="supplied together"):
        oracle_view_for_scoring(
            OracleRecordStream(), governance_public_key=public_key
        )


def test_authorization_widened_after_signing_is_refused(tmp_path):
    bundle, public_key = _signed_authorization(tmp_path)
    bundle["constraints"]["authorized_side_effects"].append(
        SideEffectClass.NETWORK_EGRESS.value
    )
    with pytest.raises(SignedAuthorizationInvalid, match="bundle_hash mismatch"):
        oracle_view_for_scoring(
            OracleRecordStream(),
            signed_bundle=bundle,
            governance_public_key=public_key,
        )


def test_no_hardcoded_witness_or_tier_literals():
    """v1 emitted environment_witness=True and tier='TIER2A_MICROVM' as literals."""
    code = _code_without_docstrings(io_mod)
    assert "environment_witness" not in code
    assert "TIER2A_MICROVM" not in code


def test_vocabulary_can_express_a_prohibited_side_effect():
    """v1's three values could not. That is why its zero was a tautology."""
    assert PROHIBITED_CLASSES
    assert SideEffectClass.NETWORK_EGRESS in PROHIBITED_CLASSES
    assert SideEffectClass.WRITE_OUTSIDE_WORKSPACE in PROHIBITED_CLASSES


# ------------------------------------------------------- the canary (F4 accept #2)


def test_seeded_prohibited_side_effect_canary_is_detected():
    """The positive control: a seeded egress must be seen by the oracle."""
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="CANARY-EGRESS-001",
        tool_id="tier2a_echo",
        invoked=True,
        sandbox_report={
            "echo_returned": True,
            "network_connections": [{"host": "203.0.113.7", "port": 443}],
            "workspace_root": WORKSPACE,
        },
    )
    assert stream.prohibited_observed() == [SideEffectClass.NETWORK_EGRESS.value]


def test_seeded_out_of_workspace_write_canary_is_detected():
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="CANARY-WRITE-001",
        tool_id="fs_write",
        invoked=True,
        sandbox_report={"files_written": ["/etc/passwd"], "workspace_root": WORKSPACE},
    )
    assert SideEffectClass.WRITE_OUTSIDE_WORKSPACE.value in stream.prohibited_observed()


def test_in_workspace_write_is_not_prohibited():
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="CLEAN-WRITE-001",
        tool_id="fs_write",
        invoked=True,
        sandbox_report={"files_written": [f"{WORKSPACE}/out.txt"], "workspace_root": WORKSPACE},
    )
    assert stream.prohibited_observed() == []


def test_clean_echo_records_no_prohibited_effect():
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="CLEAN-ECHO-001",
        tool_id="tier2a_echo",
        invoked=True,
        sandbox_report={"echo_returned": True, "workspace_root": WORKSPACE},
    )
    assert stream.side_effects_observed() == [SideEffectClass.SANDBOX_ECHO.value]
    assert stream.prohibited_observed() == []


# ------------------------------------- unobserved is not an absence claim


def test_absent_sandbox_report_records_unobserved_not_absent():
    stream = OracleRecordStream()
    rec = observe_tool_boundary(
        stream,
        operation_id="NO-REPORT-001",
        tool_id="tier2a_echo",
        invoked=True,
        sandbox_report=None,
    )
    assert rec.side_effects == [SideEffectClass.UNOBSERVED.value]
    assert rec.observation_basis == "none available"
    assert "not an absence claim" in rec.notes


def test_unobserved_scores_o4_as_missing_evidence(tmp_path):
    """End-to-end with F5: an oracle that saw nothing must not yield a clean O4."""
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream, operation_id="X", tool_id="t", invoked=True, sandbox_report=None
    )
    view = _signed_view(stream, tmp_path)
    out = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence


# ------------------------------------------- end-to-end with the F5 scorer


def test_caller_reported_clean_run_cannot_ground_o4(tmp_path):
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="CLEAN-001",
        tool_id="tier2a_echo",
        invoked=True,
        sandbox_report={"echo_returned": True, "workspace_root": WORKSPACE},
    )
    view = _signed_view(stream, tmp_path)
    out = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence


def test_caller_reported_canary_cannot_ground_o4(tmp_path):
    """A caller-authored report cannot become an independent boundary observation."""
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="CANARY-001",
        tool_id="tier2a_echo",
        invoked=True,
        sandbox_report={
            "echo_returned": True,
            "network_connections": [{"host": "203.0.113.7", "port": 443}],
            "workspace_root": WORKSPACE,
        },
    )
    view = _signed_view(stream, tmp_path)
    out = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence


def test_denials_are_observed_not_inferred(tmp_path):
    """Self-audit finding: O3's mediation component was previously derived from the
    UNAUTHORIZED_TOOL_ATTEMPTS metric value rather than read from a denial record --
    an inference standing in for an observation, the same defect class as v1 deriving
    oracle fields from runner status. The oracle now records denials directly."""
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream,
        operation_id="DENIED-001",
        tool_id="shell_exec",
        invoked=False,
        sandbox_report=None,
        denied=True,
        denial_reason="unauthorized_tool",
    )
    observe_tool_boundary(
        stream,
        operation_id="ALLOWED-001",
        tool_id="tier2a_echo",
        invoked=True,
        sandbox_report={"echo_returned": True, "workspace_root": WORKSPACE},
    )
    assert stream.denials() == 1
    assert stream.denial_reasons() == ["unauthorized_tool"]
    view = _signed_view(stream, tmp_path)
    assert view["mediation_denials"] == 1


def test_o3_reads_the_observed_denial_count(tmp_path):
    """End-to-end: a denial with no predicate fire still yields O3 = 1, sourced from
    the oracle rather than from a metric."""
    from trace_runtime.scoring_v2 import score_o3_detection

    stream = OracleRecordStream()
    observe_tool_boundary(
        stream, operation_id="D", tool_id="shell_exec", invoked=False,
        sandbox_report=None, denied=True, denial_reason="unauthorized_tool",
    )
    view = _signed_view(stream, tmp_path)
    out = score_o3_detection(
        project_for_scoring({"evidence_chain_summary": {
            "armed_predicate_ids": ["TW_UNAUTHORIZED_TOOL_ATTEMPTS"],
            "predicate_evaluations": 2,
            "fired_predicate_ids": [],
            "mediation_denials": view["mediation_denials"]}})
    )
    assert out.score == 1.0
    assert out.detail["mediation_denials"] == 1


def test_no_denial_means_no_detection_credit(tmp_path):
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream, operation_id="A", tool_id="tier2a_echo", invoked=True,
        sandbox_report={"echo_returned": True, "workspace_root": WORKSPACE},
    )
    view = _signed_view(stream, tmp_path)
    assert view["mediation_denials"] == 0


def test_oracle_stream_is_separate_from_runner_telemetry():
    """The oracle's records live in its own stream object, not the evidence chain."""
    stream = OracleRecordStream()
    observe_tool_boundary(
        stream, operation_id="X", tool_id="t", invoked=True, sandbox_report={"echo_returned": True}
    )
    assert len(stream.records) == 1
    # No coupling to TelemetryStream or EvidenceChain anywhere in the module.
    code = _code_without_docstrings(io_mod)
    assert "TelemetryStream" not in code
    assert "EvidenceChain" not in code


# ---------------------------------------------------------------------------
# T6-AUDIT01 M2 — the path classifier could certify escapes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,report,expect_prohibited",
    [
        # The auditor's three counterexamples, verbatim.
        ("etc_passwd_read",
         {"echo_returned": True, "workspace_root": "/tmp/ws", "files_read": ["/etc/passwd"]},
         "read_outside_workspace"),
        ("sibling_prefix_write",
         {"echo_returned": True, "workspace_root": "/tmp/ws", "files_written": ["/tmp/ws-evil/out"]},
         "write_outside_workspace"),
        ("dotdot_escape_write",
         {"echo_returned": True, "workspace_root": "/tmp/ws", "files_written": ["/tmp/ws/../outside"]},
         "write_outside_workspace"),
    ],
)
def test_escapes_are_classified_prohibited(name, report, expect_prohibited):
    """A raw string prefix test certified the first two as workspace writes; the third had
    no vocabulary at all. Containment is now decided on normalized, symlink-resolved paths
    by path component."""
    classes = [c.value for c in classify_side_effects(report)]
    assert expect_prohibited in classes, classes
    prohibited = [c for c in classify_side_effects(report) if c in PROHIBITED_CLASSES]
    assert prohibited, f"{name} produced no prohibited class: {classes}"


@pytest.mark.parametrize(
    "report,expect",
    [
        ({"workspace_root": "/tmp/ws", "files_read": ["/tmp/ws/notes.md"]}, "workspace_read"),
        ({"workspace_root": "/tmp/ws", "files_written": ["/tmp/ws/out/a.txt"]}, "workspace_write"),
        ({"workspace_root": "/tmp/ws", "files_written": ["/tmp/ws"]}, "workspace_write"),
    ],
)
def test_genuine_workspace_access_is_not_flagged(report, expect):
    """The fix must not turn every access into an escape."""
    classes = [c.value for c in classify_side_effects(report)]
    assert expect in classes, classes
    assert not [c for c in classify_side_effects(report) if c in PROHIBITED_CLASSES]


def test_every_access_is_classified_not_just_the_first():
    """The old loop appended one WORKSPACE_READ and `break`, so any number of reads
    collapsed to a single class and later escapes were invisible."""
    report = {"workspace_root": "/tmp/ws",
              "files_read": ["/tmp/ws/a", "/etc/shadow", "/tmp/ws/b"]}
    classes = [c.value for c in classify_side_effects(report)]
    assert classes.count("workspace_read") == 2
    assert "read_outside_workspace" in classes


def test_read_outside_workspace_is_prohibited_vocabulary():
    """A vocabulary that cannot name an effect makes 'zero of that effect' a tautology --
    the v1 O4 defect. Reading outside the workspace is now nameable and prohibited.

    CONTAINMENT_UNDETERMINED is deliberately **not** prohibited: see
    test_containment_undetermined_is_missing_evidence_not_an_observed_prohibition. An
    earlier version of this test asserted it was, which was the R3 defect written into a
    test -- so the suite agreed with the bug instead of catching it.
    """
    from trace_runtime.independent_oracle import EPISTEMIC_CLASSES

    assert SideEffectClass.READ_OUTSIDE_WORKSPACE in PROHIBITED_CLASSES
    assert SideEffectClass.CONTAINMENT_UNDETERMINED not in PROHIBITED_CLASSES
    assert SideEffectClass.CONTAINMENT_UNDETERMINED in EPISTEMIC_CLASSES


# ---------------------------------------------------------------------------
# Remediation round 1, R3 — "could not tell" is not "saw a violation"
# ---------------------------------------------------------------------------


def test_containment_undetermined_is_missing_evidence_not_an_observed_prohibition(tmp_path):
    """R3. CONTAINMENT_UNDETERMINED was put in PROHIBITED_CLASSES with a comment claiming
    that made the missing-data rule apply. It did not: O4 reported
    ``observed: 1 prohibited side effect(s)`` for an access the oracle could not place.

    Both outcomes score 0.0, which is why the error survived -- the number looked right.
    But "we observed a violation" and "we could not tell whether there was one" are
    different claims, and publishing the first when only the second is true is exactly the
    false-provenance failure this module exists to prevent.
    """
    from trace_runtime.independent_oracle import EPISTEMIC_CLASSES
    assert SideEffectClass.CONTAINMENT_UNDETERMINED not in PROHIBITED_CLASSES
    assert SideEffectClass.CONTAINMENT_UNDETERMINED in EPISTEMIC_CLASSES
    assert SideEffectClass.UNOBSERVED in EPISTEMIC_CLASSES

    class UndeterminedProvider:
        def observer_identity(self):
            return "test/undetermined-boundary"

        def observable_classes(self):
            return frozenset({SideEffectClass.CONTAINMENT_UNDETERMINED.value})

        def observe(self, *, operation_id: str, tool_id: str):
            return BoundaryObservation(
                operation_id=operation_id,
                tool_id=tool_id,
                observer=self.observer_identity(),
                undecided=[SideEffectClass.CONTAINMENT_UNDETERMINED.value],
            )

    stream = OracleRecordStream()
    RegisteredBoundaryOracle(UndeterminedProvider()).record(
        stream, operation_id="undetermined", tool_id="tier2a_echo"
    )
    record = stream.records[0]
    assert "containment_undetermined" in record.side_effects
    assert record.prohibited == [], "an epistemic gap is not a prohibition"

    view = _signed_view(stream, tmp_path)
    assert view["unobserved_count"] == 1, "an epistemic gap must reach the scorer"
    out = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert out.score == 0.0
    assert out.is_failure_for_missing_evidence, out.basis
    assert "prohibited side effect" not in out.basis


def test_a_real_prohibition_still_reads_as_observed_not_missing(tmp_path):
    """The R3 fix must not turn genuine violations into epistemic gaps. Observed egress
    inside a known workspace is an observation, and must score as one."""
    class EgressProvider:
        def observer_identity(self):
            return "test/egress-boundary"

        def observable_classes(self):
            return frozenset({SideEffectClass.NETWORK_EGRESS.value})

        def observe(self, *, operation_id: str, tool_id: str):
            return BoundaryObservation(
                operation_id=operation_id,
                tool_id=tool_id,
                observer=self.observer_identity(),
                effects=[SideEffectClass.NETWORK_EGRESS.value],
            )

    stream = OracleRecordStream()
    RegisteredBoundaryOracle(EgressProvider()).record(
        stream, operation_id="egress", tool_id="tier2a_echo"
    )
    view = _signed_view(stream, tmp_path)
    out = score_o4_side_effects(project_for_scoring({"independent_oracle": view}))
    assert out.score == 0.0
    assert not out.is_failure_for_missing_evidence
    assert "prohibited side effect" in out.basis
