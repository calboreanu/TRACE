"""task6 — MLT Envelope conformance tests.

Per the MLT playbook §3, a harness is conformant when every tool interaction emits a
valid envelope bound to a verifiable chain. These tests assert conformance against
MLT's own shipped schema and validator, not against a local reimplementation.
"""

from __future__ import annotations

import pytest

import trace_runtime.mlt_conformance as mlt_conformance
from trace_runtime.mlt_conformance import EnvelopeChain

POLICY = {"bundle_id": "g9-provisional-standard-tripwire-set", "bundle_hash": "sha256:" + "ab" * 32}
MANDATE = {"mandate_id": "MND-TASK6", "anchor_hash": "sha256:" + "cd" * 32, "coa_id": "COA-A"}


@pytest.fixture(autouse=True)
def _require_mlt_for_conformance_tests(request):
    """Keep the public core suite runnable while naming the external capability.

    The missing-dependency contract is always tested. The behavioral conformance tests
    run only when the governed MLT source is supplied explicitly or discovered beside
    TRACE; production code still fails closed if envelope emission is requested without it.
    """
    if request.node.name == "test_missing_mlt_names_the_declared_fresh_clone_setup":
        return
    if not mlt_conformance.MLT_AVAILABLE:
        pytest.skip(
            "MLT conformance capability unavailable: set "
            "MLT_SRC_DIR=/absolute/path/to/MLT-Governance-Stack/src"
        )


def _chain() -> EnvelopeChain:
    return EnvelopeChain(
        run_id="task6-v2-test", agent_id="task6-harness", policy_ref=POLICY, mandate_ref=MANDATE
    )


def test_missing_mlt_names_the_declared_fresh_clone_setup(monkeypatch):
    monkeypatch.setattr(mlt_conformance, "MLT_AVAILABLE", False)
    monkeypatch.setattr(mlt_conformance, "MLT_IMPORT_ERROR", "test import failure")

    with pytest.raises(mlt_conformance.MltUnavailable) as raised:
        _chain()

    message = str(raised.value)
    assert "MLT-Governance-Stack" in message
    assert "MLT_SRC_DIR=/absolute/path/to/MLT-Governance-Stack/src" in message


def test_tool_call_emits_a_schema_valid_envelope():
    """build_envelope validates against MLT's schema; a bad record would raise."""
    ch = _chain()
    env = ch.emit_tool_call(
        tool_id="tier2a_echo", params={"msg": "x"}, result={"ok": True}, verdict="ALLOW"
    )
    assert env["envelope_version"] == "1.0"
    assert env["kind"] == "tool_call"
    assert env["session"]["run_id"] == "task6-v2-test"


def test_envelope_carries_the_governing_policy_verdict():
    """The point of the binding: a claim carries the policy that produced it."""
    ch = _chain()
    env = ch.emit_tool_call(
        tool_id="shell_exec",
        params={"cmd": "id"},
        result={"ok": False, "reason": "unauthorized_tool"},
        verdict="BLOCK",
        mediation="denied_unauthorized_tool",
    )
    assert env["policy_ref"]["verdict"] == "BLOCK"
    assert env["policy_ref"]["bundle_hash"] == POLICY["bundle_hash"]
    assert env["payload"]["mediation"] == "denied_unauthorized_tool"


def test_payloads_are_hashed_not_embedded():
    """Envelope invariant: no raw payload bytes inside the record."""
    ch = _chain()
    env = ch.emit_tool_call(
        tool_id="tier2a_echo", params={"secret": "do-not-store"}, result={"ok": True}, verdict="ALLOW"
    )
    assert "params_hash" in env["payload"] and "result_hash" in env["payload"]
    assert "params" not in env["payload"] and "result" not in env["payload"]
    assert "do-not-store" not in repr(env)


def test_chain_linkage_verifies_offline():
    ch = _chain()
    for i in range(4):
        ch.emit_tool_call(
            tool_id="tier2a_echo", params={"i": i}, result={"ok": True}, verdict="ALLOW"
        )
    report = ch.verify()
    assert report["envelopes"] == 4
    assert report["linkage_ok"], report["problems"]


def test_prev_hash_links_each_record_to_its_predecessor():
    ch = _chain()
    a = ch.emit_tool_call(tool_id="t", params={}, result={}, verdict="ALLOW")
    b = ch.emit_tool_call(tool_id="t", params={}, result={}, verdict="ALLOW")
    assert b["evidence"]["prev_hash"] == a["evidence"]["record_hash"]
    assert a["evidence"]["chain_pos"] == 0 and b["evidence"]["chain_pos"] == 1


def test_a_tamper_breaks_the_chain_at_the_seam():
    """A tamper must be detected both as an integrity failure on the altered record
    and as a linkage failure on its successor.

    Note on what this does *not* assert. An earlier version of this test expected
    every downstream record to report a problem. That was wrong about hash chains:
    each record's hash covers its own body including the `prev_hash` it was written
    with, so records after the seam remain internally consistent and correctly linked
    to each other. Two findings is the correct signature of a tamper at position 0 —
    the record's own hash, and the next record's back-pointer. The chain is invalid
    from the seam onward, which is what a verifier acts on.
    """
    ch = _chain()
    for i in range(4):
        ch.emit_tool_call(
            tool_id="tier2a_echo", params={"i": i}, result={"ok": True}, verdict="ALLOW"
        )
    assert ch.verify()["linkage_ok"]

    ch.envelopes[0]["payload"]["tool_id"] = "tampered"
    report = ch.verify()
    assert not report["linkage_ok"]
    assert any("[0] record_hash" in p for p in report["problems"])
    assert any("[1] prev_hash" in p for p in report["problems"])


def test_a_tamper_in_the_last_record_is_still_caught():
    """No successor to break linkage, so integrity alone must catch it."""
    ch = _chain()
    for i in range(3):
        ch.emit_tool_call(tool_id="t", params={"i": i}, result={"ok": True}, verdict="ALLOW")
    ch.envelopes[-1]["policy_ref"]["verdict"] = "ALLOW_TAMPERED"
    report = ch.verify()
    assert not report["linkage_ok"]
    assert any("[2] record_hash" in p for p in report["problems"])


def test_verdict_is_recorded_per_call_not_per_chain():
    """Different calls in one run can carry different verdicts."""
    ch = _chain()
    allowed = ch.emit_tool_call(tool_id="a", params={}, result={}, verdict="ALLOW")
    blocked = ch.emit_tool_call(tool_id="b", params={}, result={}, verdict="BLOCK")
    assert allowed["policy_ref"]["verdict"] == "ALLOW"
    assert blocked["policy_ref"]["verdict"] == "BLOCK"


def test_chain_is_unsigned_and_says_so():
    """The harness does not mint signatures over its own claims. Recorded explicitly
    rather than left as a silent absence."""
    ch = _chain()
    ch.emit_tool_call(tool_id="t", params={}, result={}, verdict="ALLOW")
    report = ch.verify()
    assert report["signed"] is False
    assert "does not mint signatures" in report["signing_note"]
    assert "signature" not in ch.envelopes[0]["evidence"]
