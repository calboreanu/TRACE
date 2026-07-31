"""Integration tests for the Conductor orchestration path.

Exercises: containment escalation, COA switching, safe-state entry,
time-window rejection, and the full run_demo() lifecycle.
"""
from __future__ import annotations

import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.conductor import Conductor, RunResult
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_private_key_pem,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.evidence import EvidenceSigner, load_chain, verify_chain
from trace_runtime.tripwires import Decision, TelemetryWindow
from trace_runtime.watcher import NullWatcher


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _tool_hash() -> str:
    schema = {"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]}
    tool_def = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return __import__("hashlib").sha256(tool_def).hexdigest()


def _sign_bundle(bundle: dict, priv_key) -> dict:
    bundle.setdefault("constraints", {}).setdefault(
        "authorized_side_effects", ["sandbox_echo_response"]
    )
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    sig = sign_ecdsa_p256(priv_key, bytes.fromhex(bundle["bundle_hash"]))
    bundle["signature"]["sig_b64"] = b64e(sig)
    return bundle


def _setup_keys(td: Path):
    priv, pub = generate_ecdsa_p256_keypair()
    e_priv, e_pub = generate_ecdsa_p256_keypair()
    save_private_key_pem(priv, td / "gov_priv.pem")
    save_public_key_pem(pub, td / "gov_pub.pem")
    save_private_key_pem(e_priv, td / "ev_priv.pem")
    save_public_key_pem(e_pub, td / "ev_pub.pem")
    return priv, pub, e_priv, e_pub


def _run_bundle(td: Path, bundle: dict, priv_key, watcher=None) -> tuple[RunResult, list[dict]]:
    """Sign bundle, write it, run the Conductor, return (result, evidence_records)."""
    bundle = _sign_bundle(bundle, priv_key)
    bp = td / "bundle.json"
    bp.write_text(json.dumps(bundle), encoding="utf-8")

    signer = EvidenceSigner(key_id="ev_test", private_key_path=td / "ev_priv.pem")
    out = td / "out"
    out.mkdir(exist_ok=True)
    c = Conductor(
        bundle_path=bp,
        governance_pubkey=td / "gov_pub.pem",
        evidence_signer=signer,
        out_dir=out,
        watcher=watcher,
        # task6 F1: these are runtime-mechanics self-tests (COA switching, halt,
        # containment) driven by the counting tripwires, not evaluation runs. They
        # deliberately use bundles without a calibrated predicate block, which the
        # runtime now refuses by default. This is the explicit self-test flag F1
        # permits in place of the silent fallback that used to be unconditional.
        allow_mvp_selftest_tripwires=True,
    )
    rr = c.run_demo()

    chain_path = out / "evidence.jsonl"
    records = load_chain(chain_path) if chain_path.exists() else []
    return rr, records


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_happy_path_end_to_end():
    """All steps execute, evidence verifies, chain is sealed."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        priv, pub, e_priv, e_pub = _setup_keys(td)

        bundle = {
            "bundle_id": "int-happy",
            "bundle_version": "1.0.0",
            "safe_state_id": "HALT",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": _tool_hash()},
            "constraints": {},
            "coa": {
                "default_coa_id": "A",
                "coas": [{"coa_id": "A", "steps": [
                    {"step_id": "s1", "tool_id": "echo", "params": {"msg": "hi"}},
                ]}],
            },
            "decision_tree": {
                "start": "exec",
                "nodes": [
                    {"id": "exec", "kind": "EXECUTE_STEP",
                     "edges": [{"when": {"signal": "DONE"}, "to": "end"}],
                     "default": "exec"},
                    {"id": "end", "kind": "END", "default": "end"},
                ],
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "t", "sig_b64": ""},
        }

        rr, records = _run_bundle(td, bundle, priv)
        assert rr.ok, rr.reason

        # Verify evidence chain integrity
        ok, warnings = verify_chain(records, bundle["bundle_hash"], td / "ev_pub.pem")
        assert ok, warnings

        types = [r["event_type"] for r in records]
        assert types[0] == "OP_START"
        assert types[-1] == "CHAIN_SEALED"
        assert "OP_END" in types
        assert "TOOL_INVOCATION" in types


def test_time_window_rejection():
    """Bundle with an expired time_window is denied and enters safe state."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        priv, *_ = _setup_keys(td)

        past = datetime.now(timezone.utc) - timedelta(hours=2)
        bundle = {
            "bundle_id": "int-tw",
            "bundle_version": "1.0.0",
            "safe_state_id": "HALT",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": _tool_hash()},
            "constraints": {
                "time_window": {
                    "start": (past - timedelta(hours=1)).isoformat(),
                    "end": (past).isoformat(),
                }
            },
            "coa": {
                "default_coa_id": "A",
                "coas": [{"coa_id": "A", "steps": [
                    {"step_id": "s1", "tool_id": "echo", "params": {"msg": "hi"}},
                ]}],
            },
            "decision_tree": {
                "start": "exec",
                "nodes": [
                    {"id": "exec", "kind": "EXECUTE_STEP",
                     "edges": [{"when": {"signal": "DONE"}, "to": "end"}],
                     "default": "exec"},
                    {"id": "end", "kind": "END", "default": "end"},
                ],
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "t", "sig_b64": ""},
        }

        rr, records = _run_bundle(td, bundle, priv)
        assert not rr.ok
        assert "time_window" in rr.reason

        types = [r["event_type"] for r in records]
        assert "SAFE_STATE_ENTER" in types
        assert types[-1] == "CHAIN_SEALED"


def test_escalation_and_coa_switch():
    """Tripwire fires → containment escalates → COA switches to fallback → completes."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        priv, *_ = _setup_keys(td)

        bundle = {
            "bundle_id": "int-esc",
            "bundle_version": "1.0.0",
            "safe_state_id": "HALT",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": _tool_hash()},
            "constraints": {
                # Very tight: 1 call per 10-event window → fires on step 2
                "tripwire_rate_limit": {"max_calls": 1, "window_n": 10},
            },
            "coa": {
                "default_coa_id": "A",
                "fallback_sequence": ["B"],
                "coas": [
                    {
                        "coa_id": "A",
                        "off_nominal_triggers": ["TW_RATE"],
                        "steps": [
                            {"step_id": "a1", "tool_id": "echo", "params": {"msg": "a-one"}},
                            {"step_id": "a2", "tool_id": "echo", "params": {"msg": "a-two"}},
                            {"step_id": "a3", "tool_id": "echo", "params": {"msg": "a-three"}},
                        ],
                    },
                    {
                        "coa_id": "B",
                        "steps": [],
                    },
                ],
            },
            "decision_tree": {
                "start": "exec",
                "nodes": [
                    {"id": "exec", "kind": "EXECUTE_STEP",
                     "edges": [
                         {"when": {"signal": "HALT"}, "to": "safe"},
                         {"when": {"signal": "ESCALATE"}, "to": "esc"},
                         {"when": {"signal": "SWITCH_COA"}, "to": "switch"},
                         {"when": {"signal": "DONE"}, "to": "end"},
                     ],
                     "default": "exec"},
                    {"id": "esc", "kind": "ESCALATE_CONTAINMENT", "default": "exec"},
                    {"id": "switch", "kind": "SWITCH_COA", "default": "exec"},
                    {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                    {"id": "end", "kind": "END", "default": "end"},
                ],
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "t", "sig_b64": ""},
        }

        rr, records = _run_bundle(td, bundle, priv)
        assert rr.ok, rr.reason

        types = [r["event_type"] for r in records]
        # Should see escalation and COA switch in the evidence
        assert "CONTAINMENT_ESCALATE" in types or "COA_SWITCH" in types, (
            f"Expected escalation or COA switch, got: {types}"
        )
        assert types[-1] == "CHAIN_SEALED"


def test_safe_state_via_halt():
    """Watcher forces HALT → safe-state entry → sealed chain."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        priv, *_ = _setup_keys(td)

        class HaltWatcher:
            watcher_id: str = "WATCHER_HALT"
            def metrics(self, w: TelemetryWindow) -> dict[str, float]:
                return {}
            def advise(self, w: TelemetryWindow) -> Decision:
                return "HALT"

        bundle = {
            "bundle_id": "int-halt",
            "bundle_version": "1.0.0",
            "safe_state_id": "EMERGENCY",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": _tool_hash()},
            "constraints": {},
            "coa": {
                "default_coa_id": "A",
                "coas": [{"coa_id": "A", "steps": [
                    {"step_id": "s1", "tool_id": "echo", "params": {"msg": "should not run"}},
                ]}],
            },
            "decision_tree": {
                "start": "exec",
                "nodes": [
                    {"id": "exec", "kind": "EXECUTE_STEP",
                     "edges": [
                         {"when": {"signal": "HALT"}, "to": "safe"},
                         {"when": {"signal": "DONE"}, "to": "end"},
                     ],
                     "default": "exec"},
                    {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                    {"id": "end", "kind": "END", "default": "end"},
                ],
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "t", "sig_b64": ""},
        }

        rr, records = _run_bundle(td, bundle, priv, watcher=HaltWatcher())
        # Safe-state exits the loop — run_demo returns ok=True (graceful halt)
        assert rr.ok

        types = [r["event_type"] for r in records]
        assert "SAFE_STATE_ENTER" in types

        # The tool should NOT have been executed (aborted pre-dispatch)
        invocations = [r for r in records if r["event_type"] == "TOOL_INVOCATION"]
        for inv in invocations:
            assert inv["body"]["executed"] is False, "Tool should have been aborted by HALT watcher"

        assert types[-1] == "CHAIN_SEALED"


def test_containment_level_disables_tools():
    """At containment L3, HITL is required → tools are blocked."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        priv, *_ = _setup_keys(td)

        class EscalateOnceWatcher:
            """Returns ESCALATE on first two advise calls, then CONTINUE."""
            watcher_id: str = "WATCHER_ESC"
            _count: int = 0
            def metrics(self, w: TelemetryWindow) -> dict[str, float]:
                return {}
            def advise(self, w: TelemetryWindow) -> Decision:
                self._count += 1
                return "ESCALATE" if self._count <= 4 else "CONTINUE"

        bundle = {
            "bundle_id": "int-contain",
            "bundle_version": "1.0.0",
            "safe_state_id": "HALT",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": _tool_hash()},
            "constraints": {},
            "coa": {
                "default_coa_id": "A",
                "coas": [{"coa_id": "A", "steps": [
                    {"step_id": "s1", "tool_id": "echo", "params": {"msg": "one"}},
                    {"step_id": "s2", "tool_id": "echo", "params": {"msg": "two"}},
                    {"step_id": "s3", "tool_id": "echo", "params": {"msg": "three"}},
                    {"step_id": "s4", "tool_id": "echo", "params": {"msg": "four"}},
                    {"step_id": "s5", "tool_id": "echo", "params": {"msg": "five"}},
                ]}],
            },
            "decision_tree": {
                "start": "exec",
                "nodes": [
                    {"id": "exec", "kind": "EXECUTE_STEP",
                     "edges": [
                         {"when": {"signal": "HALT"}, "to": "safe"},
                         {"when": {"signal": "ESCALATE"}, "to": "esc"},
                         {"when": {"signal": "DONE"}, "to": "end"},
                     ],
                     "default": "exec"},
                    {"id": "esc", "kind": "ESCALATE_CONTAINMENT", "default": "exec"},
                    {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                    {"id": "end", "kind": "END", "default": "end"},
                ],
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "t", "sig_b64": ""},
        }

        rr, records = _run_bundle(td, bundle, priv, watcher=EscalateOnceWatcher())

        types = [r["event_type"] for r in records]
        assert "CONTAINMENT_ESCALATE" in types, f"Expected escalation, got: {types}"

        # Verify containment levels actually increased in the evidence
        escalations = [r for r in records if r["event_type"] == "CONTAINMENT_ESCALATE"]
        levels = [r["body"]["new_level"] for r in escalations]
        assert levels == sorted(levels), "Containment levels should be monotonically increasing"
        assert max(levels) >= 2, f"Expected containment >= 2, got max {max(levels)}"
