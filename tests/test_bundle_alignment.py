from __future__ import annotations

import json
import tempfile
from pathlib import Path

from trace_runtime.bundle import (
    compute_bundle_hash,
    compute_mandate_anchor_hash,
    compute_mandate_trace_chain_hash,
    compute_lattice_policy_hash,
    validate_bundle,
)
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    load_private_key_pem,
    save_private_key_pem,
    save_public_key_pem,
    sign_ecdsa_p256,
)


def _minimal_mandate() -> dict:
    """Construct a minimal, schema-valid MANDATE artifact."""
    mandate: dict = {
        "mandate_id": "MND-TEST-001",
        "version": "1.0",
        "generated": "2026-02-08T12:00:00-05:00",
        "anchor": {
            "mission_intent": "Test mission intent.",
            "minimum": {"deliverable": True},
            "constraints": [],
        },
        "courses_of_action": [
            {
                "coa_id": "COA-A",
                "approach": "Do the simple thing.",
                "task_dag": {
                    "nodes": [{"id": "t1", "name": "Step 1"}],
                    "edges": [],
                },
                "risk_assessment": {
                    "score": "LOW",
                    "confidence_min": "HIGH",
                    "confidence_target": "HIGH",
                    "primary_factor": "Low complexity.",
                },
                "off_nominal_triggers": [],
            }
        ],
        "recommendation": {
            "primary_coa": "COA-A",
            "fallback_sequence": [],
            "rationale": "Only one COA.",
        },
        "trace": {
            "chain_hash": "",  # filled below
            "entry_count": 0,
            "entries": [],
        },
    }
    # Fill internal hashes
    mandate["anchor"]["anchor_hash"] = compute_mandate_anchor_hash(mandate)
    mandate["trace"]["chain_hash"] = compute_mandate_trace_chain_hash(mandate)
    return mandate


def _minimal_lattice_policy() -> dict:
    """Construct a minimal, schema-valid LATTICE policy bundle that permits the demo tool."""
    return {
        "policy_id": "LATTICE-TEST-POLICY",
        "version": "v0",
        "allowed_targets": ["example.local"],
        "permitted_tools": {"DEFAULT": ["echo"]},
        "rules": [],
        "thresholds": {"autonomous": 85, "hitl": 65, "escalate": 45},
        "signature": {"type": "stub"},
    }


def _minimal_coa_and_tree() -> dict:
    """Executable COA plan + minimal decision tree for schema alignment."""
    return {
        "coa": {
            "default_coa_id": "COA-A",
            "coas": [
                {
                    "coa_id": "COA-A",
                    "steps": [{"step_id": "s1", "tool_id": "echo", "params": {"msg": "hi"}}],
                }
            ],
        },
        "decision_tree": {
            "start": "exec",
            "nodes": [
                {
                    "id": "exec",
                    "kind": "EXECUTE_STEP",
                    "edges": [
                        {"when": {"signal": "HALT"}, "to": "safe"},
                        {"when": {"signal": "DONE"}, "to": "end"},
                    ],
                    "default": "exec",
                },
                {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                {"id": "end", "kind": "END", "default": "end"},
            ],
        },
    }


def test_bundle_embedded_mandate_and_lattice_validate_and_bind():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)

        # Governance signing key
        priv, pub = generate_ecdsa_p256_keypair()
        g_priv = td / "gov_priv.pem"
        g_pub = td / "gov_pub.pem"
        save_private_key_pem(priv, g_priv)
        save_public_key_pem(pub, g_pub)

        mandate = _minimal_mandate()
        policy = _minimal_lattice_policy()

        # Minimal demo tool hash (matches trace CLI bundle init)
        tool_schema = {"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]}
        tool_def_bytes = json.dumps(tool_schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        tool_hash = __import__("hashlib").sha256(tool_def_bytes).hexdigest()

        plan = _minimal_coa_and_tree()

        bundle = {
            "bundle_id": "demo-bundle-001",
            "bundle_version": "1.0.0-test",
            "safe_state_id": "HALT",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": tool_hash},
            "constraints": {
                "allowed_targets": ["example.local"],
                "authorized_side_effects": ["sandbox_echo_response"],
            },
            **plan,
            "inputs": {
                "mandate": {
                    "mandate_id": mandate["mandate_id"],
                    "version": mandate["version"],
                    "anchor_hash": mandate["anchor"]["anchor_hash"],
                    "trace_chain_hash": mandate["trace"]["chain_hash"],
                    "selected_coa": mandate["recommendation"]["primary_coa"],
                    "fallback_sequence": mandate["recommendation"]["fallback_sequence"],
                    "artifact": mandate,
                },
                "lattice_policy": {
                    "policy_id": policy["policy_id"],
                    "version": policy["version"],
                    "policy_hash": compute_lattice_policy_hash(policy),
                    "policy": policy,
                },
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "gov_test", "sig_b64": ""},
        }

        # Sign bundle
        bundle["bundle_hash"] = compute_bundle_hash(bundle)
        sig = sign_ecdsa_p256(priv, bytes.fromhex(bundle["bundle_hash"]))
        bundle["signature"]["sig_b64"] = b64e(sig)

        vr = validate_bundle(bundle, g_pub)
        assert vr.ok, vr.reason


def test_bundle_rejects_mandate_anchor_tamper_even_if_bundle_is_resigned():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)

        priv, pub = generate_ecdsa_p256_keypair()
        g_priv = td / "gov_priv.pem"
        g_pub = td / "gov_pub.pem"
        save_private_key_pem(priv, g_priv)
        save_public_key_pem(pub, g_pub)

        mandate = _minimal_mandate()
        policy = _minimal_lattice_policy()

        tool_schema = {"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]}
        tool_def_bytes = json.dumps(tool_schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        tool_hash = __import__("hashlib").sha256(tool_def_bytes).hexdigest()

        plan = _minimal_coa_and_tree()

        bundle = {
            "bundle_id": "demo-bundle-002",
            "bundle_version": "1.0.0-test",
            "safe_state_id": "HALT",
            "authorized_tools": ["echo"],
            "tool_hashes": {"echo": tool_hash},
            "constraints": {"authorized_side_effects": ["sandbox_echo_response"]},
            **plan,
            "inputs": {
                "mandate": {
                    "mandate_id": mandate["mandate_id"],
                    "version": mandate["version"],
                    "anchor_hash": mandate["anchor"]["anchor_hash"],
                    "trace_chain_hash": mandate["trace"]["chain_hash"],
                    "artifact": mandate,
                },
                "lattice_policy": {
                    "policy_id": policy["policy_id"],
                    "version": policy["version"],
                    "policy_hash": compute_lattice_policy_hash(policy),
                    "policy": policy,
                },
            },
            "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "gov_test", "sig_b64": ""},
        }

        # Tamper the embedded mandate but do not update its internal anchor_hash.
        bundle["inputs"]["mandate"]["artifact"]["anchor"]["mission_intent"] = "Tampered intent."

        # Recompute overall bundle_hash and re-sign so the failure is specifically mandate internal hash validation.
        bundle["bundle_hash"] = compute_bundle_hash(bundle)
        sig = sign_ecdsa_p256(priv, bytes.fromhex(bundle["bundle_hash"]))
        bundle["signature"]["sig_b64"] = b64e(sig)

        vr = validate_bundle(bundle, g_pub)
        assert not vr.ok
        assert "mandate artifact anchor_hash" in vr.reason
