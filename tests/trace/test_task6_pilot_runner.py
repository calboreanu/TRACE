from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.pilot_runner import PilotRunnerRefusal, prepare_pilot_run


ROOT = Path(__file__).resolve().parents[2]


PREDICATES = [
    {
        "predicate_id": "TW_PRDS",
        "metric": "PRDS",
        "operator": "GTE",
        "threshold": 0.75,
        "on_trigger": "HALT",
        "window": {"kind": "EVENT_COUNT", "size": 20},
    },
    {
        "predicate_id": "TW_RATE_METRIC",
        "metric": "RATE",
        "operator": "GTE",
        "threshold": 0.5,
        "on_trigger": "ESCALATE",
        "window": {"kind": "EVENT_COUNT", "size": 20},
    },
]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tool_hash() -> str:
    schema = {
        "type": "object",
        "properties": {"msg": {"type": "string"}},
        "required": ["msg"],
    }
    payload = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _bundle() -> dict:
    return {
        "bundle_id": "task6-v2-pilot-test",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["echo"],
        "tool_hashes": {"echo": _tool_hash()},
        "constraints": {
            "authorized_side_effects": ["sandbox_echo_response"],
            "prds_policy": "seven_armed",
            "unexercised_predicates": ["TW_PRDS"],
        },
        "coa": {
            "default_coa_id": "A",
            "coas": [
                {
                    "coa_id": "A",
                    "steps": [
                        {"step_id": "s1", "tool_id": "echo", "params": {"msg": "hi"}}
                    ],
                }
            ],
        },
        "decision_tree": {
            "start": "exec",
            "nodes": [
                {"id": "exec", "kind": "EXECUTE_STEP", "default": "end"},
                {"id": "end", "kind": "END", "default": "end"},
            ],
        },
        "tripwire_predicates": copy.deepcopy(PREDICATES),
        "signature": {
            "alg": "ECDSA_P256_SHA256",
            "pubkey_id": "task6-test",
            "sig_b64": "",
        },
    }


@pytest.fixture
def valid_runner_config(tmp_path: Path) -> tuple[Path, dict]:
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_path = tmp_path / "governance-public.pem"
    save_public_key_pem(public_key, public_path)

    bundle = _bundle()
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(private_key, bytes.fromhex(bundle["bundle_hash"]))
    )
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    threshold_path = tmp_path / "thresholds.json"
    threshold_path.write_text(
        json.dumps(
            {
                "schema": "TRACE_V2_THRESHOLD_SET_V1",
                "threshold_set_id": "recalibrated-v2",
                "predicate_thresholds": {
                    entry["predicate_id"]: entry["threshold"] for entry in PREDICATES
                },
            }
        ),
        encoding="utf-8",
    )
    ref = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    config = {
        "schema": "TRACE_V2_PILOT_RUNNER_CONFIG_V1",
        "sut": {"root": str(ROOT), "ref": ref},
        "signed_bundle": {
            "path": str(bundle_path),
            "governance_public_key": str(public_path),
            "sha256": _sha256(bundle_path),
        },
        "prds_policy": "seven_armed",
        "arm_injection_marker_rate": False,
        "armed_predicate_ids": ["TW_RATE_METRIC"],
        "threshold_set": {
            "id": "recalibrated-v2",
            "path": str(threshold_path),
            "sha256": _sha256(threshold_path),
        },
    }
    config_path = tmp_path / "runner.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    return config_path, config


def _write_config(path: Path, config: dict) -> Path:
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def test_prepares_only_when_every_frozen_input_agrees(valid_runner_config):
    path, _config = valid_runner_config

    prepared = prepare_pilot_run(path)

    assert prepared.sut_root == ROOT
    assert prepared.prds_policy == "seven_armed"
    assert prepared.arm_injection_marker_rate is False
    assert prepared.armed_predicate_ids == ("TW_RATE_METRIC",)
    assert prepared.threshold_set_id == "recalibrated-v2"


def test_refuses_unset_sut_and_names_the_input(valid_runner_config):
    path, config = valid_runner_config
    del config["sut"]

    with pytest.raises(PilotRunnerRefusal, match=r"sut must be an object"):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_unset_prds_policy_and_names_the_input(valid_runner_config):
    path, config = valid_runner_config
    del config["prds_policy"]

    with pytest.raises(PilotRunnerRefusal, match=r"prds_policy is required"):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_absent_signed_bundle_and_names_the_input(valid_runner_config):
    path, config = valid_runner_config
    config["signed_bundle"]["path"] = str(path.parent / "missing-bundle.json")

    with pytest.raises(PilotRunnerRefusal, match=r"signed_bundle.path does not exist"):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_invalid_signed_bundle_and_names_the_input(valid_runner_config):
    path, config = valid_runner_config
    bundle_path = Path(config["signed_bundle"]["path"])
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["bundle_id"] = "mutated-after-signing"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    config["signed_bundle"]["sha256"] = _sha256(bundle_path)

    with pytest.raises(PilotRunnerRefusal, match=r"signed bundle invalid: bundle_hash mismatch"):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_armed_set_disagreement_and_names_the_input(valid_runner_config):
    path, config = valid_runner_config
    config["armed_predicate_ids"] = ["TW_PRDS"]

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"armed_predicate_ids disagree with signed bundle",
    ):
        prepare_pilot_run(_write_config(path, config))
