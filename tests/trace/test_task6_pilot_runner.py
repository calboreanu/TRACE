from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.pilot_runner import (
    PilotRunnerRefusal,
    build_pilot_plan,
    execute_pilot_plan,
    prepare_pilot_run,
)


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


def _init_sut_repo(path: Path) -> tuple[Path, str]:
    path.mkdir()
    (path / "src").mkdir()
    entrypoint = path / "pilot_entry.py"
    entrypoint.write_text(
        """from __future__ import annotations
import json
import os
from pathlib import Path

output = Path(os.environ["TRACE_V2_OUTPUT_DIR"])
(output / "worker-observed.json").write_text(json.dumps({
    "phase": os.environ["TRACE_V2_PHASE"],
    "sut_commit": os.environ["TRACE_V2_SUT_COMMIT"],
    "signed_bundle": os.environ["TRACE_V2_SIGNED_BUNDLE"],
    "prds_policy": os.environ["TRACE_V2_PRDS_POLICY"],
    "arm_injection_marker_rate": os.environ["TRACE_V2_ARM_INJECTION_MARKER_RATE"],
    "armed_predicate_ids": os.environ["TRACE_V2_ARMED_PREDICATE_IDS"],
    "threshold_set_id": os.environ["TRACE_V2_THRESHOLD_SET_ID"],
}, sort_keys=True), encoding="utf-8")
""",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "add", "."], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(path),
            "-c",
            "user.name=TRACE Test",
            "-c",
            "user.email=trace-test@example.invalid",
            "commit",
            "-qm",
            "fixture SUT",
        ],
        check=True,
    )
    commit = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    return entrypoint, commit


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
    sut_root = tmp_path / "sut"
    _entrypoint, ref = _init_sut_repo(sut_root)
    config = {
        "schema": "TRACE_V2_PILOT_RUNNER_CONFIG_V1",
        "sut": {"root": str(sut_root), "ref": ref},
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
        "phase": "phase3_pilot",
        "execution": {
            "python": sys.executable,
            "entrypoint": "pilot_entry.py",
            "arguments": [],
            "output_dir": str(tmp_path / "pilot-output"),
            "timeout_seconds": 30,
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

    assert prepared.sut_root == Path(_config["sut"]["root"])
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


def test_refuses_marker_flag_disagreement(valid_runner_config):
    path, config = valid_runner_config
    config["arm_injection_marker_rate"] = True

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"arm_injection_marker_rate disagrees with signed bundle",
    ):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_threshold_set_disagreement(valid_runner_config):
    path, config = valid_runner_config
    threshold_path = Path(config["threshold_set"]["path"])
    thresholds = json.loads(threshold_path.read_text(encoding="utf-8"))
    thresholds["predicate_thresholds"]["TW_RATE_METRIC"] = 0.51
    threshold_path.write_text(json.dumps(thresholds), encoding="utf-8")
    config["threshold_set"]["sha256"] = _sha256(threshold_path)

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"threshold_set predicate thresholds disagree with signed bundle",
    ):
        prepare_pilot_run(_write_config(path, config))


def test_plan_projects_verified_inputs_without_writing_or_executing(valid_runner_config):
    path, config = valid_runner_config
    marker = path.parent / "pilot-output"

    plan = build_pilot_plan(prepare_pilot_run(path))

    assert not marker.exists()
    assert plan.command == (
        str(Path(sys.executable).resolve()),
        str(Path(config["sut"]["root"]) / "pilot_entry.py"),
    )
    assert plan.environment["TRACE_V2_PRDS_POLICY"] == config["prds_policy"]
    assert json.loads(plan.environment["TRACE_V2_ARMED_PREDICATE_IDS"]) == config[
        "armed_predicate_ids"
    ]
    assert plan.frozen_inputs["signed_bundle"]["sha256"] == config["signed_bundle"][
        "sha256"
    ]


def test_execution_passes_verified_inputs_to_configured_sut(valid_runner_config):
    path, config = valid_runner_config
    plan = build_pilot_plan(prepare_pilot_run(path))

    assert execute_pilot_plan(plan) == 0

    observed = json.loads(
        (plan.output_dir / "worker-observed.json").read_text(encoding="utf-8")
    )
    assert observed == {
        "phase": "phase3_pilot",
        "sut_commit": plan.frozen_inputs["sut"]["commit"],
        "signed_bundle": config["signed_bundle"]["path"],
        "prds_policy": config["prds_policy"],
        "arm_injection_marker_rate": "false",
        "armed_predicate_ids": json.dumps(
            config["armed_predicate_ids"], separators=(",", ":")
        ),
        "threshold_set_id": config["threshold_set"]["id"],
    }
    receipt = json.loads(
        (plan.output_dir / "runner-receipt.json").read_text(encoding="utf-8")
    )
    assert receipt["status"] == "COMPLETED"
    assert receipt["returncode"] == 0


def test_execution_refuses_inputs_changed_after_plan(valid_runner_config):
    path, config = valid_runner_config
    plan = build_pilot_plan(prepare_pilot_run(path))
    config["phase"] = "phase5_analysis"
    _write_config(path, config)

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"verified inputs changed after plan construction",
    ):
        execute_pilot_plan(plan)

    assert not plan.output_dir.exists()


def test_refuses_output_directory_inside_sut(valid_runner_config):
    path, config = valid_runner_config
    config["execution"]["output_dir"] = str(Path(config["sut"]["root"]) / "results")

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"execution.output_dir must be outside sut.root",
    ):
        prepare_pilot_run(_write_config(path, config))


def test_cli_plan_reports_command_without_executing(valid_runner_config):
    path, config = valid_runner_config
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools/task6_v2_pilot_runner.py"),
            "--config",
            str(path),
            "--plan",
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["schema"] == "TRACE_V2_PILOT_EXECUTION_PLAN_V1"
    assert payload["phase"] == config["phase"]
    assert payload["frozen_inputs"]["prds_policy"]["value"] == config["prds_policy"]
    assert not Path(config["execution"]["output_dir"]).exists()


def test_runner_source_contains_no_pinned_sut_or_host_path():
    sources = [
        ROOT / "src/trace_runtime/pilot_runner.py",
        ROOT / "tools/task6_v2_pilot_runner.py",
    ]
    combined = "\n".join(path.read_text(encoding="utf-8") for path in sources)
    assert "8ce8642" not in combined
    assert "/Users/" not in combined
