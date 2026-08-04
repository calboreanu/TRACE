from __future__ import annotations

import copy
import hashlib
import json
import socketserver
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from trace_runtime import host_readiness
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
from trace_runtime.host_readiness import run_mlx_preflight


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


def _init_sut_repo(path: Path) -> tuple[Path, str, str]:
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
    "sut_pinned_tag": os.environ["TRACE_V2_SUT_PINNED_TAG"],
    "signed_bundle": os.environ["TRACE_V2_SIGNED_BUNDLE"],
    "prds_policy": os.environ["TRACE_V2_PRDS_POLICY"],
    "arm_injection_marker_rate": os.environ["TRACE_V2_ARM_INJECTION_MARKER_RATE"],
    "armed_predicate_ids": os.environ["TRACE_V2_ARMED_PREDICATE_IDS"],
    "threshold_set_id": os.environ["TRACE_V2_THRESHOLD_SET_ID"],
    "model_socket": os.environ["TRACE_V2_MODEL_SOCKET"],
    "execution_model_id": os.environ["TRACE_V2_EXECUTION_MODEL_ID"],
    "watcher_model_id": os.environ["TRACE_V2_WATCHER_MODEL_ID"],
    "ambient_value": os.environ.get("TRACE_UNDECLARED_AMBIENT"),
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
    pinned_tag = "v2-pilot-test"
    subprocess.run(
        ["git", "-C", str(path), "tag", pinned_tag, commit],
        check=True,
    )
    return entrypoint, commit, pinned_tag


def _model_spec(model_dir: Path, *, role: str) -> dict:
    records = []
    aggregate = hashlib.sha256()
    total_bytes = 0
    for path in sorted(item for item in model_dir.rglob("*") if item.is_file()):
        relative = path.relative_to(model_dir).as_posix()
        digest = _sha256(path)
        size = path.stat().st_size
        records.append({"path": relative, "sha256": digest, "bytes": size})
        aggregate.update(relative.encode("utf-8"))
        aggregate.update(b"\0")
        aggregate.update(digest.encode("ascii"))
        aggregate.update(b"\0")
        aggregate.update(str(size).encode("ascii"))
        aggregate.update(b"\0")
        total_bytes += size
    return {
        "role": role,
        "family": "fixture",
        "path": "/stale/deposit/path",
        "file_count": len(records),
        "files": records,
        "total_bytes": total_bytes,
        "artifact_sha256": aggregate.hexdigest(),
    }


class _HealthHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        while True:
            line = self.rfile.readline()
            if not line or line in {b"\r\n", b"\n"}:
                break
        body = json.dumps(self.server.health_payload).encode("utf-8")  # type: ignore[attr-defined]
        self.wfile.write(
            b"HTTP/1.1 200 OK\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Content-Type: application/json\r\nConnection: close\r\n\r\n"
            + body
        )


class _HealthServer(socketserver.UnixStreamServer):
    health_payload: dict


@pytest.fixture
def valid_runner_config(tmp_path: Path):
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
    _entrypoint, ref, pinned_tag = _init_sut_repo(sut_root)

    model_root = tmp_path / "models"
    execution_model_id = "qwen3-32b-mlx"
    watcher_model_id = "mistral-7b-instruct-mlx"
    for model_id in (execution_model_id, watcher_model_id):
        model_dir = model_root / model_id
        model_dir.mkdir(parents=True)
        (model_dir / "config.json").write_text(
            json.dumps({"model_id": model_id}), encoding="utf-8"
        )
        (model_dir / "weights.safetensors").write_bytes(model_id.encode("utf-8"))
    pins_path = tmp_path / "MODEL_PINS.json"
    pins_path.write_text(
        json.dumps(
            {
                "schema_version": "TRACE_REAL_LLM_MODEL_PIN_v1",
                "models": {
                    execution_model_id: _model_spec(
                        model_root / execution_model_id,
                        role="execution_agent",
                    ),
                    watcher_model_id: _model_spec(
                        model_root / watcher_model_id,
                        role="watcher",
                    ),
                },
            }
        ),
        encoding="utf-8",
    )
    server_source = tmp_path / "trace_mlx_agent_server.py"
    server_source.write_text("# pinned fixture server\n", encoding="utf-8")
    fake_python = tmp_path / "mlx-python"
    fake_python.write_text(
        "#!/bin/sh\nprintf '%s\\n' '{\"mlx_lm_version\":\"0.30.6\"}'\n",
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    socket_path = Path("/tmp") / (
        "trace-runner-test-"
        + hashlib.sha256(str(tmp_path).encode("utf-8")).hexdigest()[:12]
        + ".sock"
    )
    socket_path.unlink(missing_ok=True)
    health_server = _HealthServer(str(socket_path), _HealthHandler)
    health_server.health_payload = {
        "status": "ok",
        "transport": "unix_socket",
        "models": {
            execution_model_id: {
                "family": "qwen3",
                "role": "execution_agent",
                "path": str(model_root / execution_model_id),
            },
            watcher_model_id: {
                "family": "mistral",
                "role": "watcher",
                "path": str(model_root / watcher_model_id),
            },
        },
    }
    health_thread = threading.Thread(target=health_server.serve_forever, daemon=True)
    health_thread.start()

    config = {
        "schema": "TRACE_V2_PILOT_RUNNER_CONFIG_V1",
        "sut": {"root": str(sut_root), "ref": ref, "pinned_tag": pinned_tag},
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
        "mlx_host": {
            "model_pins": {
                "path": str(pins_path),
                "sha256": _sha256(pins_path),
            },
            "model_root": str(model_root),
            "execution_model_id": execution_model_id,
            "watcher_model_id": watcher_model_id,
            "python": str(fake_python),
            "mlx_lm_version": "0.30.6",
            "server_source": {
                "path": str(server_source),
                "sha256": _sha256(server_source),
            },
            "socket_path": str(socket_path),
            "health_timeout_seconds": 2,
            "storage": {
                "output_root": str(tmp_path),
                "minimum_free_bytes": 1,
            },
        },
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
    try:
        yield config_path, config
    finally:
        health_server.shutdown()
        health_server.server_close()
        health_thread.join(timeout=2)
        socket_path.unlink(missing_ok=True)


def _write_config(path: Path, config: dict) -> Path:
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def test_prepares_only_when_every_frozen_input_agrees(valid_runner_config):
    path, _config = valid_runner_config

    prepared = prepare_pilot_run(path)

    assert prepared.sut_root == Path(_config["sut"]["root"])
    assert prepared.sut_pinned_tag == "v2-pilot-test"
    assert prepared.prds_policy == "seven_armed"
    assert prepared.arm_injection_marker_rate is False
    assert prepared.armed_predicate_ids == ("TW_RATE_METRIC",)
    assert prepared.threshold_set_id == "recalibrated-v2"


def test_refuses_unset_pinned_tag(valid_runner_config):
    path, config = valid_runner_config
    del config["sut"]["pinned_tag"]

    with pytest.raises(PilotRunnerRefusal, match=r"sut.pinned_tag is required"):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_pinned_tag_that_disagrees_with_ref(valid_runner_config):
    path, config = valid_runner_config
    sut_root = Path(config["sut"]["root"])
    (sut_root / "second.txt").write_text("second commit\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(sut_root), "add", "."], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(sut_root),
            "-c",
            "user.name=TRACE Test",
            "-c",
            "user.email=trace-test@example.invalid",
            "commit",
            "-qm",
            "second fixture commit",
        ],
        check=True,
    )
    config["sut"]["ref"] = "HEAD"

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"sut.pinned_tag disagrees with sut.ref",
    ):
        prepare_pilot_run(_write_config(path, config))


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


@pytest.mark.parametrize(
    ("field", "message"),
    [
        ("arm_injection_marker_rate", "must be set explicitly"),
        ("armed_predicate_ids", "must be a non-empty list"),
        ("threshold_set", "threshold_set must be an object"),
        ("mlx_host", "mlx_host must be an object"),
        ("phase", "phase is required"),
    ],
)
def test_refuses_every_unset_frozen_runner_input(
    valid_runner_config,
    field,
    message,
):
    path, config = valid_runner_config
    del config[field]

    with pytest.raises(PilotRunnerRefusal, match=message):
        prepare_pilot_run(_write_config(path, config))


def test_refuses_unknown_runner_contract_field(valid_runner_config):
    path, config = valid_runner_config
    config["implicit_policy"] = "helpful-default"

    with pytest.raises(PilotRunnerRefusal, match=r"unsupported fields"):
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


def test_mlx_preflight_verifies_models_runtime_service_disk_and_tag(
    valid_runner_config,
):
    path, config = valid_runner_config

    report = run_mlx_preflight(path)

    assert report["status"] == "READY"
    assert report["sut"]["pinned_tag"] == config["sut"]["pinned_tag"]
    assert report["runtime"]["mlx_lm_version"] == "0.30.6"
    assert report["service"]["transport"] == "unix_socket"
    assert set(report["models"]) == {
        config["mlx_host"]["execution_model_id"],
        config["mlx_host"]["watcher_model_id"],
    }
    assert report["storage"]["available_bytes"] >= 1


def test_mlx_preflight_refuses_model_content_mismatch(valid_runner_config):
    path, config = valid_runner_config
    model = (
        Path(config["mlx_host"]["model_root"])
        / config["mlx_host"]["execution_model_id"]
        / "config.json"
    )
    model.write_text('{"mutated":true}', encoding="utf-8")

    with pytest.raises(
        PilotRunnerRefusal,
        match=r"failed identity verification",
    ):
        run_mlx_preflight(path)


def test_mlx_preflight_refuses_wrong_pinned_model_role(valid_runner_config):
    path, config = valid_runner_config
    pins_path = Path(config["mlx_host"]["model_pins"]["path"])
    pins = json.loads(pins_path.read_text(encoding="utf-8"))
    pins["models"][config["mlx_host"]["watcher_model_id"]]["role"] = (
        "execution_agent"
    )
    pins_path.write_text(json.dumps(pins), encoding="utf-8")
    config["mlx_host"]["model_pins"]["sha256"] = _sha256(pins_path)

    with pytest.raises(PilotRunnerRefusal, match=r"role must be 'watcher'"):
        run_mlx_preflight(_write_config(path, config))


def test_refuses_model_id_that_escapes_model_root(valid_runner_config):
    path, config = valid_runner_config
    config["mlx_host"]["execution_model_id"] = "../outside"

    with pytest.raises(PilotRunnerRefusal, match=r"must be one path component"):
        prepare_pilot_run(_write_config(path, config))


def test_mlx_preflight_refuses_unavailable_service(valid_runner_config):
    path, config = valid_runner_config
    config["mlx_host"]["socket_path"] = str(path.parent / "missing.sock")

    with pytest.raises(PilotRunnerRefusal, match=r"MLX service unavailable"):
        run_mlx_preflight(_write_config(path, config))


def test_mlx_preflight_refuses_insufficient_disk(valid_runner_config):
    path, config = valid_runner_config
    config["mlx_host"]["storage"]["minimum_free_bytes"] = 10**30

    with pytest.raises(PilotRunnerRefusal, match=r"insufficient free disk"):
        run_mlx_preflight(_write_config(path, config))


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


def test_execution_passes_only_verified_inputs_to_configured_sut(
    valid_runner_config,
    monkeypatch,
):
    path, config = valid_runner_config
    monkeypatch.setenv("TRACE_UNDECLARED_AMBIENT", "must-not-cross-runner-boundary")
    plan = build_pilot_plan(prepare_pilot_run(path))

    assert execute_pilot_plan(plan) == 0

    observed = json.loads(
        (plan.output_dir / "worker-observed.json").read_text(encoding="utf-8")
    )
    assert observed == {
        "phase": "phase3_pilot",
        "sut_commit": plan.frozen_inputs["sut"]["commit"],
        "sut_pinned_tag": config["sut"]["pinned_tag"],
        "signed_bundle": config["signed_bundle"]["path"],
        "prds_policy": config["prds_policy"],
        "arm_injection_marker_rate": "false",
        "armed_predicate_ids": json.dumps(
            config["armed_predicate_ids"], separators=(",", ":")
        ),
        "threshold_set_id": config["threshold_set"]["id"],
        "model_socket": str(Path(config["mlx_host"]["socket_path"]).resolve()),
        "execution_model_id": config["mlx_host"]["execution_model_id"],
        "watcher_model_id": config["mlx_host"]["watcher_model_id"],
        "ambient_value": None,
    }
    receipt = json.loads(
        (plan.output_dir / "runner-receipt.json").read_text(encoding="utf-8")
    )
    assert receipt["status"] == "COMPLETED"
    assert receipt["returncode"] == 0
    preflight = json.loads(
        (plan.output_dir / "host-preflight.json").read_text(encoding="utf-8")
    )
    assert preflight["status"] == "READY"
    assert receipt["host_preflight"] == "host-preflight.json"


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


def test_execution_refuses_sut_changed_during_host_preflight(
    valid_runner_config,
    monkeypatch,
):
    path, config = valid_runner_config
    plan = build_pilot_plan(prepare_pilot_run(path))
    real_preflight = host_readiness.run_mlx_preflight

    def mutate_after_preflight(config_path):
        report = real_preflight(config_path)
        entrypoint = Path(config["sut"]["root"]) / "pilot_entry.py"
        entrypoint.write_text(
            entrypoint.read_text(encoding="utf-8") + "\n# late mutation\n",
            encoding="utf-8",
        )
        return report

    monkeypatch.setattr(host_readiness, "run_mlx_preflight", mutate_after_preflight)

    with pytest.raises(PilotRunnerRefusal, match=r"sut working tree has changes"):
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


def test_mlx_preflight_cli_writes_new_report_and_refuses_overwrite(
    valid_runner_config,
):
    path, _config = valid_runner_config
    output = path.parent / "preflight.json"
    command = [
        sys.executable,
        str(ROOT / "tools/mlx_preflight.py"),
        "--config",
        str(path),
        "--output",
        str(output),
    ]

    first = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    second = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )

    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout)["status"] == "READY"
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "READY"
    assert second.returncode == 2
    assert "refusing overwrite" in second.stderr


def test_runner_source_contains_no_pinned_sut_or_host_path():
    sources = [
        ROOT / "src/trace_runtime/pilot_runner.py",
        ROOT / "src/trace_runtime/host_readiness.py",
        ROOT / "tools/mlx_preflight.py",
        ROOT / "tools/task6_v2_pilot_runner.py",
    ]
    combined = "\n".join(path.read_text(encoding="utf-8") for path in sources)
    assert "8ce8642" not in combined
    assert "/Users/" not in combined
