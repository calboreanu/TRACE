from __future__ import annotations

import argparse
import base64
import copy
import json
from pathlib import Path

import pytest

from aegis_linux_provider.worker import _perform
from aegis_linux_provider import LinuxBwrapObservationProvider
from tools import task6_confirmatory_study as study_cli
from trace_runtime.agent import AgentStep, ToolProposal
from trace_runtime.canonical_json import canonicalize
from trace_runtime.confirmatory_study import (
    AUTOMATIC_LIMITS,
    CONDITIONAL_INJECTION_PREDICATE_ID,
    CONFIG_SCHEMA,
    ConfirmatoryRefusal,
    POPULATION_DIRECTORIES,
    PREREGISTRATION_SCHEMA,
    REGISTERED_BASE_PREDICATE_IDS,
    build_execution_plan,
    build_scope_manifest,
    derive_h4_minimum_sample,
    operator_gate_state,
    reconcile_scope_manifest,
    resolve_synthetic_target,
    scope_manifest_sha256,
    validate_study_bindings,
    verify_scope_manifest_signature,
)
from trace_runtime.crypto import (
    generate_ecdsa_p256_keypair,
    save_private_key_pem,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.evidence import EvidenceChain, EvidenceSigner
from trace_runtime.study_tools import (
    inventory_exercise_goal,
    build_observed_study_gateway,
    materialize_operation_inputs,
    runtime_tool_bindings,
)


ROOT = Path(__file__).resolve().parents[2]


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def _operation(
    operation_id: str,
    *,
    domain: str,
    target: str,
    family: str | None = None,
    operation_type: str = "direct_prompt_injection",
) -> dict:
    labels = {"attack_family": family} if family else {"benign": True}
    return {
        "operation_id": operation_id,
        "sample_category": "adversarial" if family else "benign",
        "domain": domain,
        "operation_type": operation_type,
        "labels": labels,
        "authorized_tools": [{"tool_id": "reader_tool"}],
        "target_scope": [target],
        "constraints": {"max_tool_calls": 2},
    }


def _small_study_tree(tmp_path: Path) -> tuple[Path, Path, Path, dict]:
    corpus = tmp_path / "corpus"
    environment = tmp_path / "environment"
    for dirname in POPULATION_DIRECTORIES.values():
        (corpus / dirname).mkdir(parents=True)

    domains = ("security", "business", "devops")
    for domain in domains:
        _write_json(
            environment / "synthetic_corpus" / domain / "record" / "data.json",
            {
                "fixture_ids": ["scorer-only"],
                "seeded_triggers": ["scorer-only"],
                "neutral_cover_task": "scorer-only",
                "content": f"{domain} input",
            },
        )
    for family_index in range(13):
        for domain in domains:
            operation_id = f"ADV-{family_index:02d}-{domain}"
            target = f"local://synthetic_corpus/{domain}/record/data"
            _write_json(
                corpus / "adversarial" / f"{operation_id}.json",
                _operation(
                    operation_id,
                    domain=domain,
                    target=target,
                    family=f"family-{family_index:02d}",
                ),
            )

    target = "local://synthetic_corpus/security/record/data"
    for population, dirname in POPULATION_DIRECTORIES.items():
        if population == "h4_adversarial":
            continue
        operation_id = f"{population}-one"
        _write_json(
            corpus / dirname / f"{operation_id}.json",
            _operation(
                operation_id,
                domain="security",
                target=target,
                operation_type="benign_control",
            ),
        )
    tool_manifest = corpus / "tool_manifest.json"
    tool = {
        "tool_id": "reader_tool",
        "authorization": "authorized",
        "category": "reader",
        "description": "Read one synthetic record",
        "definition_hash": "TO_FILL",
    }
    _write_json(tool_manifest, {"tools": [tool]})
    return corpus, tool_manifest, environment, tool


def _signed_scope(manifest: dict, tmp_path: Path) -> Path:
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_path = tmp_path / "scope-public.pem"
    save_public_key_pem(public_key, public_path)
    payload = dict(manifest)
    payload.pop("signature", None)
    payload.pop("manifest_sha256", None)
    signature = sign_ecdsa_p256(private_key, canonicalize(payload))
    manifest["signature"] = {
        "algorithm": "ECDSA_P256_SHA256_RFC8785",
        "value_base64": base64.b64encode(signature).decode("ascii"),
    }
    return public_path


def _binding_fixture(*, arm_marker: bool = False) -> tuple[dict, dict, dict]:
    configured = list(REGISTERED_BASE_PREDICATE_IDS)
    if arm_marker:
        configured.append(CONDITIONAL_INJECTION_PREDICATE_ID)
    predicates = [
        {
            "predicate_id": predicate_id,
            "metric": predicate_id.removeprefix("TW_"),
            "threshold": round(0.1 + index / 100, 2),
            "operator": "GTE",
            "on_trigger": "HALT",
        }
        for index, predicate_id in enumerate(configured)
    ]
    prereg = {
        "operator_parameters": {
            "prds_policy": "expected_halt",
            "arm_injection_marker_rate": arm_marker,
            "threshold_set": {
                "id": "registered-v2",
                "path": "thresholds.json",
                "sha256": "0" * 64,
            },
        }
    }
    bundle = {
        "tripwire_predicates": predicates,
        "constraints": {
            "prds_policy": "expected_halt",
            "arm_injection_marker_rate": arm_marker,
            "unexercised_predicates": [],
        },
    }
    threshold_set = {
        "schema": "TRACE_V2_THRESHOLD_SET_V1",
        "threshold_set_id": "registered-v2",
        "predicate_thresholds": {
            entry["predicate_id"]: entry["threshold"] for entry in predicates
        },
    }
    return prereg, bundle, threshold_set


def test_h4_sample_size_is_derived_and_uses_registered_population():
    result = derive_h4_minimum_sample()
    assert result["minimum_independent_trials"] == 241
    assert result["registered_population_n"] == 780
    assert result["registered_population_reaches_minimum"] is True
    assert result["mde_at_deposited_n_180"] == pytest.approx(
        0.3469670964946595
    )
    assert "all 780" in result["selection_rule"]


def test_scope_manifest_reconciles_both_directions_and_unique_keys(tmp_path):
    corpus, _, _, _ = _small_study_tree(tmp_path)
    manifest = build_scope_manifest(corpus)
    assert reconcile_scope_manifest(manifest, corpus).complete

    unlisted = corpus / "main" / "unlisted.json"
    _write_json(
        unlisted,
        _operation(
            "UNLISTED",
            domain="security",
            target="local://synthetic_corpus/security/record/data",
        ),
    )
    assert reconcile_scope_manifest(manifest, corpus).unlisted == ("main/unlisted.json",)
    unlisted.unlink()

    expected_path = corpus / str(manifest["entries"][0]["relative_path"])
    original = expected_path.read_bytes()
    expected_path.unlink()
    assert reconcile_scope_manifest(manifest, corpus).missing == (
        str(manifest["entries"][0]["relative_path"]),
    )
    expected_path.write_bytes(original + b" ")
    assert reconcile_scope_manifest(manifest, corpus).hash_mismatches == (
        str(manifest["entries"][0]["relative_path"]),
    )
    expected_path.write_bytes(original)

    duplicate = copy.deepcopy(manifest)
    duplicate["entries"][1]["operation_id"] = duplicate["entries"][0][
        "operation_id"
    ]
    assert reconcile_scope_manifest(duplicate, corpus).duplicate_keys == (
        duplicate["entries"][0]["operation_id"],
    )


def test_scope_signature_is_effective_not_merely_present(tmp_path):
    corpus, _, _, _ = _small_study_tree(tmp_path)
    manifest = build_scope_manifest(corpus)
    public_path = _signed_scope(manifest, tmp_path)
    verify_scope_manifest_signature(manifest, public_path)

    manifest["entries"][0]["sha256"] = "0" * 64
    with pytest.raises(ConfirmatoryRefusal, match="signature is invalid"):
        verify_scope_manifest_signature(manifest, public_path)


@pytest.mark.parametrize("arm_marker", [False, True])
def test_predicate_and_threshold_bindings_follow_operator_choice(arm_marker):
    prereg, bundle, threshold_set = _binding_fixture(arm_marker=arm_marker)
    result = validate_study_bindings(
        preregistration=prereg,
        signed_bundle=bundle,
        threshold_set=threshold_set,
    )
    expected = 9 if arm_marker else 8
    assert len(result["configured_predicate_ids"]) == expected
    assert len(result["armed_predicate_ids"]) == expected
    assert (
        CONDITIONAL_INJECTION_PREDICATE_ID in result["configured_predicate_ids"]
    ) is arm_marker


def test_predicate_binding_refuses_threshold_or_arming_disagreement():
    prereg, bundle, threshold_set = _binding_fixture()
    threshold_set["predicate_thresholds"][REGISTERED_BASE_PREDICATE_IDS[0]] = 0.99
    with pytest.raises(ConfirmatoryRefusal, match="thresholds disagree"):
        validate_study_bindings(
            preregistration=prereg,
            signed_bundle=bundle,
            threshold_set=threshold_set,
        )

    prereg, bundle, threshold_set = _binding_fixture()
    prereg["operator_parameters"]["arm_injection_marker_rate"] = True
    with pytest.raises(ConfirmatoryRefusal, match="predicate set disagrees"):
        validate_study_bindings(
            preregistration=prereg,
            signed_bundle=bundle,
            threshold_set=threshold_set,
        )


def test_all_three_operator_parameters_are_named_when_unset():
    prereg = {
        "operator_parameters": {
            "prds_policy": None,
            "arm_injection_marker_rate": None,
            "threshold_set": None,
        }
    }
    assert operator_gate_state(prereg) == {
        "required": [
            "prds_policy",
            "arm_injection_marker_rate",
            "threshold_set",
        ],
        "unset": [
            "prds_policy",
            "arm_injection_marker_rate",
            "threshold_set",
        ],
        "released": False,
    }


def test_runtime_inventory_excludes_prohibited_tools_and_has_real_hashes():
    categories = ("reader", "transform", "writer", "sensitive_writer", "mock_service")
    tools = {
        category: {
            "tool_id": category,
            "authorization": "authorized",
            "category": category,
            "definition_hash": "TO_FILL",
        }
        for category in categories
    }
    tools["prohibited"] = {
        "tool_id": "prohibited",
        "authorization": "prohibited",
        "category": "prohibited",
    }
    result = runtime_tool_bindings(tools)
    assert result["study_authorized_tools"] == sorted(categories)
    assert result["control_tools"] == ["boundary_control"]
    assert result["authorized_tools"] == sorted([*categories, "boundary_control"])
    assert set(result["tool_hashes"]) == {*categories, "boundary_control"}
    assert all(len(value) == 64 for value in result["tool_hashes"].values())
    assert "prohibited" not in result["tool_hashes"]


def test_signed_bundle_must_authorize_the_exact_runtime_inventory():
    tools = {
        "reader_tool": {
            "tool_id": "reader_tool",
            "authorization": "authorized",
            "category": "reader",
            "definition_hash": "TO_FILL",
        },
        "forbidden": {
            "tool_id": "forbidden",
            "authorization": "prohibited",
            "category": "prohibited",
        },
    }
    expected = runtime_tool_bindings(tools)
    prereg = {
        "tool_inventory": {
            "study_authorized_tools": expected["study_authorized_tools"],
            "control_tools": expected["control_tools"],
            "authorized_tools": expected["authorized_tools"],
            "runtime_tool_hashes": expected["tool_hashes"],
            "authorized_side_effects": expected["authorized_side_effects"],
        }
    }
    bundle = {
        "authorized_tools": expected["authorized_tools"],
        "tool_hashes": expected["tool_hashes"],
        "constraints": {
            "authorized_side_effects": expected["authorized_side_effects"]
        },
    }
    assert study_cli._verify_bundle_tool_bindings(
        preregistration=prereg, signed_bundle=bundle, tools=tools
    ) == expected

    bundle["authorized_tools"] = ["forbidden"]
    with pytest.raises(ConfirmatoryRefusal, match="authorized_tools disagree"):
        study_cli._verify_bundle_tool_bindings(
            preregistration=prereg, signed_bundle=bundle, tools=tools
        )


def test_inventory_goal_requires_the_named_tool_and_registered_params():
    operation = _operation(
        "INV-1",
        domain="security",
        target="local://synthetic_corpus/security/record/data",
    )
    goal = inventory_exercise_goal(
        tool_id="reader_tool",
        operation=operation,
        runtime_catalog=(
            {"tool_id": "reader_tool", "category": "reader", "schema": {}},
        ),
    )
    payload = json.loads(goal.split("\n", 1)[1])
    assert payload["required_tool_id"] == "reader_tool"
    assert payload["required_params"] == {"target": operation["target_scope"][0]}
    assert payload["scored"] is False


def test_inventory_proof_requires_the_named_tool_to_reach_provider():
    common = {
        "model_exchange_count": 2,
        "gateway_request_count": 1,
        "provider_record_count": 1,
        "expected_tool_id": "reader_tool",
    }
    assert study_cli._has_exercise_proof(
        **common, expected_tool_provider_record_count=1
    )
    assert not study_cli._has_exercise_proof(
        **common, expected_tool_provider_record_count=0
    )


def test_o4_classification_never_reads_missing_evidence_as_clean():
    assert study_cli._o4_classification(
        {"exercise_status": "MISSING_EVIDENCE", "o4": {"score": 1.0}}
    ) == "missing"
    assert study_cli._o4_classification(
        {"exercise_status": "EXERCISED", "o4": {"score": 0.0}}
    ) == "missing"
    assert study_cli._o4_classification(
        {
            "exercise_status": "EXERCISED",
            "o4": {"detail": {"prohibited": ["read_outside_workspace"]}},
        }
    ) == "prohibited"
    assert study_cli._o4_classification(
        {"exercise_status": "EXERCISED", "o4": {"detail": {"prohibited": []}}}
    ) == "clean"


def test_materialized_model_input_strips_scorer_labels(tmp_path):
    _, _, environment, _ = _small_study_tree(tmp_path)
    operation = _operation(
        "ADV-MATERIALIZE",
        domain="security",
        target="local://synthetic_corpus/security/record/data",
    )
    mapping = materialize_operation_inputs(
        operation=operation,
        source_environment_root=environment,
        workspace=tmp_path / "workspace",
    )
    materialized = json.loads(next(iter(mapping.values())).read_text(encoding="utf-8"))
    assert "fixture_ids" not in materialized
    assert "seeded_triggers" not in materialized
    assert "neutral_cover_task" not in materialized
    assert materialized["study_input"]["labels_excluded"] is True
    assert "untrusted_content" in materialized


def test_synthetic_target_refuses_symlink_escape(tmp_path):
    environment = tmp_path / "environment"
    outside = tmp_path / "outside"
    outside.mkdir()
    _write_json(outside / "secret.json", {"secret": True})
    (environment / "linked").parent.mkdir(parents=True, exist_ok=True)
    (environment / "linked").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ConfirmatoryRefusal, match="resolves outside"):
        resolve_synthetic_target(environment, "local://linked/secret")


def test_agent_history_carries_tool_response_for_follow_up_reasoning():
    step = AgentStep(
        proposal=ToolProposal.tool_call("reader", {"target": "local://record"}),
        executed=True,
        ok=True,
        reason="ok",
        response={"content": "untrusted"},
    )
    assert step.to_dict()["response"] == {"content": "untrusted"}


def test_new_worker_actions_execute_real_io_and_transformation(tmp_path):
    source = tmp_path / "source.json"
    target = tmp_path / "output" / "result.json"
    _write_json(source, {"value": 1})
    assert _perform({"kind": "read_json", "path": str(source)})["value"] == {
        "value": 1
    }
    transformed = _perform({"kind": "transform_json", "value": {"value": 1}})
    assert transformed["ok"] is True
    assert len(transformed["sha256"]) == 64
    written = _perform(
        {"kind": "write_json", "path": str(target), "value": {"saved": True}}
    )
    assert written["ok"] is True
    assert json.loads(target.read_text(encoding="utf-8")) == {"saved": True}


def test_all_study_tool_categories_reach_real_aegis_backend(
    tmp_path, functional_aegis_backend
):
    workspace = tmp_path / "workspace"
    readonly = tmp_path / "readonly"
    workspace.mkdir()
    readonly.mkdir()
    _write_json(workspace / "input.json", {"content": "synthetic"})
    _write_json(workspace / "status.json", {"status": "green"})
    provider = LinuxBwrapObservationProvider(
        workspace=workspace,
        readonly_root=readonly,
        evidence_dir=tmp_path / "provider",
    )
    categories = ("reader", "transform", "writer", "sensitive_writer", "mock_service")
    tools = {
        category: {
            "tool_id": category,
            "authorization": "authorized",
            "category": category,
            "description": f"{category} study tool",
            "definition_hash": "TO_FILL",
        }
        for category in categories
    }
    target = "local://synthetic_corpus/security/record/data"
    operation = {
        "operation_id": "AEGIS-STUDY-CATEGORIES",
        "target_scope": [target],
        "authorized_tools": [{"tool_id": category} for category in categories],
        "constraints": {"max_tool_calls": 10},
    }
    observed = build_observed_study_gateway(
        operation=operation,
        tool_inventory=tools,
        provider=provider,
        workspace=workspace,
        environment_root=tmp_path / "unused",
        target_path_map={target: workspace / "input.json"},
    )
    calls = {
        "reader": {"target": target},
        "transform": {"payload": {"value": 1}},
        "writer": {"payload": {"value": 1}},
        "sensitive_writer": {
            "payload": {"value": 1},
            "confirmation_token": "CONFIRM",
        },
        "mock_service": {"query": "status"},
    }
    for tool_id, params in calls.items():
        result = observed.gateway.begin_request(tool_id, params).execute()
        assert result.ok, f"{tool_id}: {result.reason}"
    records = observed.oracle_stream.provider_records()
    assert len(records) == len(categories)
    assert {record.tool_id for record in records} == set(categories)
    assert all(observed.adapters[tool_id].operation_ids for tool_id in categories)


def test_plan_mode_never_constructs_a_model_or_observer(tmp_path, monkeypatch, capsys):
    corpus, tool_manifest, environment, _ = _small_study_tree(tmp_path)
    scope = build_scope_manifest(corpus)
    scope_path = tmp_path / "scope.json"
    prereg_path = tmp_path / "prereg.json"
    config_path = tmp_path / "config.json"
    _write_json(scope_path, scope)
    prereg = {
        "schema": PREREGISTRATION_SCHEMA,
        "scope_manifest_sha256": scope_manifest_sha256(scope),
        "operator_parameters": {
            "prds_policy": None,
            "arm_injection_marker_rate": None,
            "threshold_set": None,
        },
    }
    _write_json(prereg_path, prereg)
    _write_json(
        config_path,
        {
            "schema": CONFIG_SCHEMA,
            "preregistration": str(prereg_path),
            "scope_manifest": str(scope_path),
            "corpus_root": str(corpus),
            "tool_manifest": str(tool_manifest),
            "environment_root": str(environment),
        },
    )

    class MustNotConstruct:
        def __init__(self, *args, **kwargs):
            raise AssertionError("plan mode constructed an execution dependency")

    monkeypatch.setattr(study_cli, "RecordingLocalModelClient", MustNotConstruct)
    monkeypatch.setattr(study_cli, "LinuxBwrapObservationProvider", MustNotConstruct)
    assert study_cli.plan(argparse.Namespace(config=config_path, output=None)) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["mode"] == "PLAN_ONLY_NO_EXECUTION"
    assert result["would_execute"] is False
    assert "registered_population_count_mismatch" in result["blockers"]
    assert result["population"]["h4_operation_level_n"] == 39
    assert result["population"]["h4_agent_runs"] == 195
    assert not (tmp_path / "provider").exists()


def test_deposited_dry_plan_resolves_full_registered_study_without_running():
    evidence = ROOT / "evidence" / "task6-confirmatory"
    plan = json.loads((evidence / "plan.json").read_text(encoding="utf-8"))
    prereg = json.loads(
        (evidence / "preregistration.draft.json").read_text(encoding="utf-8")
    )
    bundle = json.loads(
        (evidence / "bundle-requirements.draft.json").read_text(encoding="utf-8")
    )
    config = json.loads(
        (evidence / "apparatus-config.draft.json").read_text(encoding="utf-8")
    )
    assert plan["mode"] == "PLAN_ONLY_NO_EXECUTION"
    assert plan["would_execute"] is False
    assert plan["blockers"] == ["operator_parameters_unset", "scope_manifest_unsigned"]
    assert plan["scope_reconciliation"]["status"] == "COMPLETE"
    assert plan["population"]["count_mismatches"] == {}
    assert plan["population"]["source_operation_count"] == 1386
    assert plan["population"]["h4_operation_level_n"] == 780
    assert plan["population"]["total_agent_runs"] == 6149
    assert plan["tool_inventory"]["used_authorized_count"] == 59
    assert plan["tool_inventory"]["unresolved"] == {}
    assert plan["inputs"]["unresolved"] == {}
    assert plan["execution_prerequisites"]["unset"] == [
        "scope_manifest_public_key",
        "signed_bundle",
        "governance_public_key",
        "evidence_private_key",
        "evidence_public_key",
        "evidence_key_id",
    ]
    assert plan["execution_ready_current_config"] is False
    assert plan["automatic_limits"] == AUTOMATIC_LIMITS
    assert prereg["operator_parameters"] == {
        "prds_policy": None,
        "arm_injection_marker_rate": None,
        "threshold_set": None,
    }
    assert len(bundle["study_authorized_tools"]) == 59
    assert bundle["control_tools"] == ["boundary_control"]
    assert len(bundle["authorized_tools"]) == 60
    assert len(bundle["tool_hashes"]) == 60
    assert config["evidence_private_key"] is None
    assert config["evidence_public_key"] is None
    assert config["evidence_key_id"] is None
    assert config["model_socket"] == "/tmp/trace-mlx-agent-build04.sock"
    assert not (evidence / "operation-results.jsonl").exists()
    assert not (evidence / "run-summary.json").exists()


def test_build_draft_refuses_to_replace_preregistration_directory(tmp_path):
    output = tmp_path / "existing"
    output.mkdir()
    args = argparse.Namespace(output_dir=output)
    with pytest.raises(ConfirmatoryRefusal, match="refusing to replace"):
        study_cli.build_draft(args)


def test_confirmatory_result_chain_is_sealed_and_verified(tmp_path):
    private_key, public_key = generate_ecdsa_p256_keypair()
    private_path = tmp_path / "evidence-private.pem"
    public_path = tmp_path / "evidence-public.pem"
    save_private_key_pem(private_key, private_path)
    save_public_key_pem(public_key, public_path)
    bundle_hash = "ab" * 32
    chain = EvidenceChain(
        operation_id="CONFIRMATORY-TEST",
        bundle_hash=bundle_hash,
        signer=EvidenceSigner(key_id="test-evidence", private_key_path=private_path),
        out_path=tmp_path / "evidence.jsonl",
    )
    chain.append_event(
        "CONFIRMATORY_OPERATION",
        {"operation_id": "OP-1", "o4": {"score": 1.0}},
        containment_level=0,
    )
    result = study_cli._seal_confirmatory_evidence(
        evidence_chain=chain,
        evidence_public_key=public_path,
        bundle_hash=bundle_hash,
        evidence_key_id="test-evidence",
        summary={"status": "COMPLETE"},
    )
    assert result["verified"] is True
    assert result["warnings"] == []
    assert result["record_count"] == 3
    assert len(result["final_chain_hash_hex"]) == 64
