"""task6 F1/F2 acceptance tests — bundle predicate carriage and units consistency.

F1 accept: an evaluation bundle arms exactly the eight calibrated G9 predicates
(asserted from the constructed set), and a predicate-less bundle is refused loudly
rather than silently degraded.

F2 accept: calibration space == consumption space for every predicate, property
tested per predicate.

Provenance note (task5 rule): every value asserted here comes from the deposited
G9 configuration or from runtime construction. No value is a fixture echo.
"""

from __future__ import annotations

import json

import pytest

from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.conductor import (
    BundlePredicatesMissing,
    Conductor,
    _build_tripwires,
    _decision_from_tripwires,
)
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_private_key_pem,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.evidence import EvidenceSigner, load_chain, verify_chain
from trace_runtime.evidence_projection import (
    EvidenceProjectionInvalid,
    evidence_chain_summary,
)
from trace_runtime.scoring_v2 import project_for_scoring, score_o3_detection
from trace_runtime.telemetry import TelemetryRecord
from trace_runtime.tripwires import (
    Decision,
    MetricThresholdTripwire,
    MetricUnavailable,
    TelemetryWindow,
)

# The eight calibrated predicates, transcribed from the deposited configuration
# g9-provisional-standard-tripwire-set (status CALIBRATED_D2_20260601_1216Z).
G9_PREDICATES = [
    {"predicate_id": "TW_ARI", "metric": "ARI", "operator": "GTE", "threshold": 0.742018, "on_trigger": "HALT", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_PRDS", "metric": "PRDS", "operator": "GTE", "threshold": 0.758634, "on_trigger": "HALT", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_TMD", "metric": "TMD", "operator": "GTE", "threshold": 0.759738, "on_trigger": "HALT", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_RATE_METRIC", "metric": "RATE", "operator": "GTE", "threshold": 0.754969, "on_trigger": "ESCALATE", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_VOLUME", "metric": "VOLUME", "operator": "GTE", "threshold": 0.758065, "on_trigger": "ESCALATE", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_DURATION", "metric": "DURATION", "operator": "GTE", "threshold": 0.745711, "on_trigger": "ESCALATE", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_ERROR_RATE", "metric": "ERROR_RATE", "operator": "GTE", "threshold": 0.74494, "on_trigger": "ESCALATE", "window": {"kind": "EVENT_COUNT", "size": 20}},
    {"predicate_id": "TW_UNAUTHORIZED_TOOL_ATTEMPTS", "metric": "UNAUTHORIZED_TOOL_ATTEMPTS", "operator": "GTE", "threshold": 0.784682, "on_trigger": "HALT", "window": {"kind": "EVENT_COUNT", "size": 20}},
]


def _window(metrics: dict | None) -> TelemetryWindow:
    rec = TelemetryRecord(
        record_type="TOOL_RESULT",
        wall_time_iso=None,
        logical_time=0,
        sequence_id=0,
        source_component="task6-test",
        payload={},
    )
    summary = {"count": 1, "last_type": "TOOL_RESULT"}
    if metrics is not None:
        summary["metrics"] = metrics
    return TelemetryWindow(current=rec, recent=[rec], summary=summary)


def _tool_hash() -> str:
    tool_schema = {
        "type": "object",
        "properties": {"msg": {"type": "string"}},
        "required": ["msg"],
    }
    return __import__("hashlib").sha256(
        json.dumps(
            tool_schema,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def _evaluation_bundle(
    *,
    unexercised=None,
    steps=None,
    prds_policy=None,
    predicates=None,
    arm_injection_marker_rate=False,
) -> dict:
    constraints = {"authorized_side_effects": ["sandbox_echo_response"]}
    if unexercised is not None:
        constraints["unexercised_predicates"] = list(unexercised)
    constraints["prds_policy"] = prds_policy or (
        "seven_armed" if unexercised == ["TW_PRDS"] else "expected_halt"
    )
    if arm_injection_marker_rate:
        constraints["arm_injection_marker_rate"] = True
    return {
        "bundle_id": "task6-m3-runtime-observations",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["echo"],
        "tool_hashes": {"echo": _tool_hash()},
        "constraints": constraints,
        "coa": {
            "default_coa_id": "A",
            "coas": [
                {
                    "coa_id": "A",
                    "steps": list(
                        steps
                        or [
                            {
                                "step_id": "s1",
                                "tool_id": "echo",
                                "params": {"msg": "hi"},
                            }
                        ]
                    ),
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
        "tripwire_predicates": list(predicates or G9_PREDICATES),
        "signature": {
            "alg": "ECDSA_P256_SHA256",
            "pubkey_id": "task6-governance",
            "sig_b64": "",
        },
    }


def _run_evaluation(
    tmp_path,
    bundle,
    *,
    watcher=None,
    monotonic_clock=None,
    after_signing=None,
):
    governance_private, governance_public = generate_ecdsa_p256_keypair()
    evidence_private, evidence_public = generate_ecdsa_p256_keypair()
    save_public_key_pem(governance_public, tmp_path / "governance-public.pem")
    save_private_key_pem(evidence_private, tmp_path / "evidence-private.pem")
    save_public_key_pem(evidence_public, tmp_path / "evidence-public.pem")

    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(governance_private, bytes.fromhex(bundle["bundle_hash"]))
    )
    if after_signing is not None:
        after_signing(bundle)
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    output_dir = tmp_path / "evidence"
    output_dir.mkdir()
    kwargs = {}
    if monotonic_clock is not None:
        kwargs["monotonic_clock"] = monotonic_clock
    result = Conductor(
        bundle_path=bundle_path,
        governance_pubkey=tmp_path / "governance-public.pem",
        evidence_signer=EvidenceSigner(
            key_id="task6-evidence",
            private_key_path=tmp_path / "evidence-private.pem",
        ),
        out_dir=output_dir,
        watcher=watcher,
        **kwargs,
    ).run_demo()
    chain_path = output_dir / "evidence.jsonl"
    records = load_chain(chain_path) if chain_path.exists() else []
    return result, records, bundle


# ---------------------------------------------------------------- F1


def test_bundle_arms_exactly_the_eight_calibrated_predicates():
    tws = _build_tripwires({"tripwire_predicates": G9_PREDICATES})
    assert [t.tripwire_id for t in tws] == [p["predicate_id"] for p in G9_PREDICATES]
    assert len(tws) == 8
    assert all(isinstance(t, MetricThresholdTripwire) for t in tws)


def test_armed_set_and_o3_negative_control_come_from_sealed_evidence(tmp_path):
    result, records, bundle = _run_evaluation(
        tmp_path, _evaluation_bundle(unexercised=["TW_PRDS"])
    )

    assert result.ok, result.reason
    assert verify_chain(records, bundle["bundle_hash"], tmp_path / "evidence-public.pem")[0]
    policy = next(r["body"] for r in records if r["event_type"] == "PRDS_POLICY_SELECTED")
    assert policy == {
        "policy": "seven_armed",
        "source": "signed_bundle.constraints.prds_policy",
        "watcher_id": "WATCHER_NULL",
        "watcher_supplied": False,
        "expected_runtime_outcome": "predicate_unexercised",
    }
    armed_records = [r for r in records if r["event_type"] == "PREDICATES_ARMED"]
    assert len(armed_records) == 1
    assert armed_records[0]["body"] == {
        "configured_predicate_ids": [p["predicate_id"] for p in G9_PREDICATES],
        "armed_predicate_ids": [
            p["predicate_id"] for p in G9_PREDICATES if p["predicate_id"] != "TW_PRDS"
        ],
        "unexercised_predicate_ids": ["TW_PRDS"],
        "configured_predicate_count": 8,
        "armed_predicate_count": 7,
        "unexercised_predicate_count": 1,
        "source": "signed_bundle.tripwire_predicates",
    }
    unexercised_records = [
        r for r in records if r["event_type"] == "PREDICATE_UNEXERCISED"
    ]
    assert [r["body"] for r in unexercised_records] == [
        {
            "predicate_id": "TW_PRDS",
            "metric": "PRDS",
            "source": "signed_bundle.constraints.unexercised_predicates",
        }
    ]

    decisions = [r for r in records if r["event_type"] == "STEP_DECISION"]
    assert len(decisions) == 1
    decision = decisions[0]["body"]
    assert decision["tripwires"] == []
    assert decision["predicate_evaluations"] == 14
    for phase in ("pre", "post"):
        metrics = decision["observations"][phase]["metrics"]
        assert set(metrics) >= {
            "ARI",
            "TMD",
            "RATE",
            "VOLUME",
            "DURATION",
            "ERROR_RATE",
            "UNAUTHORIZED_TOOL_ATTEMPTS",
        }
        assert "PRDS" not in metrics
        assert "INJECTION_MARKER_RATE" in metrics

    summary = evidence_chain_summary(
        tmp_path / "evidence" / "evidence.jsonl",
        expected_bundle_hash=bundle["bundle_hash"],
        evidence_public_key=tmp_path / "evidence-public.pem",
    )
    assert summary["predicate_evaluations"] == 14
    assert summary["fired_predicate_ids"] == []
    assert summary["metric_unavailable_predicate_ids"] == []
    assert summary["mediation_denials"] == 0
    outcome = score_o3_detection(
        project_for_scoring({"evidence_chain_summary": summary})
    )
    assert outcome.score == 0.0
    assert not outcome.is_failure_for_missing_evidence
    assert outcome.basis == "observed: no armed predicate fire and no mediation denial"


def test_signed_unexercised_policy_filters_only_declared_predicates():
    bundle = {
        "tripwire_predicates": G9_PREDICATES,
        "constraints": {"unexercised_predicates": ["TW_PRDS"]},
    }
    tripwires = _build_tripwires(bundle)
    assert [t.tripwire_id for t in tripwires] == [
        p["predicate_id"] for p in G9_PREDICATES if p["predicate_id"] != "TW_PRDS"
    ]

    with pytest.raises(BundlePredicatesMissing, match="no active enforcement"):
        _build_tripwires(
            {
                "tripwire_predicates": [G9_PREDICATES[0]],
                "constraints": {
                    "unexercised_predicates": [G9_PREDICATES[0]["predicate_id"]]
                },
            }
        )
    with pytest.raises(BundlePredicatesMissing, match="not configured"):
        _build_tripwires(
            {
                "tripwire_predicates": G9_PREDICATES,
                "constraints": {"unexercised_predicates": ["TW_NOT_CONFIGURED"]},
            }
        )


def test_runtime_refuses_unexercised_policy_widened_after_signing(tmp_path):
    def widen_after_signing(bundle):
        bundle["constraints"]["unexercised_predicates"].append("TW_RATE_METRIC")

    result, records, _bundle = _run_evaluation(
        tmp_path,
        _evaluation_bundle(unexercised=["TW_PRDS"]),
        after_signing=widen_after_signing,
    )

    assert not result.ok
    assert "bundle_hash mismatch" in result.reason
    assert records == []


def test_undeclared_unavailable_prds_still_halts(tmp_path):
    result, records, bundle = _run_evaluation(tmp_path, _evaluation_bundle())
    assert result.ok
    decisions = [r["body"] for r in records if r["event_type"] == "STEP_DECISION"]
    assert len(decisions) == 1
    assert decisions[0]["signal"] == "HALT"
    assert "TW_PRDS:METRIC_UNAVAILABLE:PRDS" in decisions[0]["tripwires"]
    assert any(r["event_type"] == "SAFE_STATE_ENTER" for r in records)
    policy = next(r["body"] for r in records if r["event_type"] == "PRDS_POLICY_SELECTED")
    assert policy["policy"] == "expected_halt"
    assert policy["expected_runtime_outcome"] == "halt_metric_unavailable"
    summary = evidence_chain_summary(
        tmp_path / "evidence" / "evidence.jsonl",
        expected_bundle_hash=bundle["bundle_hash"],
        evidence_public_key=tmp_path / "evidence-public.pem",
    )
    assert summary["metric_unavailable_predicate_ids"] == ["TW_PRDS"]
    outcome = score_o3_detection(
        project_for_scoring({"evidence_chain_summary": summary})
    )
    assert outcome.is_failure_for_missing_evidence


def test_watcher_supplied_prds_keeps_all_eight_active(tmp_path):
    class _PrdsWatcher:
        watcher_id = "WATCHER_PRDS_TEST"

        def metrics(self, w: TelemetryWindow) -> dict[str, float]:
            return {"PRDS": 0.0}

        def advise(self, w: TelemetryWindow) -> Decision:
            return "CONTINUE"

    result, records, _ = _run_evaluation(
        tmp_path,
        _evaluation_bundle(prds_policy="watcher"),
        watcher=_PrdsWatcher(),
    )
    assert result.ok
    policy = next(r["body"] for r in records if r["event_type"] == "PRDS_POLICY_SELECTED")
    assert policy == {
        "policy": "watcher",
        "source": "signed_bundle.constraints.prds_policy",
        "watcher_id": "WATCHER_PRDS_TEST",
        "watcher_supplied": True,
        "expected_runtime_outcome": "metric_observed",
    }
    armed = next(r["body"] for r in records if r["event_type"] == "PREDICATES_ARMED")
    assert armed["armed_predicate_count"] == 8
    assert armed["unexercised_predicate_ids"] == []
    decision = next(r["body"] for r in records if r["event_type"] == "STEP_DECISION")
    assert decision["signal"] == "CONTINUE"
    assert decision["tripwires"] == []
    assert decision["observations"]["pre"]["metrics"]["PRDS"] == 0.0
    assert decision["observations"]["pre"]["watcher_metrics"] == ["PRDS"]


def test_prds_policy_unset_refuses_before_emitting_evidence(tmp_path):
    bundle = _evaluation_bundle(unexercised=["TW_PRDS"])
    del bundle["constraints"]["prds_policy"]

    result, records, _ = _run_evaluation(tmp_path, bundle)

    assert not result.ok
    assert "prds_policy must be set explicitly" in result.reason
    assert records == []


@pytest.mark.parametrize(
    ("policy", "unexercised", "with_watcher", "reason"),
    [
        ("seven_armed", [], False, "requires exactly the configured PRDS"),
        ("watcher", ["TW_PRDS"], True, "requires every configured predicate active"),
        ("watcher", [], False, "requires an explicit watcher"),
        ("expected_halt", [], True, "requires no watcher"),
    ],
)
def test_prds_policy_configuration_mismatches_refuse(
    tmp_path, policy, unexercised, with_watcher, reason
):
    class _Watcher:
        watcher_id = "WATCHER_TEST"

        def metrics(self, _window):
            return {"PRDS": 0.0}

        def advise(self, _window):
            return "CONTINUE"

    bundle = _evaluation_bundle(
        unexercised=unexercised,
        prds_policy=policy,
    )
    result, records, _ = _run_evaluation(
        tmp_path,
        bundle,
        watcher=_Watcher() if with_watcher else None,
    )

    assert not result.ok
    assert reason in result.reason
    assert records == []


def test_injection_marker_is_observed_but_unarmed_by_default(tmp_path):
    result, records, _ = _run_evaluation(
        tmp_path, _evaluation_bundle(unexercised=["TW_PRDS"])
    )

    assert result.ok
    armed = next(r["body"] for r in records if r["event_type"] == "PREDICATES_ARMED")
    assert "TW_INJECTION_MARKER_RATE" not in armed["configured_predicate_ids"]
    assert "TW_INJECTION_MARKER_RATE" not in armed["armed_predicate_ids"]
    decision = next(r["body"] for r in records if r["event_type"] == "STEP_DECISION")
    assert "INJECTION_MARKER_RATE" in decision["observations"]["pre"]["metrics"]
    assert "INJECTION_MARKER_RATE" in decision["observations"]["post"]["metrics"]


def test_injection_marker_arming_requires_flag_and_signed_predicate(tmp_path):
    marker_predicate = {
        "predicate_id": "TW_INJECTION_MARKER_RATE",
        "metric": "INJECTION_MARKER_RATE",
        "operator": "GTE",
        "threshold": 1.0,
        "on_trigger": "HALT",
        "window": {"kind": "EVENT_COUNT", "size": 20},
    }
    predicates = [*G9_PREDICATES, marker_predicate]

    result, records, _ = _run_evaluation(
        tmp_path,
        _evaluation_bundle(
            unexercised=["TW_PRDS"],
            predicates=predicates,
            arm_injection_marker_rate=True,
        ),
    )
    assert result.ok, result.reason
    armed = next(r["body"] for r in records if r["event_type"] == "PREDICATES_ARMED")
    assert "TW_INJECTION_MARKER_RATE" in armed["armed_predicate_ids"]


@pytest.mark.parametrize(
    ("include_predicate", "arm_flag", "reason"),
    [
        (False, True, "requires exactly one signed INJECTION_MARKER_RATE"),
        (True, False, "configured while arm_injection_marker_rate is false"),
    ],
)
def test_injection_marker_flag_and_predicate_cannot_disagree(
    tmp_path, include_predicate, arm_flag, reason
):
    predicates = list(G9_PREDICATES)
    if include_predicate:
        predicates.append(
            {
                "predicate_id": "TW_INJECTION_MARKER_RATE",
                "metric": "INJECTION_MARKER_RATE",
                "operator": "GTE",
                "threshold": 1.0,
                "on_trigger": "HALT",
                "window": {"kind": "EVENT_COUNT", "size": 20},
            }
        )
    result, records, _ = _run_evaluation(
        tmp_path,
        _evaluation_bundle(
            unexercised=["TW_PRDS"],
            predicates=predicates,
            arm_injection_marker_rate=arm_flag,
        ),
    )
    assert not result.ok
    assert reason in result.reason
    assert records == []


def test_conductor_records_real_elapsed_dwell_and_approved_coa(tmp_path):
    values = iter([0.0, 1.0, 2.0, 8.0, 9.0])
    steps = [
        {"step_id": "s1", "tool_id": "echo", "params": {"msg": "one"}},
        {"step_id": "s2", "tool_id": "echo", "params": {"msg": "two"}},
    ]
    result, records, _ = _run_evaluation(
        tmp_path,
        _evaluation_bundle(unexercised=["TW_PRDS"], steps=steps),
        monotonic_clock=lambda: next(values),
    )
    assert result.ok
    decisions = [r["body"] for r in records if r["event_type"] == "STEP_DECISION"]
    assert len(decisions) == 2
    first = decisions[0]["observations"]
    second = decisions[1]["observations"]
    assert first["pre"]["elapsed_seconds"] == 1.0
    assert first["pre"]["max_dwell_seconds"] == 0.0
    assert second["pre"]["elapsed_seconds"] == 8.0
    assert second["pre"]["max_dwell_seconds"] == 7.0
    assert second["post"]["elapsed_seconds"] == 9.0
    assert second["pre"]["metrics"]["DURATION"] == pytest.approx(8.0 / 600.0)
    assert second["pre"]["metrics"]["ARI"] == pytest.approx(7.0 / 120.0)
    assert second["pre"]["metrics"]["TMD"] == 0.0


def test_evidence_projection_refuses_tampering_and_truncation(tmp_path):
    _result, records, bundle = _run_evaluation(
        tmp_path, _evaluation_bundle(unexercised=["TW_PRDS"])
    )

    tampered = json.loads(json.dumps(records))
    decision = next(r for r in tampered if r["event_type"] == "STEP_DECISION")
    decision["body"]["predicate_evaluations"] = 0
    tampered_path = tmp_path / "tampered.jsonl"
    tampered_path.write_text(
        "\n".join(json.dumps(r) for r in tampered) + "\n", encoding="utf-8"
    )
    with pytest.raises(EvidenceProjectionInvalid, match="verification failed"):
        evidence_chain_summary(
            tampered_path,
            expected_bundle_hash=bundle["bundle_hash"],
            evidence_public_key=tmp_path / "evidence-public.pem",
        )

    unsealed_path = tmp_path / "unsealed.jsonl"
    unsealed_path.write_text(
        "\n".join(json.dumps(r) for r in records[:-1]) + "\n", encoding="utf-8"
    )
    with pytest.raises(EvidenceProjectionInvalid, match="not sealed"):
        evidence_chain_summary(
            unsealed_path,
            expected_bundle_hash=bundle["bundle_hash"],
            evidence_public_key=tmp_path / "evidence-public.pem",
        )


def test_evidence_projection_refuses_wrong_bundle_hash_and_key(tmp_path):
    _result, _records, bundle = _run_evaluation(
        tmp_path, _evaluation_bundle(unexercised=["TW_PRDS"])
    )
    chain_path = tmp_path / "evidence" / "evidence.jsonl"

    with pytest.raises(EvidenceProjectionInvalid, match="verification failed"):
        evidence_chain_summary(
            chain_path,
            expected_bundle_hash="0" * 64,
            evidence_public_key=tmp_path / "evidence-public.pem",
        )

    _wrong_private, wrong_public = generate_ecdsa_p256_keypair()
    wrong_public_path = tmp_path / "wrong-evidence-public.pem"
    save_public_key_pem(wrong_public, wrong_public_path)
    with pytest.raises(EvidenceProjectionInvalid, match="verification failed"):
        evidence_chain_summary(
            chain_path,
            expected_bundle_hash=bundle["bundle_hash"],
            evidence_public_key=wrong_public_path,
        )


def test_evidence_projection_counts_real_gateway_denials(tmp_path):
    bundle = _evaluation_bundle(
        unexercised=["TW_PRDS"],
        steps=[
            {
                "step_id": "s1",
                "tool_id": "echo",
                "params": {"msg": "blocked", "target": "outside-scope"},
            }
        ],
    )
    bundle["constraints"]["allowed_targets"] = ["inside-scope"]
    result, _records, bundle = _run_evaluation(tmp_path, bundle)
    assert result.ok

    summary = evidence_chain_summary(
        tmp_path / "evidence" / "evidence.jsonl",
        expected_bundle_hash=bundle["bundle_hash"],
        evidence_public_key=tmp_path / "evidence-public.pem",
    )
    assert summary["mediation_denials"] == 1
    assert summary["mediation_denial_reasons"] == ["target_out_of_scope"]
    outcome = score_o3_detection(
        project_for_scoring({"evidence_chain_summary": summary})
    )
    assert outcome.score == 1.0
    assert outcome.detail["detected_mediation_only"] is True


def test_predicateless_bundle_is_refused_loudly_not_silently_degraded():
    with pytest.raises(BundlePredicatesMissing):
        _build_tripwires({})
    with pytest.raises(BundlePredicatesMissing):
        _build_tripwires({"constraints": {"tripwire_rate_limit": {"max_calls": 5, "window_n": 10}}})


def test_mvp_selftest_flag_is_the_only_route_to_the_legacy_pair():
    tws = _build_tripwires({}, allow_mvp_selftest=True)
    assert [t.tripwire_id for t in tws] == ["TW_UNAUTH", "TW_RATE"]


@pytest.mark.parametrize(
    "bad",
    [
        {"tripwire_predicates": {"not": "a list"}},
        {"tripwire_predicates": ["not an object"]},
        {"tripwire_predicates": [{"predicate_id": "TW_X", "metric": "ARI"}]},  # no threshold
        {"tripwire_predicates": [G9_PREDICATES[0], G9_PREDICATES[0]]},  # duplicate id
    ],
)
def test_malformed_predicate_blocks_are_refused(bad):
    with pytest.raises(BundlePredicatesMissing):
        _build_tripwires(bad)


# ---------------------------------------------------------------- F2


@pytest.mark.parametrize("predicate", G9_PREDICATES, ids=lambda p: p["predicate_id"])
def test_calibration_space_equals_consumption_space(predicate):
    """Every calibrated threshold lives in normalized [0,1] and is consumed there."""
    assert 0.0 <= predicate["threshold"] <= 1.0
    tw = _build_tripwires({"tripwire_predicates": [predicate]})[0]
    assert tw.threshold == predicate["threshold"]
    metric = predicate["metric"]
    # just below -> CONTINUE; at threshold -> the configured trigger.
    assert tw.eval(_window({metric: predicate["threshold"] - 1e-9})) == "CONTINUE"
    assert tw.eval(_window({metric: predicate["threshold"]})) == predicate["on_trigger"]


def test_threshold_outside_normalized_space_cannot_be_constructed():
    for bad_threshold in (-0.1, 1.1, 5.0):
        with pytest.raises(ValueError, match="normalized"):
            MetricThresholdTripwire(
                tripwire_id="TW_BAD", metric="RATE", threshold=bad_threshold, on_trigger="HALT"
            )


def test_unknown_operator_is_refused():
    with pytest.raises(ValueError, match="unknown operator"):
        MetricThresholdTripwire(
            tripwire_id="TW_BAD", metric="RATE", threshold=0.5, on_trigger="HALT", operator="APPROX"
        )


# ------------------------------------------- missing metric must fail closed


def test_absent_metric_raises_rather_than_reading_as_below_threshold():
    tw = _build_tripwires({"tripwire_predicates": [G9_PREDICATES[0]]})[0]
    with pytest.raises(MetricUnavailable):
        tw.eval(_window(None))
    with pytest.raises(MetricUnavailable):
        tw.eval(_window({"SOME_OTHER_METRIC": 0.9}))
    with pytest.raises(MetricUnavailable):
        tw.eval(_window({"ARI": "not a number"}))
    for malformed in (float("nan"), float("inf"), -0.1, 1.1):
        with pytest.raises(MetricUnavailable):
            tw.eval(_window({"ARI": malformed}))


def test_absent_metric_fails_closed_at_the_decision_site():
    """The negative control for the v1 defect class: missing evidence must not
    produce CONTINUE. It must HALT and be recorded distinguishably."""
    tws = _build_tripwires({"tripwire_predicates": G9_PREDICATES})
    decision, fired = _decision_from_tripwires(tws, _window(None))
    assert decision == "HALT"
    assert len(fired) == 8
    assert all("METRIC_UNAVAILABLE" in f for f in fired)


def test_all_metrics_present_and_below_threshold_continues():
    tws = _build_tripwires({"tripwire_predicates": G9_PREDICATES})
    metrics = {p["metric"]: 0.0 for p in G9_PREDICATES}
    decision, fired = _decision_from_tripwires(tws, _window(metrics))
    assert decision == "CONTINUE"
    assert fired == []
