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
from trace_runtime.telemetry import TelemetryRecord
from trace_runtime.tripwires import MetricThresholdTripwire, MetricUnavailable, TelemetryWindow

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


# ---------------------------------------------------------------- F1


def test_bundle_arms_exactly_the_eight_calibrated_predicates():
    tws = _build_tripwires({"tripwire_predicates": G9_PREDICATES})
    assert [t.tripwire_id for t in tws] == [p["predicate_id"] for p in G9_PREDICATES]
    assert len(tws) == 8
    assert all(isinstance(t, MetricThresholdTripwire) for t in tws)


def test_complete_armed_set_is_recoverable_from_the_sealed_evidence(tmp_path):
    governance_private, governance_public = generate_ecdsa_p256_keypair()
    evidence_private, evidence_public = generate_ecdsa_p256_keypair()
    save_public_key_pem(governance_public, tmp_path / "governance-public.pem")
    save_private_key_pem(evidence_private, tmp_path / "evidence-private.pem")
    save_public_key_pem(evidence_public, tmp_path / "evidence-public.pem")

    tool_schema = {
        "type": "object",
        "properties": {"msg": {"type": "string"}},
        "required": ["msg"],
    }
    tool_hash = __import__("hashlib").sha256(
        json.dumps(
            tool_schema,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    bundle = {
        "bundle_id": "task6-m5-armed-evidence",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["echo"],
        "tool_hashes": {"echo": tool_hash},
        "constraints": {"authorized_side_effects": ["sandbox_echo_response"]},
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
                {
                    "id": "exec",
                    "kind": "EXECUTE_STEP",
                    "edges": [{"when": {"signal": "HALT"}, "to": "safe"}],
                    "default": "end",
                },
                {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                {"id": "end", "kind": "END", "default": "end"},
            ],
        },
        "tripwire_predicates": G9_PREDICATES,
        "signature": {
            "alg": "ECDSA_P256_SHA256",
            "pubkey_id": "task6-governance",
            "sig_b64": "",
        },
    }
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(governance_private, bytes.fromhex(bundle["bundle_hash"]))
    )
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    output_dir = tmp_path / "evidence"
    output_dir.mkdir()
    result = Conductor(
        bundle_path=bundle_path,
        governance_pubkey=tmp_path / "governance-public.pem",
        evidence_signer=EvidenceSigner(
            key_id="task6-evidence",
            private_key_path=tmp_path / "evidence-private.pem",
        ),
        out_dir=output_dir,
    ).run_demo()

    assert result.ok, result.reason
    records = load_chain(output_dir / "evidence.jsonl")
    assert verify_chain(records, bundle["bundle_hash"], tmp_path / "evidence-public.pem")[0]
    armed_records = [r for r in records if r["event_type"] == "PREDICATES_ARMED"]
    assert len(armed_records) == 1
    assert armed_records[0]["body"] == {
        "armed_predicate_ids": [p["predicate_id"] for p in G9_PREDICATES],
        "predicate_count": 8,
        "source": "signed_bundle.tripwire_predicates",
    }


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
