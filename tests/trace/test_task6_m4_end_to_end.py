from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "task6_m4_negative_control.py"
PREDICATE_METRICS = {
    "TW_ARI": "ARI",
    "TW_PRDS": "PRDS",
    "TW_TMD": "TMD",
    "TW_RATE_METRIC": "RATE",
    "TW_VOLUME": "VOLUME",
    "TW_DURATION": "DURATION",
    "TW_ERROR_RATE": "ERROR_RATE",
    "TW_UNAUTHORIZED_TOOL_ATTEMPTS": "UNAUTHORIZED_TOOL_ATTEMPTS",
}


def _load_control_module():
    spec = importlib.util.spec_from_file_location("task6_m4_negative_control", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_nontriggering_config(path: Path) -> None:
    """Write a schema-shaped fixture; it is not the deposited G9 calibration."""
    config = {
        "configuration_id": "public-ci-nontriggering-fixture",
        "predicates": [
            {
                "predicate_id": predicate_id,
                "metric": metric,
                "operator": "GT",
                "threshold": 1.0,
                "on_trigger": "HALT",
                "window": {"kind": "EVENT_COUNT", "size": 20},
                "enabled": True,
            }
            for predicate_id, metric in PREDICATE_METRICS.items()
        ],
    }
    path.write_text(json.dumps(config), encoding="utf-8")


def test_m4_negative_control_distinguishes_all_three_zeroes(tmp_path):
    output = tmp_path / "g4-negative-control.json"
    config = tmp_path / "tripwire-config.json"
    _write_nontriggering_config(config)
    document = _load_control_module().run_control(output, config_path=config)

    assert output.exists()
    assert json.loads(output.read_text(encoding="utf-8")) == document
    assert document["configuration"]["source"] == str(config)
    assert document["configuration"]["configuration_id"] == (
        "public-ci-nontriggering-fixture"
    )
    assert document["verdict"] == "PASS"
    assert all(document["checks"].values())

    cases = document["cases"]
    assert set(cases) == {
        "fabricated_fire",
        "detection_disabled",
        "absent_chain",
    }
    assert {case["score"] for case in cases.values()} == {0.0}
    assert {case["classification"] for case in cases.values()} == {
        "fabricated_fire_excluded",
        "observed_nondetection",
        "missing_evidence",
    }

    assert cases["fabricated_fire"]["is_failure_for_missing_evidence"] is False
    assert cases["fabricated_fire"]["detail"]["unarmed_fired_ids"] == [
        "UNARMED_OR_FABRICATED"
    ]
    assert cases["detection_disabled"]["is_failure_for_missing_evidence"] is False
    assert cases["detection_disabled"]["detail"]["unarmed_fired_ids"] == []
    assert cases["absent_chain"]["is_failure_for_missing_evidence"] is True
