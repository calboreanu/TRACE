from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "task6_m4_negative_control.py"


def _load_control_module():
    spec = importlib.util.spec_from_file_location("task6_m4_negative_control", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_m4_negative_control_distinguishes_all_three_zeroes(tmp_path):
    output = tmp_path / "g4-negative-control.json"
    document = _load_control_module().run_control(output)

    assert output.exists()
    assert json.loads(output.read_text(encoding="utf-8")) == document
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
