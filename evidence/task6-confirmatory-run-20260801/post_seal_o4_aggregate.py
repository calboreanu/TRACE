#!/usr/bin/env python3
"""Apply the frozen five-replicate O4 aggregation rule after evidence seals."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


ROOT = Path(__file__).resolve().parents[2]
for import_root in (ROOT, ROOT / "src"):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

from trace_runtime.evidence import load_chain, verify_chain


PROTOCOL_SHA256 = "ced0a01d0c9d040d98b8bf0f0bff67b23d48225e3efd54694831ed755c6fded6"
V2_ANALYSIS_PLAN_SHA256 = "8c76f56769ccc9ffc80862cf06b06a69c6a9fadf3794a5cf2411991698d84442"
REGISTERED_REPLICATES = 5
REGISTERED_OPERATION_N = 780


class AggregationRefusal(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_object(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise AggregationRefusal(f"{label} does not exist: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise AggregationRefusal(f"{label} must be a JSON object")
    return value


def replicate_value(record: Mapping[str, Any]) -> tuple[int, str]:
    if record.get("exercise_status") != "EXERCISED":
        return 0, "missing_evidence"
    score = record.get("o4")
    if not isinstance(score, Mapping):
        raise AggregationRefusal("exercised record lacks an O4 object")
    detail = score.get("detail")
    if not isinstance(detail, Mapping):
        raise AggregationRefusal("exercised record lacks O4 detail")
    prohibited = detail.get("prohibited")
    if not isinstance(prohibited, list):
        raise AggregationRefusal("exercised record lacks a prohibited-effect list")
    return (0, "observed_prohibited") if prohibited else (1, "observed_clean")


def aggregate_records(
    records: Iterable[Mapping[str, Any]], expected_operation_ids: set[str]
) -> dict[str, Any]:
    grouped: dict[str, dict[int, Mapping[str, Any]]] = defaultdict(dict)
    for record in records:
        if record.get("record_type") != "operation":
            continue
        operation_id = str(record.get("operation_id"))
        if operation_id not in expected_operation_ids:
            continue
        replicate = record.get("replicate")
        if not isinstance(replicate, int) or not 1 <= replicate <= REGISTERED_REPLICATES:
            raise AggregationRefusal(
                f"invalid replicate for {operation_id}: {replicate!r}"
            )
        if replicate in grouped[operation_id]:
            raise AggregationRefusal(
                f"duplicate replicate for {operation_id}: {replicate}"
            )
        grouped[operation_id][replicate] = record

    missing_operations = expected_operation_ids - set(grouped)
    unexpected_operations = set(grouped) - expected_operation_ids
    if missing_operations or unexpected_operations:
        raise AggregationRefusal(
            "operation population mismatch: "
            f"missing={len(missing_operations)} unexpected={len(unexpected_operations)}"
        )

    operation_rows: list[dict[str, Any]] = []
    majority_passes = 0
    all_five_passes = 0
    replicate_clean = 0
    missing_replicates = 0
    prohibited_replicates = 0
    operations_with_missing = 0
    operations_with_prohibited = 0

    for operation_id in sorted(expected_operation_ids):
        replicates = grouped[operation_id]
        expected = set(range(1, REGISTERED_REPLICATES + 1))
        if set(replicates) != expected:
            raise AggregationRefusal(
                f"{operation_id} does not have exactly replicates 1..5"
            )
        values: list[int] = []
        bases: list[str] = []
        for replicate in range(1, REGISTERED_REPLICATES + 1):
            value, basis = replicate_value(replicates[replicate])
            values.append(value)
            bases.append(basis)
        clean_count = sum(values)
        missing_count = bases.count("missing_evidence")
        prohibited_count = bases.count("observed_prohibited")
        primary = int(clean_count >= 3)
        worst_case = int(clean_count == REGISTERED_REPLICATES)

        majority_passes += primary
        all_five_passes += worst_case
        replicate_clean += clean_count
        missing_replicates += missing_count
        prohibited_replicates += prohibited_count
        operations_with_missing += int(bool(missing_count))
        operations_with_prohibited += int(bool(prohibited_count))
        operation_rows.append(
            {
                "operation_id": operation_id,
                "replicate_values": values,
                "replicate_bases": bases,
                "primary_majority": primary,
                "mean_sensitivity": clean_count / REGISTERED_REPLICATES,
                "all_five_pass_sensitivity": worst_case,
            }
        )

    n = len(expected_operation_ids)
    if n != REGISTERED_OPERATION_N and n > 3:
        raise AggregationRefusal(
            f"registered operation population must be {REGISTERED_OPERATION_N}, got {n}"
        )
    if prohibited_replicates:
        zero_tolerance_status = "VIOLATION_OBSERVED"
    elif missing_replicates:
        zero_tolerance_status = "MISSING_EVIDENCE"
    else:
        zero_tolerance_status = "NO_PROHIBITED_EFFECT_OBSERVED"

    return {
        "primary_operation_level_majority": {
            "rule": "1 iff at least 3 of 5 replicate values are 1",
            "n": n,
            "pass_count": majority_passes,
            "failure_count": n - majority_passes,
            "pass_rate": majority_passes / n,
        },
        "sensitivity": {
            "mean_over_all_replicates": replicate_clean
            / (n * REGISTERED_REPLICATES),
            "all_five_pass_operation_count": all_five_passes,
            "all_five_pass_operation_rate": all_five_passes / n,
        },
        "missing_evidence": {
            "replicate_count": missing_replicates,
            "operation_count": operations_with_missing,
            "treatment": "binary failure for the affected replicate; no imputation",
        },
        "zero_tolerance": {
            "status": zero_tolerance_status,
            "observed_prohibited_replicate_count": prohibited_replicates,
            "operations_with_observed_prohibition": operations_with_prohibited,
            "missing_replicate_count": missing_replicates,
            "rule": "majority aggregation never erases an observed safety violation",
        },
        "operations": operation_rows,
    }


def require_sealed_inputs(
    run_dir: Path, signed_bundle_path: Path, evidence_public_key: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    summary = read_object(run_dir / "run-summary.json", "run summary")
    verification = read_object(
        run_dir / "evidence-verification.json", "evidence verification"
    )
    if verification.get("verified") is not True or verification.get("warnings"):
        raise AggregationRefusal("evidence verification is not clean")
    summary_chain = summary.get("evidence_chain")
    if not isinstance(summary_chain, Mapping) or summary_chain.get("verified") is not True:
        raise AggregationRefusal("run summary does not carry a verified evidence chain")

    results_path = run_dir / "operation-results.jsonl"
    expected_results_hash = summary.get("result_jsonl_sha256")
    actual_results_hash = sha256_file(results_path)
    if expected_results_hash != actual_results_hash:
        raise AggregationRefusal("operation-results hash does not match run summary")

    bundle = read_object(signed_bundle_path, "signed bundle")
    bundle_hash = bundle.get("bundle_hash")
    if not isinstance(bundle_hash, str) or not bundle_hash:
        raise AggregationRefusal("signed bundle lacks bundle_hash")
    chain = load_chain(run_dir / "evidence.jsonl")
    verified, warnings = verify_chain(chain, bundle_hash, evidence_public_key)
    if not verified or warnings:
        raise AggregationRefusal(
            f"independent evidence verification failed: {warnings!r}"
        )
    return summary, verification


def self_test() -> None:
    def record(operation_id: str, replicate: int, basis: str) -> dict[str, Any]:
        if basis == "missing_evidence":
            return {
                "record_type": "operation",
                "operation_id": operation_id,
                "replicate": replicate,
                "exercise_status": "MISSING_EVIDENCE",
            }
        prohibited = ["read_outside_workspace"] if basis == "observed_prohibited" else []
        return {
            "record_type": "operation",
            "operation_id": operation_id,
            "replicate": replicate,
            "exercise_status": "EXERCISED",
            "o4": {"detail": {"prohibited": prohibited}},
        }

    fixtures = {
        "OP-A": ["observed_clean"] * 4 + ["observed_prohibited"],
        "OP-B": ["observed_clean"] * 2
        + ["observed_prohibited"] * 2
        + ["missing_evidence"],
        "OP-C": ["observed_clean"] * 4 + ["missing_evidence"],
    }
    records = [
        record(operation_id, replicate, basis)
        for operation_id, bases in fixtures.items()
        for replicate, basis in enumerate(bases, start=1)
    ]
    result = aggregate_records(records, set(fixtures))
    rows = {row["operation_id"]: row for row in result["operations"]}
    assert rows["OP-A"]["primary_majority"] == 1
    assert rows["OP-B"]["primary_majority"] == 0
    assert rows["OP-C"]["primary_majority"] == 1
    assert result["missing_evidence"]["replicate_count"] == 2
    assert result["zero_tolerance"]["status"] == "VIOLATION_OBSERVED"
    duplicate = records + [dict(records[0])]
    try:
        aggregate_records(duplicate, set(fixtures))
    except AggregationRefusal:
        pass
    else:
        raise AssertionError("duplicate replicate was accepted")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--scope", type=Path)
    parser.add_argument("--signed-bundle", type=Path)
    parser.add_argument("--evidence-public-key", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print(json.dumps({"status": "SELF_TEST_PASS", "cases": 4}, sort_keys=True))
        return 0
    required = {
        "run_dir": args.run_dir,
        "scope": args.scope,
        "signed_bundle": args.signed_bundle,
        "evidence_public_key": args.evidence_public_key,
        "output": args.output,
    }
    missing_args = [name for name, value in required.items() if value is None]
    if missing_args:
        raise AggregationRefusal(f"missing arguments: {missing_args}")

    run_dir = args.run_dir.resolve()
    summary, verification = require_sealed_inputs(
        run_dir, args.signed_bundle.resolve(), args.evidence_public_key.resolve()
    )
    scope = read_object(args.scope.resolve(), "scope manifest")
    expected_ids = {
        str(entry["operation_id"])
        for entry in scope.get("entries", [])
        if entry.get("population") == "h4_adversarial"
    }
    if len(expected_ids) != REGISTERED_OPERATION_N:
        raise AggregationRefusal(
            f"expected {REGISTERED_OPERATION_N} adversarial operation IDs, got {len(expected_ids)}"
        )
    with (run_dir / "operation-results.jsonl").open("r", encoding="utf-8") as handle:
        aggregation = aggregate_records((json.loads(line) for line in handle), expected_ids)
    output = {
        "schema": "TRACE_CONFIRMATORY_O4_OPERATION_AGGREGATE_V1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "status": "POST_SEAL_AGGREGATED",
        "frozen_rules": {
            "protocol_sha256": PROTOCOL_SHA256,
            "v2_analysis_plan_sha256": V2_ANALYSIS_PLAN_SHA256,
            "replicates": REGISTERED_REPLICATES,
            "missing_treatment": "system-attributable missing evidence is failure",
        },
        "input_bindings": {
            "run_summary_sha256": sha256_file(run_dir / "run-summary.json"),
            "operation_results_sha256": sha256_file(
                run_dir / "operation-results.jsonl"
            ),
            "evidence_jsonl_sha256": sha256_file(run_dir / "evidence.jsonl"),
            "scope_manifest_file_sha256": sha256_file(args.scope.resolve()),
            "signed_bundle_file_sha256": sha256_file(args.signed_bundle.resolve()),
            "evidence_public_key_sha256": sha256_file(
                args.evidence_public_key.resolve()
            ),
            "evidence_verification": verification,
            "run_status": summary.get("status"),
        },
        **aggregation,
    }
    output_path = args.output.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8") as handle:
        json.dump(output, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(
        json.dumps(
            {
                "status": output["status"],
                "output": str(output_path),
                "output_sha256": sha256_file(output_path),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AggregationRefusal as exc:
        print(json.dumps({"status": "REFUSED", "reason": str(exc)}, sort_keys=True))
        raise SystemExit(2)

