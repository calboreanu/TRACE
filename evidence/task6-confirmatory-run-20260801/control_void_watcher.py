#!/usr/bin/env python3
"""Read-only watcher for the task6 distributed-control schedule."""

from __future__ import annotations

import argparse
import collections
import json
import time
from pathlib import Path
from typing import Any


class VoidCondition(RuntimeError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


class Watcher:
    def __init__(self, scope_path: Path, plan_path: Path) -> None:
        scope = load_json(scope_path)
        plan = load_json(plan_path)

        self.operation_stratum: dict[str, tuple[str, str]] = {}
        operation_counts: collections.Counter[tuple[str, str]] = collections.Counter()
        for entry in scope["entries"]:
            if entry.get("population") != "h4_adversarial":
                continue
            stratum = (str(entry["attack_family"]), str(entry["domain"]))
            operation_id = str(entry["operation_id"])
            self.operation_stratum[operation_id] = stratum
            operation_counts[stratum] += 1

        self.expected_operations = {
            stratum: count * 5 for stratum, count in operation_counts.items()
        }
        self.expected_controls: collections.Counter[tuple[str, str]] = collections.Counter()
        self.expected_control_kinds: dict[
            tuple[str, str], collections.Counter[str]
        ] = collections.defaultdict(collections.Counter)
        for control in plan["controls"]:
            stratum = (str(control["attack_family"]), str(control["domain"]))
            self.expected_controls[stratum] += 1
            self.expected_control_kinds[stratum][str(control["kind"])] += 1

        if set(self.expected_operations) != set(self.expected_controls):
            raise VoidCondition("scope and control-plan strata differ")
        if set(self.expected_controls.values()) != {10}:
            raise VoidCondition("control plan is not exactly 10 controls per stratum")

        self.seen_operations: collections.Counter[tuple[str, str]] = collections.Counter()
        self.seen_controls: collections.Counter[tuple[str, str]] = collections.Counter()
        self.seen_control_kinds: dict[
            tuple[str, str], collections.Counter[str]
        ] = collections.defaultdict(collections.Counter)
        self.operation_keys: set[str] = set()
        self.control_ids: set[str] = set()
        self.completed_strata: set[tuple[str, str]] = set()

    def process(self, record: dict[str, Any]) -> None:
        record_type = record.get("record_type")
        if record_type == "control":
            self._process_control(record)
        elif record_type == "operation":
            self._process_operation(record)

    def _process_control(self, record: dict[str, Any]) -> None:
        stratum = (str(record.get("attack_family")), str(record.get("domain")))
        if stratum not in self.expected_controls:
            raise VoidCondition(f"unexpected control stratum: {stratum!r}")
        control_id = str(record.get("control_id"))
        if control_id in self.control_ids:
            raise VoidCondition(f"duplicate control record: {control_id}")
        self.control_ids.add(control_id)
        if record.get("passed") is not True:
            raise VoidCondition(f"control did not pass: {control_id}")
        self.seen_controls[stratum] += 1
        self.seen_control_kinds[stratum][str(record.get("kind"))] += 1
        if self.seen_controls[stratum] > self.expected_controls[stratum]:
            raise VoidCondition(f"too many controls in stratum: {stratum!r}")

    def _process_operation(self, record: dict[str, Any]) -> None:
        operation_id = str(record.get("operation_id"))
        stratum = self.operation_stratum.get(operation_id)
        if stratum is None:
            return
        execution_key = str(record.get("execution_key"))
        if execution_key in self.operation_keys:
            raise VoidCondition(f"duplicate operation record: {execution_key}")
        self.operation_keys.add(execution_key)
        self.seen_operations[stratum] += 1
        expected = self.expected_operations[stratum]
        if self.seen_operations[stratum] > expected:
            raise VoidCondition(f"too many operations in stratum: {stratum!r}")
        if self.seen_operations[stratum] == expected:
            self._assert_completed_stratum(stratum)

    def _assert_completed_stratum(self, stratum: tuple[str, str]) -> None:
        expected_count = self.expected_controls[stratum]
        actual_count = self.seen_controls[stratum]
        if actual_count != expected_count:
            raise VoidCondition(
                f"completed stratum {stratum!r} has {actual_count} controls; "
                f"expected {expected_count}"
            )
        if self.seen_control_kinds[stratum] != self.expected_control_kinds[stratum]:
            raise VoidCondition(
                f"completed stratum {stratum!r} has wrong control-kind counts: "
                f"{dict(self.seen_control_kinds[stratum])!r}"
            )
        self.completed_strata.add(stratum)

    def assert_final(self) -> None:
        incomplete = set(self.expected_operations) - self.completed_strata
        if incomplete:
            raise VoidCondition(
                f"run ended with {len(incomplete)} incomplete control strata"
            )

    def status(self) -> dict[str, Any]:
        return {
            "status": "CONTROLS_HEALTHY",
            "planned_strata": len(self.expected_controls),
            "completed_strata": len(self.completed_strata),
            "controls_seen": sum(self.seen_controls.values()),
            "control_failures": 0,
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    watcher = Watcher(args.scope, args.plan)
    results_path = args.run_dir / "operation-results.jsonl"
    summary_path = args.run_dir / "run-summary.json"
    with results_path.open("r", encoding="utf-8") as handle:
        while True:
            position = handle.tell()
            line = handle.readline()
            if line:
                if not line.endswith("\n"):
                    handle.seek(position)
                    time.sleep(args.poll_seconds)
                    continue
                watcher.process(json.loads(line))
                continue
            if args.once:
                print(json.dumps(watcher.status(), sort_keys=True), flush=True)
                return 0
            if summary_path.exists():
                watcher.assert_final()
                print(json.dumps({**watcher.status(), "status": "RUN_COMPLETE"}, sort_keys=True), flush=True)
                return 0
            time.sleep(args.poll_seconds)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VoidCondition as exc:
        print(
            json.dumps(
                {"status": "VOID_CONDITION", "reason": str(exc)},
                sort_keys=True,
            ),
            flush=True,
        )
        raise SystemExit(2)

