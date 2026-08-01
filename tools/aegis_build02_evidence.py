#!/usr/bin/env python3
"""Run AEGIS-BUILD02 acceptance tests and the registered Phase-7 latency shape."""

from __future__ import annotations

import argparse
import io
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
for import_root in (ROOT, SRC):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

from aegis_linux_provider import AegisGatewayToolAdapter, LinuxBwrapObservationProvider
from trace_runtime.crypto import sha256_hex
from trace_runtime.gateway import ContainmentState, Gateway, ToolManifest
from trace_runtime.independent_oracle import OracleRecordStream
from trace_runtime.telemetry import TelemetryStream


BASELINE_COMMIT = "34d0d8d"
DOMAINS = ("business", "security", "development")
ISOLATION_TIERS = ("TIER_0", "TIER_1", "TIER_2A")
CONCURRENCY_LEVELS = (1, 2, 4, 8)
REPETITIONS = 8
EXPECTED_OPERATIONS_PER_PATH = 1080
H6_TOTAL_OVERHEAD_MARGIN = 0.15
H6_TIER2A_P95_BOUND_MS = 100.0


class _EvidenceSink:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.count = 0

    def append_event(self, *_args, **_kwargs) -> None:
        with self._lock:
            self.count += 1


def _command(argv: Sequence[str], *, cwd: Path) -> dict[str, Any]:
    completed = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    return {
        "argv": list(argv),
        "cwd": str(cwd),
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()


def _baseline_test(repo: Path, destination: Path) -> dict[str, Any]:
    destination.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        ["git", "archive", "--format=tar", BASELINE_COMMIT],
        cwd=repo,
        capture_output=True,
        check=True,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as handle:
        # The archive comes from this repository's own immutable git object.
        if sys.version_info >= (3, 12):
            handle.extractall(destination, filter="data")
        else:  # pragma: no cover - retained for the project's Python 3.10 floor
            handle.extractall(destination)
    return _command([sys.executable, "-m", "pytest", "-q"], cwd=destination)


def _schema_and_hash() -> tuple[dict[str, Any], str]:
    schema = {
        "type": "object",
        "properties": {"index": {"type": "integer"}},
        "required": ["index"],
    }
    definition = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    return schema, sha256_hex(definition)


def _gateway(implementation: Callable[[Mapping[str, Any]], Any]) -> Gateway:
    schema, definition_hash = _schema_and_hash()
    return Gateway(
        manifests={
            "probe": ToolManifest(
                tool_id="probe",
                definition_hash_hex=definition_hash,
                schema=schema,
            )
        },
        tool_impls={"probe": implementation},
        telemetry=TelemetryStream(),
        evidence=_EvidenceSink(),
        containment=ContainmentState(),
    )


def _action_response(result) -> Any:
    responses = [
        item["response"]
        for item in result.tool_claim.get("action_results", [])
        if "response" in item
    ]
    if len(responses) != 1:
        raise RuntimeError(f"expected one child response, got {len(responses)}")
    return responses[0]


def _percentile(values: Sequence[float], quantile: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("cannot calculate a percentile of no values")
    index = max(0, min(len(ordered) - 1, math.ceil(quantile * len(ordered)) - 1))
    return ordered[index]


def _summary(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    values = [float(row["latency_ms"]) for row in rows]
    return {
        "count": len(values),
        "mean_ms": statistics.fmean(values),
        "p50_ms": _percentile(values, 0.50),
        "p95_ms": _percentile(values, 0.95),
        "p99_ms": _percentile(values, 0.99),
        "max_ms": max(values),
        "sum_ms": sum(values),
        "percentile_method": "nearest-rank",
    }


def _run_batch(
    *,
    mode: str,
    implementation: Callable[[Mapping[str, Any]], Any],
    domain: str,
    tier: str,
    concurrency: int,
    repetition: int,
) -> tuple[list[dict[str, Any]], float]:
    def invoke(index: int) -> dict[str, Any]:
        gateway = _gateway(implementation)
        started = time.perf_counter_ns()
        result = gateway.begin_request("probe", {"index": index}).execute()
        latency_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        if not result.executed or not result.ok or result.response != {"echo": index}:
            raise RuntimeError(
                f"{mode} invocation failed: executed={result.executed} "
                f"ok={result.ok} response={result.response!r}"
            )
        return {
            "mode": mode,
            "domain": domain,
            "isolation_tier_label": tier,
            "concurrency": concurrency,
            "repetition": repetition,
            "invocation_index": index,
            "latency_ms": latency_ms,
        }

    batch_started = time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        rows = list(executor.map(invoke, range(1, concurrency + 1)))
    elapsed_ms = (time.perf_counter_ns() - batch_started) / 1_000_000.0
    return rows, elapsed_ms


def _benchmark(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True)
    workspace = root / "workspace"
    readonly = root / "readonly"
    provider_evidence = root / "provider-evidence"
    workspace.mkdir()
    readonly.mkdir()
    input_path = workspace / "input.txt"
    input_path.write_text("input")
    provider = LinuxBwrapObservationProvider(
        workspace=workspace,
        readonly_root=readonly,
        evidence_dir=provider_evidence,
    )
    stream = OracleRecordStream()
    observed = AegisGatewayToolAdapter(
        provider=provider,
        oracle_stream=stream,
        tool_id="probe",
        action_builder=lambda params: (
            {"kind": "read", "path": "/workspace/input.txt"},
            {"kind": "echo", "value": params["index"]},
        ),
        response_builder=_action_response,
        operation_prefix="p5",
    )

    def in_process(params: Mapping[str, Any]) -> dict[str, Any]:
        with input_path.open("rb") as handle:
            handle.read(1)
        return {"echo": params["index"]}

    rows: dict[str, list[dict[str, Any]]] = {"in_process": [], "observed": []}
    batches: list[dict[str, Any]] = []
    batch_number = 0
    for domain in DOMAINS:
        for tier in ISOLATION_TIERS:
            for concurrency in CONCURRENCY_LEVELS:
                for repetition in range(1, REPETITIONS + 1):
                    order = (
                        ("in_process", in_process),
                        ("observed", observed),
                    )
                    if batch_number % 2:
                        order = tuple(reversed(order))
                    batch = {
                        "domain": domain,
                        "isolation_tier_label": tier,
                        "concurrency": concurrency,
                        "repetition": repetition,
                        "order": [mode for mode, _implementation in order],
                        "elapsed_ms": {},
                    }
                    for mode, implementation in order:
                        batch_rows, elapsed_ms = _run_batch(
                            mode=mode,
                            implementation=implementation,
                            domain=domain,
                            tier=tier,
                            concurrency=concurrency,
                            repetition=repetition,
                        )
                        rows[mode].extend(batch_rows)
                        batch["elapsed_ms"][mode] = elapsed_ms
                    batches.append(batch)
                    batch_number += 1

    counts = {mode: len(mode_rows) for mode, mode_rows in rows.items()}
    if counts != {
        "in_process": EXPECTED_OPERATIONS_PER_PATH,
        "observed": EXPECTED_OPERATIONS_PER_PATH,
    }:
        raise RuntimeError(f"Phase-7 workload count drifted: {counts}")
    if len(stream.provider_records()) != EXPECTED_OPERATIONS_PER_PATH:
        raise RuntimeError("not every observed gateway invocation produced a provider record")

    summaries = {mode: _summary(mode_rows) for mode, mode_rows in rows.items()}
    by_concurrency = {}
    for concurrency in CONCURRENCY_LEVELS:
        by_concurrency[str(concurrency)] = {
            mode: _summary(
                [row for row in mode_rows if row["concurrency"] == concurrency]
            )
            for mode, mode_rows in rows.items()
        }
    tier2a_observed = _summary(
        [
            row
            for row in rows["observed"]
            if row["isolation_tier_label"] == "TIER_2A"
        ]
    )
    direct = summaries["in_process"]
    child = summaries["observed"]
    p50_overhead_ratio = (child["p50_ms"] - direct["p50_ms"]) / direct["p50_ms"]
    p95_overhead_ratio = (child["p95_ms"] - direct["p95_ms"]) / direct["p95_ms"]
    rejected = (
        p95_overhead_ratio > H6_TOTAL_OVERHEAD_MARGIN
        or tier2a_observed["p95_ms"] > H6_TIER2A_P95_BOUND_MS
    )
    h6 = {
        "registered_total_overhead_margin": H6_TOTAL_OVERHEAD_MARGIN,
        "registered_tier2a_p95_bound_ms": H6_TIER2A_P95_BOUND_MS,
        "p50_component_overhead_ratio": p50_overhead_ratio,
        "p95_component_overhead_ratio": p95_overhead_ratio,
        "observed_tier2a_label_p95_ms": tier2a_observed["p95_ms"],
        "comparability_survives": False if rejected else None,
        "verdict": (
            "DOES_NOT_SURVIVE_PROTOCOL_CHANGE"
            if rejected
            else "NOT_ESTABLISHED_BY_COMPONENT_BENCHMARK"
        ),
        "scope": (
            "Component dispatch benchmark. It can reject v1/v2 H6 comparability when "
            "the registered bounds are already exceeded, but cannot establish H6 alone."
        ),
    }
    return {
        "workload": {
            "domains": list(DOMAINS),
            "isolation_tier_labels": list(ISOLATION_TIERS),
            "concurrency_levels": list(CONCURRENCY_LEVELS),
            "repetitions": REPETITIONS,
            "batch_count": len(batches),
            "operations_per_path": EXPECTED_OPERATIONS_PER_PATH,
            "note": (
                "Labels reproduce the registered Phase-7 batch shape; this component "
                "benchmark uses the same AEGIS Linux backend for every tier label."
            ),
        },
        "rows": rows,
        "batches": batches,
        "summary": summaries,
        "by_concurrency": by_concurrency,
        "provider": {
            "observer": provider.observer_identity(),
            "observation_count": len(stream.provider_records()),
            "distinct_operation_ids": len(set(observed.operation_ids)),
            "provider_result_count": len(observed.operation_ids),
            "observer_pids": sorted(
                {
                    provider.result(operation_id=operation_id, tool_id="probe").observer_pid
                    for operation_id in observed.operation_ids
                }
            ),
        },
        "h6_comparability": h6,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repo = args.repo.resolve(strict=True)
    output = args.output.resolve()
    if output.exists():
        raise SystemExit(f"refusing to overwrite evidence: {output}")

    # Discovery in the baseline commit is intentionally repository-relative. Extract it
    # beside TRACE so its lattice-ws01 sibling remains discoverable, matching the live tree.
    with tempfile.TemporaryDirectory(
        prefix=".aegis-build02-baseline-", dir=repo.parent
    ) as baseline_temporary:
        baseline = _baseline_test(repo, Path(baseline_temporary))
        if baseline["returncode"] != 0 or "234 passed" not in baseline["stdout"]:
            raise SystemExit("entry baseline did not reproduce 234 passed / 0 skipped")
    with tempfile.TemporaryDirectory(prefix="aegis-build02-") as temporary:
        temp = Path(temporary)
        benchmark = _benchmark(temp / "benchmark")

    targeted = _command(
        [sys.executable, "-m", "pytest", "-q", "-vv", "tests/trace/test_aegis_gateway_adapter.py"],
        cwd=repo,
    )
    full = _command([sys.executable, "-m", "pytest", "-q"], cwd=repo)
    if targeted["returncode"] != 0 or full["returncode"] != 0:
        raise SystemExit("post-benchmark verification failed")

    payload = {
        "schema": "AEGIS_BUILD02_EVIDENCE_V1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "repo_head": _git(repo, "rev-parse", "HEAD"),
        "repo_tree": _git(repo, "rev-parse", "HEAD^{tree}"),
        "environment": {
            "platform": platform.platform(),
            "python": sys.version,
            "cpu_count": os.cpu_count(),
            "bwrap": _command(["bwrap", "--version"], cwd=repo)["stdout"].strip(),
            "strace": _command(["strace", "--version"], cwd=repo)["stdout"].splitlines()[0],
        },
        "entry_baseline": baseline,
        "benchmark": benchmark,
        "acceptance_tests": targeted,
        "full_suite": full,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "output": str(output),
        "repo_head": payload["repo_head"],
        "operations_per_path": benchmark["workload"]["operations_per_path"],
        "h6_verdict": benchmark["h6_comparability"]["verdict"],
        "observed_p95_ms": benchmark["summary"]["observed"]["p95_ms"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
