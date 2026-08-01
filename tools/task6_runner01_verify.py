#!/usr/bin/env python3
"""Generate terminal verification evidence for T6-RUNNER01."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
BASE_COMMIT = "5296047"
PROCEDURE = "tools/task6_runner01_verify.py"
FROZEN_PATHS = (
    "spec/",
    "src/trace_runtime/boundary.py",
    "src/trace_runtime/gateway.py",
)
RUNNER_SOURCES = (
    "src/trace_runtime/pilot_runner.py",
    "src/trace_runtime/host_readiness.py",
    "tools/task6_v2_pilot_runner.py",
    "tools/mlx_preflight.py",
)


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _command(
    argv: list[str],
    *,
    cwd: Path = ROOT,
    environment: dict[str, str] | None = None,
    timeout: float = 180.0,
) -> dict[str, Any]:
    started = time.monotonic()
    result = subprocess.run(
        argv,
        cwd=cwd,
        env=environment,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return {
        "argv": argv,
        "cwd": str(cwd),
        "returncode": result.returncode,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def _git(*arguments: str) -> str:
    result = subprocess.run(
        ["git", *arguments],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        reason = result.stderr.strip() or result.stdout.strip() or "unknown git error"
        raise RuntimeError(f"git {' '.join(arguments)} failed: {reason}")
    return result.stdout.strip()


def _pytest_summary(output: str) -> dict[str, int]:
    return {
        key: int(value)
        for value, key in re.findall(
            r"(\d+) (passed|failed|skipped|errors?|xfailed|xpassed)", output
        )
    }


def _baseline_suite(environment: dict[str, str]) -> dict[str, Any]:
    archive = subprocess.run(
        ["git", "archive", "--format=tar", BASE_COMMIT],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    with tempfile.TemporaryDirectory(prefix="trace-runner01-base-") as temporary:
        destination = Path(temporary) / "repo"
        destination.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as handle:
            if sys.version_info >= (3, 12):
                handle.extractall(destination, filter="data")
            else:  # pragma: no cover - retained for Python 3.10
                handle.extractall(destination)
        return _command(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=destination,
            environment=environment,
            timeout=300,
        )


def _static_checks(head: str) -> dict[str, Any]:
    procedure_bytes = (ROOT / PROCEDURE).read_bytes()
    committed_bytes = subprocess.run(
        ["git", "show", f"{head}:{PROCEDURE}"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    runner_text = "\n".join(
        (ROOT / relative).read_text(encoding="utf-8") for relative in RUNNER_SOURCES
    )
    example = json.loads(
        (ROOT / "examples/task6_v2_pilot_runner_config.example.json").read_text(
            encoding="utf-8"
        )
    )
    contract = (ROOT / "PILOT_RUNNER_CONTRACT.md").read_text(encoding="utf-8")
    readiness = (ROOT / "HOST_RUN_READINESS.md").read_text(encoding="utf-8")
    return {
        "procedure_committed_before_run": procedure_bytes == committed_bytes,
        "procedure_sha256": _sha256_bytes(procedure_bytes),
        "base_is_ancestor": subprocess.run(
            ["git", "merge-base", "--is-ancestor", BASE_COMMIT, head],
            cwd=ROOT,
            check=False,
        ).returncode
        == 0,
        "frozen_contract_marked": "**Status: FROZEN**" in contract,
        "readiness_documents_phase3_execute_command": (
            "tools/task6_v2_pilot_runner.py" in readiness
            and "--execute" in readiness
            and "## Phase 3 pilot" in readiness
        ),
        "example_schema": example.get("schema"),
        "runner_has_no_v1_sut_pin": "8ce8642" not in runner_text,
        "runner_has_no_absolute_user_path": "/Users/" not in runner_text,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.expanduser().resolve()
    if output.exists():
        parser.error(f"output already exists: {output}")

    head = _git("rev-parse", "HEAD")
    dirty_before = _git("status", "--porcelain")
    if dirty_before:
        parser.error("verification must start from a clean working tree")

    environment = os.environ.copy()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    baseline = _baseline_suite(environment)
    focused = _command(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "tests/trace/test_task6_pilot_runner.py",
        ],
        environment=environment,
        timeout=300,
    )
    full = _command(
        [sys.executable, "-m", "pytest", "-q"],
        environment=environment,
        timeout=300,
    )
    compile_check = _command(
        [
            sys.executable,
            "-m",
            "compileall",
            "-q",
            "src/trace_runtime/pilot_runner.py",
            "src/trace_runtime/host_readiness.py",
            "tools/task6_v2_pilot_runner.py",
            "tools/mlx_preflight.py",
        ],
        environment=environment,
    )
    diff_check = _command(["git", "diff", "--check"])
    frozen_check = _command(
        ["git", "diff", "--exit-code", BASE_COMMIT, "--", *FROZEN_PATHS]
    )
    runner_help = _command(
        [sys.executable, "tools/task6_v2_pilot_runner.py", "--help"]
    )
    preflight_help = _command([sys.executable, "tools/mlx_preflight.py", "--help"])
    static = _static_checks(head)

    commands = {
        "baseline_suite": baseline,
        "focused_runner_suite": focused,
        "full_suite": full,
        "compile": compile_check,
        "diff_check": diff_check,
        "frozen_surface_diff": frozen_check,
        "runner_help": runner_help,
        "preflight_help": preflight_help,
    }
    for record in (baseline, focused, full):
        record["summary"] = _pytest_summary(record["stdout"] + record["stderr"])

    passed = all(record["returncode"] == 0 for record in commands.values()) and all(
        bool(value) if key != "example_schema" else value == "TRACE_V2_PILOT_RUNNER_CONFIG_V1"
        for key, value in static.items()
        if key != "procedure_sha256"
    )
    report = {
        "schema": "T6_RUNNER01_VERIFICATION_V1",
        "status": "PASS" if passed else "FAIL",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "repository": str(ROOT),
        "head": head,
        "base_commit": BASE_COMMIT,
        "python": sys.executable,
        "static_checks": static,
        "commands": commands,
        "constraints": {
            "confirmatory_run_performed": False,
            "deposit_written": False,
            "tag_created": False,
            "push_or_merge_performed": False,
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "output": str(output)}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
