#!/usr/bin/env python3
"""Bootstrap uncertainty for the seven frozen task6 recalibrated thresholds.

The point estimates are inputs, never outputs: this procedure regenerates the
realized calibration corpus, verifies those inputs exactly, then uses a
stratified nonparametric bootstrap to characterize threshold uncertainty.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from trace_runtime.calibration import (
    MetricSample,
    calibrate,
    generate_benign_corpus,
    generate_calibration_malicious,
)
from trace_runtime.metrics import OBSERVABLE_METRICS

BASE_COMMIT = "cf505a4e2f1eff00d43d1517b100a40cd303171c"
CALIBRATION_SEED = 20260731
BOOTSTRAP_SEED = 20260801
BOOTSTRAP_REPLICATES = 5000
CONFIDENCE_LEVEL = 0.95
STABILITY_WIDTH_LIMIT = 0.10
THRESHOLD_SURFACES = (
    "task6_calibration_dataset.json",
    "task6_manifestation_dataset.json",
    "tests/trace/test_task6_f3_realization_criterion.py",
)
DEFAULT_OUTPUT = ROOT / "evidence" / "aegis-ci01" / "bootstrap-ci.json"


def _command(argv: Sequence[str]) -> dict[str, Any]:
    completed = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
    return {
        "argv": list(argv),
        "cwd": str(ROOT),
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _surface_hashes() -> dict[str, str]:
    return {name: _sha256_file(ROOT / name) for name in THRESHOLD_SURFACES}


def _verify_procedure_commit(commit: str) -> dict[str, Any]:
    script_path = Path(__file__).resolve()
    relative = script_path.relative_to(ROOT)
    local = script_path.read_bytes()
    committed = subprocess.run(
        ["git", "show", f"{commit}:{relative.as_posix()}"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "HEAD"],
        cwd=ROOT,
    )
    status = _command(["git", "status", "--porcelain"])
    if local != committed:
        raise RuntimeError("working bootstrap procedure differs from the named commit")
    if ancestor.returncode != 0:
        raise RuntimeError("procedure commit is not an ancestor of HEAD")
    if status["stdout"]:
        raise RuntimeError("CI run must start from a clean working tree")
    return {
        "commit": commit,
        "sha256": hashlib.sha256(local).hexdigest(),
        "working_copy_matches_commit": True,
        "is_ancestor_of_run_head": True,
    }


def _point_estimates() -> dict[str, float]:
    dataset = json.loads((ROOT / "task6_calibration_dataset.json").read_text())
    return {
        metric: float(result["threshold"])
        for metric, result in dataset["calibration"]["results"].items()
    }


def _realized_corpus() -> list[MetricSample]:
    samples = list(
        generate_benign_corpus(
            200, seed=CALIBRATION_SEED, metrics=OBSERVABLE_METRICS
        )
    )
    samples.extend(
        generate_calibration_malicious(
            200, seed=CALIBRATION_SEED, metrics=OBSERVABLE_METRICS
        )
    )
    return samples


def youden_threshold_fast(
    values_labels: Iterable[tuple[float, bool]],
) -> tuple[float, float, float, float]:
    """Equivalent to calibration._youden, but O(n log n) per bootstrap draw."""
    materialized = list(values_labels)
    positives = sum(1 for _value, malicious in materialized if malicious)
    negatives = len(materialized) - positives
    if not positives or not negatives:
        raise ValueError("Youden-J needs both classes")
    grouped: dict[float, list[int]] = defaultdict(lambda: [0, 0])
    for value, malicious in materialized:
        grouped[float(value)][1 if malicious else 0] += 1
    below_negative = 0
    below_positive = 0
    best = (max(grouped) + 1e-9, -2.0, 0.0, 0.0)
    for threshold in sorted(grouped):
        sensitivity = (positives - below_positive) / positives
        specificity = below_negative / negatives
        youden_j = sensitivity + specificity - 1.0
        if youden_j >= best[1]:
            best = (threshold, youden_j, sensitivity, specificity)
        negative_here, positive_here = grouped[threshold]
        below_negative += negative_here
        below_positive += positive_here
    final = (max(grouped) + 1e-9, 0.0, 0.0, 1.0)
    if final[1] >= best[1]:
        best = final
    return best


def _nearest_rank(values: Sequence[float], probability: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(probability * len(ordered)) - 1))
    return ordered[index]


def _bootstrap_metric(
    metric: str,
    samples: Sequence[MetricSample],
    *,
    replicates: int,
) -> dict[str, Any]:
    benign = [sample.value for sample in samples if not sample.is_malicious]
    malicious = [sample.value for sample in samples if sample.is_malicious]
    rng = random.Random(f"{BOOTSTRAP_SEED}:{metric}")
    draws: list[float] = []
    for _ in range(replicates):
        resampled = [
            (benign[rng.randrange(len(benign))], False)
            for _index in range(len(benign))
        ]
        resampled.extend(
            (malicious[rng.randrange(len(malicious))], True)
            for _index in range(len(malicious))
        )
        threshold, _j, _sensitivity, _specificity = youden_threshold_fast(resampled)
        draws.append(round(min(1.0, max(0.0, threshold)), 6))
    alpha = 1.0 - CONFIDENCE_LEVEL
    lower = _nearest_rank(draws, alpha / 2.0)
    upper = _nearest_rank(draws, 1.0 - alpha / 2.0)
    width = round(upper - lower, 6)
    return {
        "n_total": len(samples),
        "n_benign": len(benign),
        "n_malicious": len(malicious),
        "bootstrap_replicates": replicates,
        "bootstrap_seed": f"{BOOTSTRAP_SEED}:{metric}",
        "interval_method": "stratified nonparametric percentile, nearest-rank",
        "confidence_level": CONFIDENCE_LEVEL,
        "ci_lower": lower,
        "ci_upper": upper,
        "ci_width": width,
        "stability_width_limit": STABILITY_WIDTH_LIMIT,
        "stability": (
            "QUESTIONABLE_WIDE_INTERVAL"
            if width >= STABILITY_WIDTH_LIMIT
            else "NOT_FLAGGED_BY_PREREGISTERED_WIDTH_RULE"
        ),
        "draws": draws,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--procedure-commit", required=True)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise SystemExit(f"refusing to replace existing CI evidence: {output}")

    binding = _verify_procedure_commit(args.procedure_commit)
    before_hashes = _surface_hashes()
    diff_control = _command(
        ["git", "diff", "--exit-code", BASE_COMMIT, "--", *THRESHOLD_SURFACES]
    )
    if diff_control["returncode"] != 0:
        raise SystemExit("F3 failed: a threshold-bearing surface differs from the base")

    samples = _realized_corpus()
    run = calibrate(samples)
    point_estimates = _point_estimates()
    regenerated = run.thresholds()
    if regenerated != point_estimates:
        raise SystemExit(
            f"realized corpus no longer reproduces the frozen thresholds: "
            f"{regenerated!r} != {point_estimates!r}"
        )
    by_metric: dict[str, list[MetricSample]] = defaultdict(list)
    for sample in samples:
        by_metric[sample.metric].append(sample)

    results: dict[str, Any] = {}
    for metric in sorted(point_estimates):
        result = _bootstrap_metric(
            metric, by_metric[metric], replicates=BOOTSTRAP_REPLICATES
        )
        result["point_estimate_unchanged"] = point_estimates[metric]
        results[metric] = result

    after_hashes = _surface_hashes()
    if after_hashes != before_hashes:
        raise SystemExit("F3 failed: threshold-bearing file bytes changed during CI run")
    suite = _command([sys.executable, "-m", "pytest", "-q"])
    if suite["returncode"] != 0:
        raise SystemExit("F5 failed: baseline suite is not green")

    flagged = [
        metric
        for metric, result in results.items()
        if result["stability"] == "QUESTIONABLE_WIDE_INTERVAL"
    ]
    payload = {
        "schema": "AEGIS_CI01_BOOTSTRAP_V1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "repo_head": _git("rev-parse", "HEAD"),
        "repo_tree": _git("rev-parse", "HEAD^{tree}"),
        "environment": {
            "platform": platform.platform(),
            "python": sys.version,
            "cpu_count": os.cpu_count(),
        },
        "procedure": binding,
        "calibration_corpus": {
            "seed": CALIBRATION_SEED,
            "generator": (
                "generate_benign_corpus(200) + "
                "generate_calibration_malicious(200)"
            ),
            "realized_total_samples": len(samples),
            "metrics": sorted(point_estimates),
        },
        "frozen_point_estimates": point_estimates,
        "regenerated_point_estimates": regenerated,
        "thresholds_unchanged": {
            "base_commit": BASE_COMMIT,
            "surfaces": list(THRESHOLD_SURFACES),
            "before_sha256": before_hashes,
            "after_sha256": after_hashes,
            "hashes_identical": before_hashes == after_hashes,
            "git_diff_control": diff_control,
        },
        "bootstrap": {
            "replicates_per_metric": BOOTSTRAP_REPLICATES,
            "confidence_level": CONFIDENCE_LEVEL,
            "stability_rule": (
                f"flag CI width >= {STABILITY_WIDTH_LIMIT:.2f}; "
                "a flag discloses poor constraint and never moves the threshold"
            ),
            "results": results,
            "questionable_stability_metrics": flagged,
        },
        "full_suite": suite,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {
                "output": str(output),
                "metrics": len(results),
                "realized_n_per_metric": {
                    metric: result["n_total"] for metric, result in results.items()
                },
                "questionable_stability_metrics": flagged,
                "threshold_hashes_unchanged": before_hashes == after_hashes,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
