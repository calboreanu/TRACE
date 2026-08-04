#!/usr/bin/env python3
"""Verify TRACE v2 pilot host readiness without running an experiment."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from trace_runtime.host_readiness import run_mlx_preflight
from trace_runtime.pilot_runner import PilotRunnerRefusal


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional new path for the JSON readiness report; existing files are refused.",
    )
    args = parser.parse_args()

    try:
        report = run_mlx_preflight(args.config)
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.output is not None:
            output = args.output.expanduser().resolve()
            if output.exists():
                raise PilotRunnerRefusal(
                    f"preflight output already exists; refusing overwrite: {output}"
                )
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0
    except PilotRunnerRefusal as exc:
        parser.exit(2, f"REFUSED: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
