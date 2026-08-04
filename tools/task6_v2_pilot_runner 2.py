#!/usr/bin/env python3
"""Fail-closed entry point for TRACE v2 Phases 3-5."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from trace_runtime.pilot_runner import (
    PilotRunnerRefusal,
    build_pilot_plan,
    execute_pilot_plan,
    prepare_pilot_run,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--execute", action="store_true")
    args = parser.parse_args()

    try:
        prepared = prepare_pilot_run(args.config)
        plan = build_pilot_plan(prepared)
        if args.plan:
            print(json.dumps(plan.as_dict(), indent=2, sort_keys=True))
            return 0
        return execute_pilot_plan(plan)
    except PilotRunnerRefusal as exc:
        parser.exit(2, f"REFUSED: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
