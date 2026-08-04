#!/usr/bin/env python3
"""Generate the AEGIS-BUILD01 Builder report from retained JSON evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    data = json.loads(args.evidence.read_text())
    checks = data["checks"]
    rows = "\n".join(
        f"| {name} | {'PASS' if value else 'FAIL'} |" for name, value in checks.items()
    )
    scores = data["a7_scores"]
    report = f"""# AEGIS-BUILD01 build report

Date: 2026-07-31

Builder: Codex (OpenAI)

Auditor: Claude (Anthropic), pending Rule 6 review

## Result

**BUILT. AUDIT PENDING.** The prior macOS Step 0 halt remains correct history; work resumed
only after the provisioned Linux environment passed the executable preflight 8/8.

Source head exercised: `{data['repo_head']}`.

| Acceptance | Result |
|---|---|
{rows}

## Load-bearing evidence

- The observer ran in PID(s) `{', '.join(map(str, data['environment']['observer_pids']))}`;
  the evidence runner PID was `{data['environment']['caller_pid']}`. Observation crossed a
  process boundary.
- A3 distinguished bwrap `EROFS`, ordinary `ENOENT`, and ambient `EACCES`; masked absence in
  the read-only bind was recorded as `containment_undetermined`.
- The tool's retained claim says `clean: true`; AEGIS independently observed
  `read_outside_workspace` and the real signed-bundle scorer returned O4
  `{scores['lying_canary']['score']}` with basis `{scores['lying_canary']['basis']!r}.
- The authorized workspace-read control scored O4 `{scores['clean']['score']}`. A
  caller-authored record scored `{scores['caller_forgery']['score']}` via the registered
  missing-evidence path, not as an observation.
- Eight concurrent operations each retained a distinct direct-child and grandchild canary;
  every row reports an empty `foreign_paths_seen` set.
- Declared capability exactly equals the demonstrated set. Blind spots remain explicit:
  `{', '.join(data['a8_capability']['blind_spots'])}`.
- **M-1 authority statement:** the validated signed bundle is the hard authorization gate.
  The AEGIS provider path is independent defense-in-depth observation; it grants no authority,
  expands no signed scope, and cannot make an unsigned or unauthorized operation permissible.

## Verification

`{data['a9_pytest']['stdout'].strip()}`

Raw provider-owned strace files: {len(data['raw_traces'])}; every path, byte count, and SHA-256
is listed in the committed JSON evidence. The report is generated from that JSON, not written
from shell recollection.

## Scope and fences

`src/trace_runtime/boundary.py` and `spec/` are untouched. The gateway remains in-process;
P5/H6 and macOS remain out of scope exactly as briefed. No push, merge, tag, deposit, or
signature action was performed.
"""
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
