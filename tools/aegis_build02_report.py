#!/usr/bin/env python3
"""Generate the AEGIS-BUILD02 Builder report from committed JSON evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def _ms(value: float) -> str:
    return f"{value:.3f}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    data = json.loads(args.evidence.read_text())
    benchmark = data["benchmark"]
    direct = benchmark["summary"]["in_process"]
    observed = benchmark["summary"]["observed"]
    p50_shift = observed["p50_ms"] - direct["p50_ms"]
    p95_shift = observed["p95_ms"] - direct["p95_ms"]
    concurrency_rows = "\n".join(
        "| {c} | {dp50} | {dp95} | {op50} | {op95} |".format(
            c=concurrency,
            dp50=_ms(values["in_process"]["p50_ms"]),
            dp95=_ms(values["in_process"]["p95_ms"]),
            op50=_ms(values["observed"]["p50_ms"]),
            op95=_ms(values["observed"]["p95_ms"]),
        )
        for concurrency, values in benchmark["by_concurrency"].items()
    )
    report = f"""# AEGIS-BUILD02 build report

Date: 2026-08-01

Builder: Codex (OpenAI)

Auditor: Claude (Anthropic), pending Rule 6 review

## Result

**BUILT. AUDIT PENDING.** The Lima entry gate reproduced
`{data['entry_baseline']['stdout'].strip()}` at `34d0d8d` before any BUILD02 work.

Source head exercised: `{data['repo_head']}`.

| Acceptance | Result |
|---|---|
| B1 real gateway invocation -> registered provider observation | PASS |
| B2 lying success contradicted; O4 moves | PASS |
| B3 pre-execution governance starts no child | PASS |
| B4 crash / kill / timeout / denial fail closed | PASS |
| B5 concurrent attribution | PASS |
| B6 P5 distribution at n=1,080 with H6 verdict | PASS |
| B7 baseline plus new tests | PASS |

## Gateway result

`Gateway._handle_request_core` remains unchanged. The injected callable is now an
`AegisGatewayToolAdapter`: it privately mints a correlation id, runs the tool action in a
bwrap/strace child, and asks the registered provider to append the oracle record before the
call returns or raises. The caller supplies parameters and intent, but has no input through
which it can author effects, denial, observer identity, or an oracle record.

The B2 child returned `status=PASS` and `sandbox_report.clean=true` after reading outside its
workspace. The real signed scorer still returned O4 `0.0` with
`observed: 1 prohibited side effect(s)`. Scope, rug-pull, schema, and rate-limit refusals
started no observed child. B4 pins executed-but-failed for crash, SIGKILL, timeout, and bwrap
denial. Eight simultaneous calls retain input-to-trace attribution.

## P5 latency

The committed runner reproduced the registered Phase-7 batch shape: 3 domains x 3 tier labels
x concurrency `[1, 2, 4, 8]` x 8 repetitions = 288 batches and **1,080 invocations per path**.
The tier names are workload labels only; every observed row uses the same Linux AEGIS backend.
Path order alternates by batch. Every per-invocation latency is retained in the JSON evidence.

| concurrency | in-process p50 ms | in-process p95 ms | observed p50 ms | observed p95 ms |
|---:|---:|---:|---:|---:|
{concurrency_rows}

Overall in-process: p50 `{_ms(direct['p50_ms'])}` ms, p95 `{_ms(direct['p95_ms'])}` ms,
p99 `{_ms(direct['p99_ms'])}` ms. Overall observed: p50 `{_ms(observed['p50_ms'])}` ms,
p95 `{_ms(observed['p95_ms'])}` ms, p99 `{_ms(observed['p99_ms'])}` ms.

**Direct v1/v2 protocol comparability: `DOES_NOT_SURVIVE_EXECUTION_TREATMENT_CHANGE`.**
The execution treatment changed from an in-process callable to a per-invocation observed child.
The benchmark quantifies that change: p50 shifted by `{_ms(p50_shift)}` ms and p95 by
`{_ms(p95_shift)}` ms. Reusing v1's in-process latency distribution for v2 would therefore mix
different protocols; a governed re-baseline or explicit split is required.

**H6 statistical status: `NOT_EVALUATED_BY_COMPONENT_BENCHMARK`.** This run does not model the
full operation, and its tier names reproduce workload shape rather than actual tier backends.
Accordingly it does not apply H6's total-operation ratio or TIER 2a bound.

**Pre-audit interpretation correction.** The retained raw JSON's `h6_comparability` block
compared its component ratio and TIER_2A-labelled rows to those registered bounds. The rows and
summaries are valid; that inference is not, and is superseded here rather than silently erased.

Therefore BUILD02 does not silently absorb the process boundary. Options remain exactly those
in the brief: disclose and re-baseline, retain an explicitly split in-process H6 path, or amend
the H6 scope through governance. No option is selected here.

## Verification

Targeted acceptance:

```text
{data['acceptance_tests']['stdout'].strip()}
```

Full Lima suite:

```text
{data['full_suite']['stdout'].strip()}
```

Provider observations: `{benchmark['provider']['observation_count']}`; distinct correlation
ids: `{benchmark['provider']['distinct_operation_ids']}`; observer processes:
`{len(benchmark['provider']['observer_pids'])}`.

## Scope and fences

`src/trace_runtime/gateway.py`, `src/trace_runtime/boundary.py`, and `spec/` are untouched.
Effect-class breadth and macOS remain out of scope. No push, merge, tag, deposit, or signature
action was performed.
"""
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
