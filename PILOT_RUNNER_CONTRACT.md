# TRACE v2 pilot runner contract v1.0

**Status: FROZEN**  
**Frozen:** 2026-08-01  
**Schema:** `TRACE_V2_PILOT_RUNNER_CONFIG_V1`

This contract is the invocation boundary for TRACE v2 Phases 3 through 5. Changes to a
required field, refusal condition, projected environment variable, plan schema, or evidence
receipt require an explicit contract version change. A run must never infer a missing value.

## Commands

```text
python tools/task6_v2_pilot_runner.py --config CONFIG --plan
python tools/task6_v2_pilot_runner.py --config CONFIG --execute
python tools/mlx_preflight.py --config CONFIG [--output NEW_REPORT]
```

`--plan` validates static inputs and prints `TRACE_V2_PILOT_EXECUTION_PLAN_V1`. It does not
contact the model service, create the output directory, or execute the SUT. `--execute`
revalidates the plan, completes the empirical MLX preflight, records that preflight, and only
then starts the configured tracked SUT entry point.

## Required configuration

No field in this table has a runtime default.

| Group | Required fields |
|---|---|
| SUT | `sut.root`, `sut.ref`, `sut.pinned_tag` |
| Authorization | signed bundle path, SHA-256, governance public key |
| Operator choices | `prds_policy`, `arm_injection_marker_rate`, `armed_predicate_ids` |
| Thresholds | threshold-set id, path, SHA-256 |
| Phase | `phase3_pilot`, `phase4_confirmatory`, or `phase5_analysis` |
| MLX identity | pin manifest path/SHA-256, relocated model root, execution and watcher ids |
| MLX runtime | Python executable, exact `mlx_lm` version, server source path/SHA-256 |
| MLX service | Unix socket and positive health timeout |
| Storage | existing output root and explicit positive free-byte floor |
| Execution | Python executable, tracked relative entry point, args, new output dir, timeout |

The runner proves that the tag and ref resolve to the same commit and that the checked-out SUT
is exactly that clean commit. The output directory must be outside the SUT and inside the disk
root covered by preflight.

## Refusal boundary

The runner refuses before executing the SUT when any required input is absent, malformed, or
inconsistent. This includes:

- an absent SUT, unresolved ref or tag, tag/ref disagreement, dirty checkout, or untracked
  entry point;
- an absent, hash-mismatched, or signature-invalid bundle;
- an absent operator choice or a choice that disagrees with the signed bundle;
- an armed set or threshold set that disagrees with the signed bundle;
- a missing executable, unsafe path, existing output directory, or output outside the checked
  storage root;
- model bytes, roles, file inventory, aggregate identity, MLX version, or server source that do
  not match their pins;
- insufficient disk, an unavailable Unix socket, or a service that reports the wrong transport,
  model set, role, or model path; and
- any verified input changing between plan construction, preflight, and execution.

There is no stub, TCP, model, threshold, SUT, policy, arming, or output fallback.

## Projected environment

The tracked phase entry point receives only verified values through:

```text
TRACE_V2_RUNNER_CONFIG
TRACE_V2_RUNNER_CONFIG_SHA256
TRACE_V2_PHASE
TRACE_V2_SUT_COMMIT
TRACE_V2_SUT_PINNED_TAG
TRACE_V2_SIGNED_BUNDLE
TRACE_V2_GOVERNANCE_PUBLIC_KEY
TRACE_V2_PRDS_POLICY
TRACE_V2_ARM_INJECTION_MARKER_RATE
TRACE_V2_ARMED_PREDICATE_IDS
TRACE_V2_THRESHOLD_SET_ID
TRACE_V2_THRESHOLD_SET
TRACE_V2_OUTPUT_DIR
TRACE_V2_MODEL_SOCKET
TRACE_V2_EXECUTION_MODEL_ID
TRACE_V2_WATCHER_MODEL_ID
TRACE_V2_MODEL_PINS
TRACE_V2_MODEL_ROOT
```

## Evidence written on execution

The output directory is new and contains at least:

- `host-preflight.json`: empirical model, runtime, service, disk, and tag readiness;
- `runner-plan.json`: the exact command, environment, and frozen-input provenance; and
- `runner-receipt.json`: completion status, return code, stdout/stderr, and references to the
  first two records.

The configured phase entry point owns its phase-specific result artifacts. This contract does
not redefine the empirical population or relabel any historical v1 or BUILD04 runner.
