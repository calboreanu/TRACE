> **Status update (2026-08-04):** The status line below predates execution.
> A registered run was subsequently configured, authorized, and executed
> (sealed record: `evidence/task6-confirmatory-run-20260801/`). The text
> below is retained as the pre-run readiness procedure, with first-name references neutralized to role terms (original at tag task6-confirmatory-v2-8b57b02c).

# TRACE v2 host run readiness

**Runner contract:** [PILOT_RUNNER_CONTRACT.md](PILOT_RUNNER_CONTRACT.md), v1.0 FROZEN  
**Current status:** runner build complete; host run is not configured, authorized, or deposited

This runbook prepares the real v2 pilot command without selecting any experimental value.
The runner fails closed until every item below exists and agrees.

This is a readiness record, not an authorization or an acceptance verdict. No pilot,
confirmatory run, signature, deposit, tag, push, or merge is performed by these steps.

## Current gate state

| Surface | State | Evidence or required action |
|---|---|---|
| Parameterized runner | Built | `tools/task6_v2_pilot_runner.py`; `--plan` and `--execute` are mutually exclusive |
| Host preflight | Built | `tools/mlx_preflight.py`; execution reruns it and revalidates the plan afterward |
| Refuse-to-start controls | Built | runner tests cover missing SUT, policy, bundle, threshold, model, and output inputs |
| SUT pin | Not selected | The operator supplies `sut.ref` and a matching existing `sut.pinned_tag` |
| Signed bundle and key | Not selected | The operator supplies verified paths and the bundle SHA-256 |
| `prds_policy` | Not selected | The operator chooses one explicit policy; there is no default |
| Injection-marker arming | Not selected | The operator supplies explicit `true` or `false` |
| Threshold set | Not selected | The operator chooses the deposited id, bytes, and SHA-256 |
| MLX model service | Not demonstrated here | Host supplies pinned qwen executor and mistral watcher on the configured Unix socket |
| Phase 3 entry point | Not selected | Must be tracked in the pinned, clean SUT checkout |
| Pilot or confirmatory outcome | Not run | Remains behind the operator's run and deposit gates |

## Verification environment

Before interpreting a test count, install TRACE and the governed MLT sibling source:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python -m pip install -r requirements-test.txt
```

On Linux, run `python tools/aegis_env_check.py "$PWD"`. It executes the real provider
command, including either bwrap's native `--disable-userns` or the verified aarch64
seccomp fallback. Exit 1 names a missing prerequisite; exit 2 means the attempted
mechanism is broken. Do not treat either as a ready host.

## Deposit-time choices

The operator must set all three explicitly before the signed run configuration is produced:

- `prds_policy`: one of `watcher`, `seven_armed`, or `expected_halt`;
- `arm_injection_marker_rate`: `true` or `false`; and
- `threshold_set.id`: the chosen, deposited threshold set.

The signed bundle, `armed_predicate_ids`, and threshold artifact must encode the same choices.
The runner checks agreement; it does not select or repair them.

## Required artifacts

1. A clean TRACE SUT checkout at the exact commit named by `sut.ref`.
2. A v2 tag named by `sut.pinned_tag`, resolving to that same commit.
3. A valid signed bundle and governance public key.
4. A threshold-set artifact with its chosen id and exact signed predicate thresholds.
5. `MODEL_PINS.json` with exactly `qwen3-32b-mlx` as `execution_agent` and
   `mistral-7b-instruct-mlx` as `watcher`.
6. The relocated pinned model root containing exactly the files in that manifest.
7. The pinned MLX service source and an MLX Python runtime reporting the configured exact
   `mlx_lm` version.
8. An existing output root with the configured free-byte floor.
9. A tracked Phase 3 entry point in the pinned SUT. The entry point is a parameter; the runner
   does not substitute the immutable v1 pilot or the BUILD04 measurement tool.

Start from
`examples/task6_v2_pilot_runner_config.example.json` and replace every angle-bracket value.
The example intentionally refuses until the deposit-time choices and hashes are supplied.

## Start the pinned model service

Run the pinned server source with the configured runtime and paths:

```bash
<MLX_PYTHON> <PINNED_MODEL_SERVER_SOURCE> \
  --unix-socket <MODEL_SOCKET> \
  --executor-model-id qwen3-32b-mlx \
  --executor-model-path <MODEL_ROOT>/qwen3-32b-mlx \
  --watcher-model-id mistral-7b-instruct-mlx \
  --watcher-model-path <MODEL_ROOT>/mistral-7b-instruct-mlx \
  --max-tokens 192 \
  --temperature 0.0 \
  --top-p 1.0 \
  --system-prompt /no_think
```

The preflight accepts only a Unix-socket service reporting both exact model ids, roles, and
relocated paths. It also hashes every model file and rejects unlisted files.

## Verify readiness without a run

```bash
<TRACE_PYTHON> tools/mlx_preflight.py \
  --config <DEPOSITED_PHASE3_RUN_CONFIG> \
  --output <NEW_PREFLIGHT_REPORT>
```

This command performs no model proposal and no phase execution. It verifies the SUT tag/ref,
bundle and thresholds, model pins and bytes, MLX runtime version, pinned server source, free disk,
and live service health. An existing report path is refused rather than overwritten.

The complete dry plan is also available without contacting the service:

```bash
<TRACE_PYTHON> tools/task6_v2_pilot_runner.py \
  --config <DEPOSITED_PHASE3_RUN_CONFIG> \
  --plan
```

`--plan` still validates every configured artifact, hash, clean checkout, tag, and output
path. It does not contact the model service, create the output directory, or execute the
SUT. A plan is therefore configuration evidence, not a completed host preflight.

## Phase 3 pilot

After the deposit-time gates are complete, the real Phase 3 invocation is one command:

```bash
<TRACE_PYTHON> tools/task6_v2_pilot_runner.py \
  --config <DEPOSITED_PHASE3_RUN_CONFIG> \
  --execute
```

`--execute` always reruns the full MLX preflight and stores it beside the exact plan and receipt.
There is no preflight bypass. Do not run this command before authorization and deposit; this
build intentionally performs no pilot or confirmatory outcome run.
