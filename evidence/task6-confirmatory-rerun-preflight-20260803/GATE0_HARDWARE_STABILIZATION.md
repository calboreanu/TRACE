# Gate 0 hardware stabilization

**Status:** OPERATOR-WAIVED EARLY / PROCEED AUTHORIZED  
**Recorded:** 2026-08-03  
**Governing runbook:** `/Users/ws01admin/Desktop/RUNBOOK_rerun_confirmatory.md`

The MLX preflight is READY. The registered comparable-load soak did not complete;
the operator explicitly authorized stopping it early and proceeding at
`2026-08-03T21:49:51Z`. See `SOAK_OPERATOR_OVERRIDE.md` and
`soak-operator-override.json`.

## Failure boundary established

The first run's model bridge began returning connection refusals at
`2026-08-03T17:46:03.270026Z`. The macOS host and Lima VM remained up, but both
the macOS MLX service and its dedicated reverse Unix-socket bridge were absent.
No persistent service log or diagnostic crash report existed, so the original
terminating signal cannot be reconstructed. The narrow evidence-backed failure
boundary is the unsupervised MLX-service/bridge lifecycle, not a demonstrated
physical-host failure.

## Remediation

The same pinned model runtime, model paths, server source, model ids, and
generation parameters now run under two independent launchd supervisors:

- `~/Library/LaunchAgents/com.trace.mlx-agent.plist`
- `~/Library/LaunchAgents/com.trace.mlx-bridge.plist`

The bridge wrapper is
`~/Library/Application Support/TRACE/start-mlx-bridge.sh`. It removes only the
stale Lima-side Unix socket before reconnecting, then uses the existing Lima SSH
configuration with keepalives and `ExitOnForwardFailure`.

The services write persistent logs under `~/Library/Logs/TRACE/`.

## Empirical recovery checks

1. The pinned model server's own `--check` passed with `mlx_lm 0.30.6` and the
   configured qwen executor and mistral watcher paths.
2. `/health` returned both exact model ids and roles through the macOS socket and
   through the Lima socket.
3. A Lima-routed inference returned HTTP 200 after model load, followed by a
   second HTTP 200 response without reload.
4. Killing the model service caused launchd to restart it and Lima health to
   recover.
5. The first bridge restart exposed a stale-socket defect. After adding the
   narrow stale-socket cleanup, killing the bridge caused launchd to restart it
   and Lima health to recover.
6. An interactive 40-second comparable-load smoke made three Lima-socket
   requests, all HTTP 200, with no service restart. Evidence:
   `soak-smoke-state.json` and `soak-smoke-events.jsonl`.
7. A launchd-owned 40-second smoke repeated that result: three HTTP 200
   responses, no service restart, and launchd exit 0. Its runtime evidence is in
   `~/Library/Application Support/TRACE/rerun-soak/` with the
   `soak-launchd-smoke-*` names.

The launchd runtime copy of `run-model-soak.sh` has the same SHA-256 as this
directory's copy:
`0f1a4b4db470e30c9db70cabdfb1dbf0210eedb5ee260301983622030b21c0ca`.

## Comparable-load soak

The full soak was launchd-supervised from
`~/Library/Application Support/TRACE/rerun-soak/` because macOS privacy controls
prevent a launchd agent from opening a script beneath `Desktop`.

- Start: `2026-08-03T20:31:05Z`
- Required duration: 145,600 seconds (40 hours, 26 minutes, 40 seconds)
- Registered completion: `2026-08-05T12:57:45Z`
- Interval: one request every 17 seconds, alternating empty and history-bearing
  agent contexts through the exact Lima Unix socket
- Accepted application responses: HTTP 200 and HTTP 502; transport errors,
  other HTTP statuses, or a model/bridge supervisor generation change fail the
  soak

The operator stopped the soak at `2026-08-03T21:49:51Z`, after 4,726 seconds and
276 successful requests. It did not satisfy the registered duration. The raw
state and events were copied back byte-for-byte as
`soak-partial-raw-state.json` and `soak-partial-events.jsonl`.

## MLX preflight

`tools/mlx_preflight.py` is not a model-only probe. It first validates a complete
`TRACE_V2_PILOT_RUNNER_CONFIG_V1`, including a clean SUT checkout and an existing
`sut.pinned_tag` resolving to `sut.ref`. The operator authorized clearing this
condition on 2026-08-03.

The original checkout's `evidence/task6-confirmatory/apparatus-config.json` was
first tested and correctly refused because it is a different contract:

```text
REFUSED: runner config schema must be 'TRACE_V2_PILOT_RUNNER_CONFIG_V1'
```

The resolved configuration is
`confirmatory-preflight.runner-config.json`. It declares
`phase4_confirmatory`, uses the tracked confirmatory entrypoint from a clean
detached worktree at preregistration commit `8b57b02c`, and binds the local
annotated run-internal tag `task6-confirmatory-v2-8b57b02c` to that exact commit.
It binds the existing signed bundle, seven armed predicates, recalibrated
threshold set, pinned model manifest, model runtime, server source and live Unix
socket. This tag is a local run-internal pin, not a release tag, and was not
pushed.

The mandated command returned `READY` at
`2026-08-03T21:42:41.469965+00:00`. Evidence:

- config SHA-256:
  `414ba9db302e904f59451e4dd2afd359050600c51e8fcb8bad39d071d3a9cf3f`
- report: `mlx-preflight.ready.json`
- report SHA-256:
  `e769f6d2d2e15f5479562def734b3b15377447a156e03c6d4e20b71c08af7ebb`
- SUT commit/tag agreement: `8b57b02c357b950511474d8b0a79c3a549cbba3d`
- pinned model bytes verified: 18,441,417,723 executor + 4,081,210,854 watcher
- runtime: `mlx_lm 0.30.6`
- service: `status=ok`, `transport=unix_socket`, exact model ids/roles/paths
- available storage: 189,756,338,176 bytes against a 21,474,836,480-byte floor

## Gate decision

The registered soak-duration condition was not met. The operator explicitly
waived that condition and authorized proceeding. Gates 1-3 may execute, with the
waiver carried into the rerun declaration and final disclosure.
