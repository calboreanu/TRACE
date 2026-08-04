# TRACE Runtime (Skeleton Reference Implementation)

This repository is a **research-grade skeleton** that implements the *runtime control plane* described in the TRACE paper:

- **Algorithm 1**: Approved Bundle validation (schema + cryptographic verification + plan/tool consistency)
- **Algorithm 2**: Gateway mediation at the action boundary
- **Algorithm 3**: Tamper-evident evidence chain construction + terminal seal
- **Algorithm 4**: Offline verifier for evidence-chain integrity

> This codebase is intentionally minimal. It is designed to make key TRACE claims concrete (and testable), not to be a production-hardened agent platform.

## High-level architecture (what this skeleton actually enforces)

```
          Approved Bundle (signed)
                  |
                  v
            +-----------+
            | Conductor |
            |  (policy  |
            |  + plan)  |
            +-----+-----+
                  |
                  | tool request
                  v
            +-----+-----+
            |  Gateway  |  <-- mediation boundary (tool allowlist, target scope, rate limit)
            +--+-----+--+
               |     |
               |     +--> Evidence Chain (hash-chained, signed JSONL)
               |
               +--------> Y Telemetry Stream (independent observation plane, in-process MVP)

Tripwires + Watcher (advisory) evaluate Y **before execution** and can block/escalate.
Containment policy is enforced by reconfiguring the Gateway (tool disable + HITL gate).
```

### Key implementation decisions

- **Gateway writes its own evidence** (not the Conductor): tool mediation events are recorded at the boundary.
- **Y telemetry is emitted by the Gateway**: the Conductor does not “manually log” boundary events.
- **Tripwires evaluate pre-dispatch**: the Conductor begins a request (emits `TOOL_REQUEST`), evaluates tripwires/watcher, and only then allows execution.
- **Containment is enforceable**: containment changes *actually alter* Gateway behavior (disable tools, require HITL).
- **Watcher exists as a stub interface**: advisory only (cannot directly execute tools).

## MANDATE + LATTICE alignment (optional)

TRACE is designed to be a **standalone governance runtime**: it enforces a signed Approved Bundle.

Many deployments will *produce* that Approved Bundle using upstream governance frameworks such as:

- **MANDATE** (task specification, COAs, trace log)
- **LATTICE** (policy bundles: targets + permitted tools + thresholds)

This skeleton supports **optional embedding + validation** of those artifacts inside the Approved Bundle:

- Validates schemas for embedded artifacts
- Verifies **MANDATE internal hashes** (`anchor_hash`, `trace_chain_hash`) if the artifact is embedded
- Checks TRACE `authorized_tools` is consistent with LATTICE `permitted_tools` when a LATTICE policy is embedded
- Binds upstream IDs/hashes into the evidence chain via the `OP_START` record

## What’s implemented vs intentionally stubbed

Implemented (MVP):

- Bundle validation (+ optional embedded MANDATE/LATTICE validation)
- Gateway mediation:
  - tool allowlist
  - target allowlist binding (from TRACE constraints and/or embedded LATTICE)
  - deterministic (logical-time) rate limiting
  - tool “rug-pull” detection via tool definition hashes
- Evidence chain:
  - per-event record hash
  - anti-tamper chain hash
  - terminal `CHAIN_SEALED` record including `total_record_count` + derived `final_chain_hash_hex`
  - offline verifier
- Tripwires:
  - deterministic, telemetry-window-based
  - evaluated **before** tool execution
- Containment:
  - containment level changes update Gateway configuration (tool enable/disable, HITL gate)
- Watcher:
  - interface + NullWatcher stub (advisory only)

Stubbed / future work (by design):

- Out-of-process Y plane (this MVP is *structurally* separated, but still in-process)
- RFC 3161 timestamp authority anchoring (interfaces only)
- OPSEC envelope calibration methodology (paper describes; runtime stub only)
- Real tool plugins beyond `echo`

## Quickstart

### 0) Install from the checkout

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

### 1) Generate keys

```bash
trace keygen --out ./keys
```

This creates:

- `./keys/governance_private.pem`, `./keys/governance_public.pem`
- `./keys/evidence_private.pem`, `./keys/evidence_public.pem`

### 2) Create and sign a demo bundle

```bash
trace bundle init --out ./examples/bundle.json
trace bundle sign ./examples/bundle.json ./keys/governance_private.pem --out ./examples/bundle.signed.json
```

### 3) Run the demo

The generated bundle is deliberately a minimal Quickstart fixture rather than a
calibrated deployment bundle. Enable the explicit demo-only predicate set:

```bash
trace run ./examples/bundle.signed.json --out ./out --keys-dir ./keys --allow-mvp-selftest
```

`--allow-mvp-selftest` is refused by default and must never be used for an evaluation
or production run. Those runs require signed `tripwire_predicates` in the bundle.

### 4) Verify evidence

```bash
trace audit verify ./examples/bundle.signed.json ./out/evidence.jsonl --public-key ./keys/evidence_public.pem
```

## Notes on determinism and canonical JSON

- Telemetry records include both a **logical_time** (deterministic tick counter) and an optional wall-clock timestamp.
- Signed bundles and evidence records use RFC 8785 JSON Canonicalization Scheme
  (JCS), including deterministic number serialization for calibrated thresholds.

## Reproducing the test suite

A test count describes a commit **and** its execution environment. Record the commit,
operating system, Python version, dependency paths, and skip reasons (`pytest -q -rs`)
with every reported count. From a fresh checkout, create an isolated environment and
install the declared verification dependencies before running pytest:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest tests/ -q -p no:cacheprovider -rs
```

On Linux `aarch64`, TRACE constrains `cryptography` to `>=41,<47`: version 50.0.0
installed on the verified Ubuntu 22.04 host but terminated with `SIGILL` during import.
A fresh constrained resolve selected 46.0.7, which ran the real AEGIS preflight and full
suite. Other platforms retain the existing `>=41` range. Widen the aarch64 range only
with equivalent host evidence; a successful wheel installation is not an execution
check.

- The public core suite is self-contained. MLT envelope-conformance tests additionally
  require the governed MLT source checkout, which is not distributed from the default
  package index. Place it beside TRACE or set
  `MLT_SRC_DIR=/absolute/path/to/MLT-Governance-Stack/src`. The conformance tests report
  a named capability skip when it is absent; runtime envelope emission still fails
  closed rather than silently degrading. To exercise this capability explicitly, run
  `python -m pytest tests/trace/test_task6_mlt_conformance.py -q -rs` after setting the
  environment variable. TRACE accepts MLT versions `>=1.0.5,<2`.
- AEGIS integration requires Linux with functional unprivileged bwrap namespaces and
  ptrace/strace. Run `python tools/aegis_env_check.py "$PWD"` to exercise those
  capabilities. The AEGIS tests skip with the failed capability named when the backend
  is unavailable; on a host that passes the probe, provider regressions remain failures.
  bwrap releases without `--disable-userns` additionally require `libseccomp`; that
  compatibility path is deliberately enabled only on the empirically verified Linux
  `aarch64` ABI. Other architectures need a bwrap release with the native flag.
- `TRACE_EVAL_DIR` may point at the external TRACE Evaluation directory when a tool
  needs artifacts not tracked in this checkout. An explicit invalid path is refused.

## Repository layout

```
src/trace_runtime/
  bundle.py        # bundle validation + embedded artifact alignment
  conductor.py     # executes COA plan via decision tree, containment, safe state
  gateway.py       # mediation boundary + evidence + telemetry
  evidence.py      # evidence chain + sealing + verifier
  tripwires.py     # deterministic enforcement primitives
  watcher.py       # advisory watcher interface
  telemetry.py     # Y plane telemetry stream
  schemas/...      # JSON schemas (TRACE + embedded MANDATE/LATTICE)
```

## Empirical validation record

This repository also carries the public validation record for the TRACE
paper: two separately registered studies. The June 2026 pre-registered
evaluation is pinned by the annotated tag `eval-pinned-8ce8642`; the
corrected-instrument registered study of August 2026 has its registration,
sealed run record, and post-seal analysis under `evidence/`. See
[VALIDATION.md](VALIDATION.md) for the two-study index, the outcomes, and
step-by-step verification instructions. Results of the two studies are
never pooled.

The evidence record intentionally preserves original host-local paths as execution
provenance. Those paths are non-portable and may name private-key locations, but no
private keys are tracked. See [AI_ASSISTANCE.md](AI_ASSISTANCE.md) for the repository's
AI-assistance disclosure and validation responsibilities.

## License

Apache License 2.0 (see [LICENSE](LICENSE)). The code is research-grade,
provided for research and evaluation use.
