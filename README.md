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

```bash
trace run ./examples/bundle.signed.json --out ./out --keys-dir ./keys
```

### 4) Verify evidence

```bash
trace audit verify ./examples/bundle.signed.json ./out/evidence.jsonl --public-key ./keys/evidence_public.pem
```

## Notes on determinism and canonical JSON

- Telemetry records include both a **logical_time** (deterministic tick counter) and an optional wall-clock timestamp.
- The evidence chain uses a simple canonical JSON encoder (`sort_keys=True` etc.).
  - To avoid cross-implementation mismatches, the runtime **rejects floats** in hash-covered structures.
  - For production, implement full RFC 8785 (JCS) number normalization.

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

## License

This code is provided for research and evaluation.
