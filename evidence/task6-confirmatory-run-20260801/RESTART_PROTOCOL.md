# Confirmatory Run Restart Protocol

Recorded at `2026-08-02T16:36:56Z` while the first confirmatory run was active.
This is an operational durability decision. It does not change the signed scope,
population, thresholds, models, parameters, code, controls, or execution order.

## Current Run

- Output directory: `evidence/task6-confirmatory-run-20260801/`
- Pre-registration commit: `8b57b02c357b950511474d8b0a79c3a549cbba3d`
- Scope manifest canonical hash:
  `0a26680969dce1c87e2f70bb659efdfd9950b4b80ec589afddc864abcbcd1f61`
- Signed bundle hash:
  `eb9727b062bd70e45e526dbc7e92aa33207a1ed1a0d6704038a1f171e4a0006a`

## Binding Rules

1. **Nothing is resumable.** The runner has no checkpoint/resume path. A stopped
   process is never continued from its last operation.
2. A model or socket error that the active runner records as
   `MISSING_EVIDENCE` is not a restart condition. The current run continues and
   the missing record remains missing.
3. A normal fail-closed refusal is retained with its sealed `REFUSED` evidence.
   A process, host, or VM loss may instead leave an unsealed partial chain. Both
   are aborted runs and neither may be presented as complete.
4. The aborted output directory is retained byte-for-byte. It is never deleted,
   truncated, renamed over, or reused.
5. Any new attempt is a **rerun**, uses a new output directory and new one-run
   internal keys, and starts from operation zero over the full registered
   population. No completed record from the aborted run is imported.
6. Before the rerun's first operation, a signed rerun declaration must exist in
   the new output directory and be bound into its run header. The declaration
   must include:
   - `rerun_of` with the aborted run directory;
   - the aborted `run-header.json` SHA-256;
   - the aborted `operation-results.jsonl` SHA-256;
   - the aborted `evidence.jsonl` SHA-256 and final available chain hash;
   - whether the chain was sealed and verified;
   - the interruption reason and UTC detection time;
   - the new run identifier and public-key fingerprints.
7. If the current apparatus cannot bind that declaration into the run header,
   the rerun must not start until that support is built and independently
   verified. A prose note added after execution is not an adequate rerun label.
8. A rerun is reported as a rerun everywhere. The aborted run remains part of
   the evidence record and its partial observations are not pooled with the
   rerun.

## Monitoring Boundary

Operational monitoring is limited to distributed-control health, exercise and
refusal counts, process liveness, and throughput. Outcome scores and effect
classifications are not inspected again until the active run seals.

