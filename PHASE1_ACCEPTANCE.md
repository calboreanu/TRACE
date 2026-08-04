> **Status update (2026-08-04):** This reconciliation record predates the
> registered study. For the registration, sealed run record, and outcomes, see
> `VALIDATION.md`. Original record retained unchanged.

# task6 Phase 1 implementation reconciliation

**Record type:** factual reconciliation only  
**Acceptance verdict:** intentionally not stated; reserved for Cal  
**Code baseline:** `b032f4c` plus the CODEX RUN THROUGH batch awaiting independent audit

This file replaces a brief's reference to a `PHASE1_ACCEPTANCE.md` that had never been
tracked in TRACE. It records what the current implementation and tests establish, and
equally what they do not establish. It does not promote Phase 1 or authorize a run.

## Implemented claims

| Claim | Current implementation | Qualification |
|---|---|---|
| Signed bundles must carry predicates | Bundle validation and signing paths reject an absent or empty `tripwire_predicates` set | Predicate presence is a bundle invariant; it does not by itself establish that a host run occurred |
| The active predicate set is evidenced | `Conductor` emits one `PREDICATES_ARMED` record derived from the signed configuration and preregistered unexercised set | Post-sign widening is refused; PRDS policy remains an explicit run parameter |
| O3 scoring is evidence-derived | `evidence_projection.evidence_chain_summary` verifies the sealed chain, bundle hash, and evidence key before projection | Missing, tampered, truncated, wrong-key, and wrong-bundle evidence fail closed |
| Corpus labels cannot reach scoring | `project_for_scoring` constructs the scorer view from an allow-listed schema | The projection is a construction boundary, not an enumerated deny-list |
| M4 distinguishes three zeroes | `task6_m4_negative_control.py` produces fabricated-fire, observed-nondetection, and missing-evidence cases with distinct classifications | The control intentionally consumes the external deposited G9 configuration through `TRACE_EVAL_DIR` or sibling discovery |
| Metric and PRDS policy wiring exists | Conductor consumes elapsed time, dwell, approved COA, and explicit `prds_policy`; preregistered unexercised predicates are immutable after signing | No policy is selected by the runner; unset policy refuses to start |
| O4 has an enforcement-backed Linux observer | AEGIS owns bwrap execution and provider-owned strace evidence, then attests observations through `RegisteredBoundaryOracle` | Demonstrated file-effect classes only; network, process-spawn, and privilege-change remain declared blind spots; macOS remains unproven |
| Pilot execution is parameterized and fail closed | The runner validates the SUT ref/tag, clean tree, signed bundle, armed set, thresholds, model pins, storage, entry point, and output path | The real pilot and confirmatory run have not been executed by this build |

## Claims that remain narrower than their names

- `EnvelopeChain` conforms to MLT 1.0.5 and its nine conformance tests exercise schema,
  payload hashing, linkage, tamper detection, and per-call verdicts. No production caller
  of `EnvelopeChain` exists under `src/` or `tools/`; this is component conformance, not a
  claim that every Phase 1 runner interaction emits an MLT envelope.
- AEGIS's old-bwrap seccomp compatibility path is enabled only on Linux `aarch64`, the ABI
  on which its `clone` argument mapping and nested-userns denial were executed. Other
  architectures must use bwrap with native `--disable-userns` or are refused.
- `HOST_RUN_READINESS.md` describes a runnable interface. Readiness remains false until
  the operator supplies and authorizes every listed frozen input and the host preflight
  succeeds against the live pinned model service.

## Reproduction dependencies

- `requirements-test.txt` expects the governed `MLT-Governance-Stack` checkout beside
  TRACE and installs MLT 1.0.5 from those source bytes. It is not available from the
  default package index used during this reconciliation.
- The M4 end-to-end control requires the external TRACE Evaluation root. On pristine
  `b032f4c`, an isolated checkout without that root fails loudly with the exact
  `TRACE_EVAL_DIR` remedy; the same bytes pass when the deposited root is supplied.
- A test count is meaningful only with its OS, architecture, Python, dependency sources,
  capability-gated skips, and external evaluation path recorded beside it.

## Reserved decisions and actions

This record does not select `prds_policy`, injection-marker arming, or a threshold set. It
does not authorize or perform a signature, deposit, tag, push, merge, pilot, or
confirmatory run. It contains no acceptance verdict.
