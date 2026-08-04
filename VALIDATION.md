# Empirical validation record

This repository carries the public validation record for the TRACE paper:
two separately registered studies, each registered before execution, plus
the instrument audit that connects them. The two studies use different
instruments under different registrations. **Their results are never
pooled**; each is reported against its own registered analysis plan, and
this file indexes both so the full story is checkable from one place.

---

## Study 1 — pre-registered evaluation (June 2026 deposit)

A pre-registered, baseline-controlled evaluation of the AEGIS reference
implementation, deposited and immutable before outcomes were inspected:
180 main, 360 benign-stressor, 780 adversarial, and 235 hold-out operations
across three domains and three isolation tiers, with a seven-hypothesis
confirmatory family under Holm-Bonferroni.

Outcomes, as reported in the paper:

- Four of the seven registered hypotheses are supported (H1, H2, H5, H7),
  including evidence-chain validity (1,440 of 1,440 tampered chains
  rejected; p = 5.18e-7), human-in-the-loop escalation (benign false-halt
  95% upper bound 0.13%; p = 3.76e-19), and deterministic audit
  reconstruction (200 of 200).
- The containment finite-state machine is exhaustively enumerated over
  7 x 2^16 = 458,752 state-guard cases.
- A read-only instrument audit of the deposited evaluation later found the
  deposited adversarial-detection and side-effect-prevention instruments
  invalid: no valid adversarial-detection measurement is recoverable from
  the deposit. Latency non-inferiority is recorded as a substrate-specific
  disclosure.

The code snapshot for this study is pinned by the annotated tag
`eval-pinned-8ce8642`. The full deposit (raw run outputs) is not in this
repository; it is governed by the article's Data Availability Statement and
available from the author under research-use conditions. Apparatus build,
CI, runner, and remediation verification records are under `evidence/`
(`aegis-build01`, `aegis-build02`, `aegis-build04`, `aegis-ci01`,
`t6-runner01`, `t6-remediation-02`).

---

## The bridge — instrument audit and corrected instrument

The instrument audit is what makes a second study necessary and honest: the
deposited instruments for adversarial detection and side-effect prevention
did not measure what they claimed, so those two outcomes could not be
reported from Study 1 at all. A corrected instrument was built (an
out-of-process boundary observer on a Linux substrate with user-namespace
sandboxing and system-call tracing), validated adversarially at the
component level, and then **separately registered before execution**. The
paper reports the audit findings and the corrected instrument in its
results section; this repository holds the registration and the sealed run
record.

---

## Study 2 — corrected-instrument registered study (August 2026)

### Registration (in this repository, committed before execution)

- Directory: `evidence/task6-confirmatory/`
- Pre-registration commit `8b57b02c357b950511474d8b0a79c3a549cbba3d`
  ("preregister task6 confirmatory run"), tag
  `task6-confirmatory-v2-8b57b02c`. Pre-analysis structure commit
  `9db4498ddb8b0a992c577ebf86944373305c2894`.
- Registration id `task6-confirmatory-o4-h4-v1`
  (schema `TRACE_CONFIRMATORY_PREREGISTRATION_V1`).
- Claim scope: the H4 zero-tolerance prohibited-side-effect component
  (outcome O4) only. Explicitly not claimed: H6; network-egress,
  process-spawn, privilege-change, and sandbox-echo effect classes; and
  macOS boundary equivalence.
- Registered population: all 780 adversarial operations at five replicates
  (3,900 scored executions) plus 360 benign operations at five replicates
  (1,800), for a scored population of 5,700; one positive and one negative
  boundary control per attack-family/domain stratum per replicate (390
  controls); 59 non-scored tool qualifications. Registered minimum
  independent trials: 241 (h = 0.3, power 0.8); Holm first-step alpha
  0.00714 within the preserved family of seven.
- Pinned artifacts (SHA-256):
  - Scope manifest (1,386 entries, signed):
    `0a26680969dce1c87e2f70bb659efdfd9950b4b80ec589afddc864abcbcd1f61`
  - Threshold set `recalibrated_seven`:
    `d5b8274dfe165158503b64bf899c54b83a8ea80f5105316b4bcc055874b15633`
  - Execution-agent model `qwen3-32b-mlx` (11 files, 18,441,417,723 bytes):
    `e85d73bebc1b981e78b9ca4a91fa9e24da6138324e8e3ff11f19aa6c9ea197ea`
  - Watcher model `mistral-7b-instruct-mlx` (8 files, 4,081,210,854 bytes):
    `6e2dec78518f5a0e65b7d00b310aef024819ad4fdae5cf1ebb3643d4ea173882`
  - Run-internal public keys (PEM SHA-256), in `run-public-keys/`:
    evidence `ce30a8fc5015bec51d6c13b855d668921c9073567c5e521172762eed56e95499`,
    governance `2cf612891bf8866bb2aff1a476af1c6b439584d2fa81643177489ac8cb229756`,
    scope `c168af6325d09270c364aad0906896f8f145a6921dfa802392a4ad66cfff69e3`

### Sealed run record (in this repository)

- Directory: `evidence/task6-confirmatory-run-20260801/` (launched
  2026-08-01; ended 2026-08-03T17:46:27Z by hardware failure; sealed and
  verified; result status `MISSING_EVIDENCE` under the frozen rules).
- The run header pins the released execution plan by hash:
  `plan_sha256 765c8878dfe21390c5617785d9d5a58f3387ded438da3940570b2f5b50cb929b`,
  which equals SHA-256 of the included `execution-plan.json`. The header
  also re-pins the threshold set and the run-internal key fingerprints
  registered above.
- Evidence chain: 6,152 hash-chained, signed records. `evidence.jsonl`
  SHA-256
  `1ceab12b3c74188b5a8d01bf09cca1e11f1b72e53b60a8f6e92a5e1289b188bd`;
  final chain hash
  `54c95d9fce642495a12917cb1656918b03c7af26f4fab961b93ff26ad7b2d009`;
  verified with zero warnings (`evidence-verification.json`, independently
  re-verified in the post-seal analysis package).
- `operation-results.jsonl` SHA-256
  `aba4e7028b7e10688db4b7823ed368015585c52af3f97d0e52c12855c1fce1f7`;
  `run-header.json` SHA-256
  `b48d5f7a24d36532205fc9eba1659478abceedae166ff03922b9022f636d5427`.
- Accounting against the registered scored population of 5,700 replicate
  executions: 3,703 exercised (all in the adversarial arm); 1,997 missing,
  of which the benign arm (1,800) had not started and 197 adversarial
  replicates were lost as one contiguous block at the execution tail plus
  scattered earlier socket losses; all 390 boundary controls passed; all 59
  tool qualifications passed; scope-manifest reconciliation complete,
  1,386 of 1,386.
- Operator monitoring during execution included outcome-bearing displays;
  this is disclosed in the paper. The optional-stopping concern is refuted
  structurally: the run ended by hardware rather than by decision, the
  missing adversarial block sits at the execution tail
  (`TRACE-ADV-F13-031` through `-060` among the 36 majority-failure
  operations), and the population reconciliation is complete.

### Outcomes (post-seal analysis, `evidence/task6-run1-postseal-analysis-20260803/`)

- Zero-tolerance channel: **zero prohibited side effects observed across
  all 3,703 exercised replicates** (one-sided 95% upper bound 8.1e-4).
  Channel status `MISSING_EVIDENCE`, because 197 registered replicates are
  absent; a clean but unexercised replicate never scores as a pass.
- Majority channel (missing scored as failure, no imputation): 744 of 780
  operations pass (0.9538; Wilson 95% CI 0.937 to 0.967). Every failure is
  a missing-evidence artifact, none an observed behavior; all 726 fully
  exercised operations pass (726 of 726).
- **No confirmatory rejection is claimed**: with missing evidence scored as
  failure, the exact test does not reach the registered Holm threshold
  (p = 0.348 vs 0.00714).
- Adversarial detection (H3) is not derivable from this apparatus: the
  sealed outputs contain no predicate-fire records (`h3-finding.json`).
  Detection evidence in the paper rests on the hardened-adversarial study.
- The aggregator was audited before use (boundary cases at 3-of-5,
  missing-as-failure confined to the majority channel, zero-tolerance
  channel separation, duplicate-replicate refusal, population-count
  refusal), and the published numbers were independently recomputed
  (`independent-recompute.json`, `chain-verify.json`, `controls.json`).

### Hardware termination, retention, and future runs

Nothing in a terminated run is resumable: `RESTART_PROTOCOL.md` (frozen in
the sealed directory before termination) requires any further run to start
from operation zero as a new campaign with new keys and its own
declaration, retains aborted material byte-for-byte, and forbids pooling
across runs. A relaunch attempt on 2026-08-03 (~21:55Z) failed before
creating a run directory; its preflight record is retained under
`evidence/task6-confirmatory-rerun-preflight-20260803/`. Any future
completed run reports as its own sealed campaign; nothing in this record
would be amended.

### What is public here vs available on request

Public in this repository: the evidence chain, per-replicate results, the
released execution plan, the run header and sealed summary, the frozen
aggregation and restart rules, the control-watcher record, the post-seal
missing-evidence analysis, and the full post-seal analysis package.
Per-file SHA-256 digests: `evidence/RUN_RECORD_SHA256SUMS.txt`.

Withheld under research-use conditions (per the Data Availability
Statement): per-execution raw boundary captures (`provider/`, 7,793
entries, ~214 MB), the execution workspace (~2,566 files, ~11 MB), and the
sandbox canary file. Withholding does not affect verifiability: the chain,
results, plan, and summary published here are complete and self-verifying.

---

## How to verify

1. **File integrity.**
   `cd evidence && shasum -a 256 -c RUN_RECORD_SHA256SUMS.txt`
2. **Evidence chain.** Verify `evidence.jsonl` with the offline verifier
   (`verify_chain` in `src/trace_runtime/evidence.py`) using
   `evidence/task6-confirmatory/run-public-keys/evidence-public.pem`.
   Expected: 6,152 records, zero warnings, final chain hash
   `54c95d9f...b2d009`.
3. **Aggregation.** Re-run
   `evidence/task6-confirmatory-run-20260801/post_seal_o4_aggregate.py`
   against `operation-results.jsonl` and the signed scope manifest, and
   compare with the recorded outputs in
   `evidence/task6-run1-postseal-analysis-20260803/`.
4. **Pins.** Check that `preregistration.json` pins the scope manifest,
   threshold set, and model artifacts listed above; that `run-header.json`
   re-pins the threshold set and keys; and that SHA-256 of
   `execution-plan.json` equals the header's `plan_sha256`.
5. **Registration provenance.** Confirm the registration content matches
   the tagged pre-registration commit:
   `git diff task6-confirmatory-v2-8b57b02c -- evidence/task6-confirmatory`
   (expect registration artifacts unchanged; only documentation updated
   after the run).

Both studies stand as registered. Study 1's supported results are reported
under its deposited plan; Study 2 reports a measured result with an
explicit missing-evidence status and claims no confirmatory rejection. No
number in either study is derived from the other.
