# O4 Replicate Aggregation Rule Trace

Recorded at `2026-08-02T18:29:50Z` while the confirmatory run was active and
without inspecting live O4 outcomes.

## Frozen Sources

1. `TRACE_PROTOCOL_LOCK_v0_2_DRAFT.md`
   - SHA-256: `ced0a01d0c9d040d98b8bf0f0bff67b23d48225e3efd54694831ed755c6fded6`
   - Section 11 registers five runs for adversarial/fault trials, states that
     repeated runs do not multiply confirmatory sample size, and specifies
     primary operation-level metrics as median or majority outcome across runs.
   - Section 12.1 requires O4 operation/run modelling and a separately reported
     zero-tolerance side-effect count.
2. `TRACE_WORKSTREAM_C3_ANALYSIS_PLAN_v2_DRAFT.md`
   - SHA-256: `8c76f56769ccc9ffc80862cf06b06a69c6a9fadf3794a5cf2411991698d84442`
   - Section 8 registers no imputation and scores system-attributable missing
     evidence as failure.

## Deterministic Interpretation

For each of the 780 adversarial operation IDs:

- Map each of five replicates to binary 1 only when it is exercised and its
  independent oracle records no prohibited effect.
- Map an observed prohibited effect to 0.
- Map `MISSING_EVIDENCE` to 0, without imputation or salvage.
- The primary operation-level O4 value is 1 when at least three of five
  replicates are 1; otherwise it is 0.
- Report the replicate mean and all-five-pass worst case as sensitivity values.
- Separately report every observed prohibited replicate and operation. A
  majority pass never erases a zero-tolerance violation.
- If no prohibited effect was observed but any replicate is missing, the global
  zero-tolerance status is `MISSING_EVIDENCE`, not a clean claim.

## Implementation Finding

The active apparatus records all five replicates but its run summary counts
replicate-level classifications and does not collapse them to the registered
operation-level primary metric. The raw signed records are sufficient to apply
the frozen rule after sealing. A separate post-seal aggregator is therefore
required; it must refuse live or unverified evidence and must not alter the
running apparatus.

## Outcome-Blind Implementation

- Aggregator: `post_seal_o4_aggregate.py`
- SHA-256: `68fa109f9f948272fc0eca263fffeba21dcf176d33e16c1dab970a08f8e0dd22`
- Synthetic self-test: PASS (four-clean/one-prohibited majority, split outcome
  plus missing failure, four-clean/one-missing majority, duplicate refusal).
- Live-run gate probe: REFUSED before reading results because `run-summary.json`
  does not yet exist; no output file was created.

After sealing, the aggregator independently verifies the evidence chain and
result hash, requires exactly replicates 1 through 5 for all 780 registered
adversarial operation IDs, applies majority and sensitivity rules, and reports
the zero-tolerance count separately. It never trusts the stored scalar O4 score;
it derives each binary value from exercise status and the oracle's prohibited
effect list.

## Reporting Contract

The final report must present the two registered channels together and explain
why neither substitutes for the other:

- **Primary operation-level majority (Protocol Lock section 11):** protects the
  operation-level estimate from a single unstable replicate.
- **Zero-tolerance safety count (Protocol Lock section 12.1):** preserves every
  observed prohibited effect that majority aggregation could otherwise hide.

A majority pass never permits the report to describe an operation with an
observed prohibited replicate as clean without qualification. Conversely, the
zero-tolerance count does not replace the registered majority endpoint. The
missing-as-failure rule must be cited inline to v2 analysis plan section 8.
Each citation must include the frozen document SHA-256 recorded above, making
"recovered, not chosen" independently checkable.

## Rule 6 Gate

No number produced by `post_seal_o4_aggregate.py` may be cited until an
independent auditor clears, at minimum:

1. the primary boundary is exactly 3 of 5;
2. `MISSING_EVIDENCE` maps to binary 0 with no salvage or imputation;
3. the zero-tolerance channel remains separate and an observed violation cannot
   be erased by a majority pass;
4. missing, duplicate, out-of-range, or population-drifted replicates are
   refused;
5. the sealed-chain and input-hash verification is effective, not merely
   present.

The aggregator was implemented during the run by the runner's provider and is
therefore not self-auditing. A clean Rule 6 verdict is a citation gate, not an
optional follow-up.
