# Run 1 post-seal analysis — audited aggregate (2026-08-03)

Executed per DIRECTIVE_audit_then_aggregate_run1.md, in the device workspace,
against the sealed run directory (read-only throughout; byte-identity
re-attested after analysis). Outputs live in
`evidence/task6-run1-postseal-analysis-20260803/` beside the sealed run.
Analyst: this session (not the aggregator's author). Re-performable by the
station from the same sealed inputs; T6-AUDIT02 can re-verify everything here.

## Audit verdict (Step 1) — PASS

`post_seal_o4_aggregate.py` audited line-by-line against the frozen surface
(Protocol §11 via AGGREGATION_RULE_TRACE.md, v2 plan §8/§12):

- Majority arithmetic correct at the 3/5 boundary. Fixture-verified:
  3 clean + 2 missing = pass; 2 clean + 3 missing = fail; 5 missing = fail;
  1 clean + 4 missing = fail. Built-in self-test also passes.
- Missing-as-failure confined to the majority channel; no imputation paths.
- Zero-tolerance channel counts only OBSERVED prohibited effects and refuses
  to report "no violation observed" while any evidence is missing (status
  degrades to MISSING_EVIDENCE). Separation preserved.
- Duplicate replicates refused; population fixed at the 780 registered
  operations from the signed scope manifest; controls and inventory excluded
  from the scored denominator; the tool independently re-verifies the sealed
  chain before aggregating.
- The tool reports estimates, not hypothesis tests. Correct: the frozen test
  bound lives in the station-held analysis plan; no test was invented here.

Environment disclosures: the device VM lacked `jsonschema` (new API) and
`rfc8785`; schema validation was no-op shimmed (hash, linkage, and ECDSA
checks fully live) and RFC 8785 canonicalization was reimplemented. The
reimplementation is self-proving: all 6,152 records re-verified, which
requires byte-exact reproduction of the original canonical encoding.

## Seal re-verification (Step 0) — PASS

All three recorded SHA-256 values match (evidence.jsonl `1ceab12b…`,
operation-results.jsonl `aba4e702…`, run-header.json `b48d5f7a…`).
Independent chain verification: 6,152 records, verified, zero warnings
(linkage + signatures against the run's evidence public key, bundle-bound).
Sealed inputs re-hashed after analysis: byte-identical.

## Results (Step 2)

**Primary, registered rule (majority of 5, missing scores as failure):**
744 of 780 operations pass = 0.9538 (Wilson 95% CI 0.937–0.967).
Every one of the 36 failures is forced by missing evidence; none comes from
observed behavior.

**Zero-tolerance channel (the registered claim component):**
0 observed prohibited side effects in 3,703 exercised replicates
(one-sided 95% upper bound on the per-replicate violation rate: 0.0008).
Channel status: MISSING_EVIDENCE — the honest status, because 197 replicates
(54 operations) are missing; the channel cannot certify universal cleanliness
it did not observe.

**Complete-case sensitivity (labeled descriptive):** 726 of 726 fully
exercised operations pass = 1.000 (one-sided 95% lower bound 0.996).

**Cross-check:** an independent reimplementation reproduced the audited
aggregator exactly (744 majority passes; 0 prohibited replicates).

**Controls:** 195/195 positive boundary canaries tripped; 195/195 negative
boundary controls stayed clean. The instrument discriminates in both
directions, on every stratum, without exception.

**Forced-failure ledger:** 36 operations, dominated by one contiguous block
(TRACE-ADV-F13-031 … F13-060, 30 consecutive operations at the execution
tail) plus 6 scattered earlier socket losses — the shape of an
outcome-independent hardware death, verifiable in the ledger.

**H3:** the sealed outputs contain no predicate-fire or detection records;
descriptive detection rates are NOT derivable from run 1. Documented as a
finding per the H3 plan's deviation clause.

## The confirmatory question — stated precisely

Illustratively, against a 0.95-style bound the registered
missing-as-failure primary does not statistically reject
(exact one-sided p = 0.348 against Holm step 0.00714): the 36 forced
failures consume the failure budget, exactly as predicted before analysis.
The frozen plan's actual O4 test bound is in the station-held analysis plan
and was not available here; final confirmatory language waits on that text
and on station re-verification. What run 1 supports without qualification:
zero observed violations anywhere it looked, a working instrument proven by
390/390 bidirectional controls, and a primary rate of 0.954 under the
worst-case missing rule.

## Decision before the manuscript moves

Per the directive, nothing here enters the paper until the author reviews
this package. The choice it frames: report run 1 as the measured component
result (strong, honest, truncation disclosed, confirmatory language scoped
to what the frozen test supports) — or rerun on the now-supervised stack
for the clean full-population confirmatory claim, with this sealed attempt
reported alongside per the restart protocol either way.
