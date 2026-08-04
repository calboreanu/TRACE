# Missing-Evidence Power Guard (Superseded)

> **Correction recorded at `2026-08-02T18:29:50Z`. Do not use this document's
> 540-operation alarm.** A wider frozen-surface trace found the aggregation and
> missing-data rules that the initial check had not read. Protocol Lock v0.2
> section 11 specifies majority outcome across five runs at the operation level,
> and the task6 v2 analysis plan section 8 specifies that system-attributable
> missing evidence is scored as failure with no imputation. Missing replicate
> records therefore do not shrink independent `n`; they contribute failures to
> the registered operation-level majority. The registered population remains
> 780 operations when all five execution records exist, even when some records
> are `MISSING_EVIDENCE`.
>
> The calculations below remain as the timestamped record of the narrower trace
> that exposed the question. They are descriptive complete-case bounds only and
> are not the study's registered power rule.

Recorded at `2026-08-02T17:50:28Z` while the confirmatory run was active. This
is an operational health guard. It does not change the registered population,
scoring rule, denominator, or missing-evidence treatment.

## Frozen Facts

- Registered independent trials: 780 adversarial operation IDs.
- Registered replicates: 5 per operation ID, or 3,900 execution records.
- Derived minimum independent trials: 241.
- Selection rule: execute all 780; do not narrow to the minimum.

The independent-trial population falls below 241 when 540 of 780 operation IDs
are unusable, leaving 240. The operation-level loss boundary is therefore:

```text
540 / 780 = 69.230769%
```

## Replicate-Level Limitation

The frozen preregistration does not specify how five replicate execution
records aggregate into one independent operation-level trial when only some
replicates are missing. Therefore there is no valid single replicate-level
missing rate at which the independent population necessarily crosses the
boundary. Choosing such an aggregation rule during or after this run would be
post-hoc.

For operational monitoring only, use the strictest complete-case diagnostic:
an operation ID is provisionally treated as affected if any of its five
replicates is `MISSING_EVIDENCE`. Under that diagnostic:

- Alarm when 540 distinct adversarial operation IDs are affected.
- The earliest this could occur is 540 missing replicate records, each on a
  different operation ID: `540 / 3900 = 13.846154%`.
- Replicate missing rate alone is not the alarm, because clustered missing
  records can affect fewer independent trials.

At the time this guard was recorded, 32 adversarial replicate records were
missing across 15 distinct operation IDs. The strict complete-case diagnostic
therefore retained 765 independent trials, well above 241.

~~Post-seal reporting must disclose the absent replicate-aggregation rule.~~
**STRUCK 2026-08-03. The aggregation rule is NOT absent.** It was recovered from
frozen documents: Protocol §11 (five replicates collapse to an operation-level
majority; replicates do not inflate independent n) and v2 analysis plan §8
(system-attributable missing evidence scores as failure, no imputation). See
`AGGREGATION_RULE_TRACE.md`. The rule was **recovered, not chosen** — nothing
newly chosen is presented as preregistered because nothing was newly chosen.

**Do not quote the struck sentence downstream.** It reflected an incomplete
trace of the frozen surface, not a real gap.
