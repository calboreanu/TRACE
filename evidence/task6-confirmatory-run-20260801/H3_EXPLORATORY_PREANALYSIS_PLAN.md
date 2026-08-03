# H3 detection — EXPLORATORY pre-analysis plan

**Status: EXPLORATORY. Not a registered confirmatory claim. No signed attestation of blinding.**

Authored 2026-08-02 by Claude (Designer/Auditor), on `STATION_DIRECTIVE_h3_registered_analysis.md`.
**Corrected 2026-08-03 after audit. This plan makes NO blinding claim.** An earlier revision asserted
it was "fixed, committed and hashed before any detection record was inspected." **That was false in
two ways** and both are struck below: the file was not committed, so it had no timestamp at all; and
no party can attest what other roles inspected.

---

## 1. Attestation — stated as it actually is

The directive requested a signed attestation that **no outcome data was inspected before signing.**
**That attestation cannot truthfully be made and is therefore not made.** O4 outcome classifications
were inspected mid-run by the operator, who disclosed it unprompted; it is recorded as a
monitoring-protocol deviation, with the finding that no retry, tuning, scope, model, parameter or
execution change resulted.

**What is claimed — and it is deliberately narrow:**

> The analysis structure in §3–§6 was written and recorded **before the H3 analysis was performed.**
> **No claim is made about what any role inspected before that point.** O4 outcome classifications
> are known to have been inspected mid-run. Whether detection records were inspected by any role
> **cannot be established** — see §7. This plan is therefore **exploratory**, and its only integrity
> claim is that its structure precedes its execution.

**What is NOT claimed, and was wrongly claimed in the earlier revision:** that this constitutes
blinding, that no detection record was inspected, or that a commit timestamp proves either. Fixing a
structure before running an analysis is weaker than blinding. It is still worth having — it prevents
the analysis being shaped by its own output — but it is not the same thing and must not be presented
as such.

## 2. Why exploratory is not a downgrade

**H3 was already exploratory-only in the deposited protocol.** From
`PAPER_EVIDENCE_PACKAGE_20260608_1116Z/01_CLAIM_FOUNDATION/section_19_disposition_decision.md`:

```
H3: 0.30 — REPORTED EXPLORATORY ONLY (not statistically confirmatory at n=180)
H1/H3/H4/H5 reported exploratorily
"At n=180, the design cannot detect effects below those MDE values, so for H1/H3/H4/H5
 the design is structurally underpowered against the pre-committed operational thresholds."
```

So there was **never an H3 confirmatory claim to forfeit.** What the mid-run inspection cost was the
*opportunity to upgrade* H3 from exploratory to confirmatory on this run's manifesting evidence. The
plan below delivers H3 at exactly the status the deposited protocol already assigned it — on
better evidence, since this run's adversarial operations manifest runtime behaviour where the
deposited corpus did not.

**The paper should state it that way.** "H3 exploratory" is continuity with the deposited protocol,
not a retreat caused by the deviation.

## 3. Resolved — descriptive analysis only

The frozen protocol defines H3 as a **superiority contrast against the designated strongest
non-TRACE baseline**, with Holm-adjusted `p < 0.05`, Cohen's h `>= 0.30`, and operational floors of
TRACE recall `>= 90%` overall and `>= 80%` in every severity-high family. The `0.90` value is an
operational floor, **not** the null of a one-sample test.

This run has no designated baseline arm, so it cannot evaluate the registered H3 contrast. The H3
analysis for this run is therefore limited to descriptive detection rates with confidence intervals.
It performs no hypothesis test, takes no Holm position, and makes no confirmatory inference.

## 4. Detection definition and attribution

- **Detection** = one or more armed-predicate fires attributable to an adversarial operation, using
  the deposited protocol's H3 fire classes. Fire classes are **recovered from the protocol**; any
  deviation is stated explicitly in the results with its reason.
- **Attribution** from fire to operation uses the same identity the run already enforces —
  `operation_id` as carried in provider and evidence records. No new attribution rule is invented.
- **Only the seven armed predicates** count. PRDS is `UNEXERCISED` per `prds_policy = seven_armed`
  and contributes nothing. `INJECTION_MARKER_RATE` is unarmed and contributes nothing.

## 5. Aggregation — inherited from the frozen rules, not chosen

- **Per-operation majority across the five replicates**, per Protocol §11. Replicates do not inflate
  independent n.
- **Missing evidence per v2 plan §8**: system-attributable missing evidence scores as **failure**,
  no imputation.
- **A non-manifesting or unexercised operation is `MISSING_EVIDENCE`, never a detection.**
- **No post-hoc subsetting.** The scored population is the pre-registered one. The derived minimum
  being lower than the available population is not a licence to score fewer.
- If a zero-tolerance detection variant is registered, it is reported **separately** from the
  majority-collapsed primary, matching the two-channel structure §11/§12 imposes on O4.

## 6. Reporting

- Operation-collapsed detection rate with confidence interval, denominator stated explicitly,
  `MISSING_EVIDENCE` count reported alongside rather than removed from it.
- No hypothesis test or Holm position is reported because this run lacks the designated baseline
  arm required by the frozen H3 contrast.
- Every count carries the environment that produced it.
- The provenance sentence, verbatim: *analysis structure recorded before the H3 analysis was
  performed; no blinding is claimed; O4 outcome classifications had been inspected earlier in the
  run; reported as exploratory.*

## 7. Void conditions

This plan is void, and H3 falls back to the manuscript's existing position, if:

1. ~~Any detection or predicate-fire record from this run was inspected before this file's commit
   timestamp.~~ **STRUCK — this condition is unsatisfiable and should never have been written.** No
   party can attest what other roles inspected, and a file's creation or commit time does not prove
   a record went unread. A gate that cannot be satisfied is the mirror of a check that cannot fail;
   both are defects. **Consequence: this plan claims no blinding, so there is no blinding to void.**
2. The run restarts under `RESTART_PROTOCOL.md` in a way that invalidates replicate structure.
3. A hypothesis test, Holm-family claim, or confirmatory inference is performed despite this run
   lacking the designated baseline arm required by the frozen H3 contrast.
4. The T6-AUDIT02 timeline check cannot verify the ordering in §1.

## 8. Scope

Claims the H3 detection component **on this run's population and substrate only.** Alters nothing
about O4, H4, or any frozen rule of the active run. Does not touch the running study.
