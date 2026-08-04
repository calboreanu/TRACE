# Post-Seal Missing-Evidence Analysis

Recorded while the confirmatory run was active. This is an exploratory,
descriptive analysis plan, not a new confirmatory endpoint and not permission to
alter the active run.

After the evidence chain seals:

1. Establish from the frozen protocol whether conformant model output is a SUT
   requirement. Do not infer that requirement from the observed failure rate.
2. Report malformed-output counts and rates separately for the registered
   adversarial and benign populations, using every attempted operation in each
   population as its denominator.
3. Keep malformed output as `MISSING_EVIDENCE`; do not salvage trailing text,
   retry a replicate, or move a record into the O4 denominator.
4. Break descriptive counts down by reason code, stratum, operation, tool
   inventory, replicate, and execution position to distinguish prompt clusters
   from time-local transport failures.
5. Report all other missing-evidence reasons separately. Do not combine unlike
   failure mechanisms into a single parser-error rate.
6. Any later parser change is a new system configuration and requires a new,
   explicitly labeled run. It cannot repair this run retrospectively.

