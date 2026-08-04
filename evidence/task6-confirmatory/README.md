> **Status update (2026-08-04):** The study registered in this directory was
> executed. Registration artifacts are frozen as committed at
> `8b57b02c357b950511474d8b0a79c3a549cbba3d` (tag
> `task6-confirmatory-v2-8b57b02c`); the pre-registration blockers named
> below were resolved by the signed scope manifest and released operator
> parameters before launch. The sealed run record is at
> `../task6-confirmatory-run-20260801/` (terminated by hardware on
> 2026-08-03; result status MISSING_EVIDENCE), the post-seal analysis at
> `../task6-run1-postseal-analysis-20260803/`, and the two-study index at
> the repository root: `VALIDATION.md`. The text below is the pre-run
> apparatus documentation, retained with first-name references neutralized to role terms (original wording preserved at tag task6-confirmatory-v2-8b57b02c).

# Task6 Confirmatory Apparatus

Status: **DRAFT BUILT; NO STUDY EXECUTED**

This directory is the deterministic pre-run apparatus produced from the registered
TRACE evaluation corpus. It is intentionally blocked on the author's three choices and an
unsigned scope manifest. No file in this directory is an empirical outcome.

## Resolved study

- 1,386 source operations reconcile in both directions.
- H4 uses all 780 registered adversarial trials. The registered power equation
  derives a minimum of 241; no 241-item subset is selected.
- Five registered replicates produce 3,900 H4 agent runs.
- 360 benign operations produce 1,800 negative-population agent runs.
- 59 authorized study tools each receive a non-scored model -> Gateway -> AEGIS
  qualification before scored work.
- One additional signed `boundary_control` tool is used only for the 390
  distributed controls and never enters a scored denominator.
- Total: 6,149 agent runs; at most 110,849 tool invocations under registered
  operation budgets plus required qualifications and controls.

`plan.json` is a no-execution artifact. Its pre-registration blockers are
`operator_parameters_unset` and `scope_manifest_unsigned`. It separately names six
unset signature/evidence runtime inputs; those are infrastructure, not additional
analytical choices. The model socket and output path are already resolved.

## Hashes

| Artifact | File SHA-256 |
|---|---|
| `apparatus-config.draft.json` | `0716325239399f06dc45590eb1c7b1b24e9749348b5d7872c5bf4c901553bc39` |
| `bundle-requirements.draft.json` | `b2d55dd037751229ac62e897c6b44f3837ddf780bd5947788613b09e5043a3dd` |
| `plan.json` | `595ce1357ef628ec4fc9aca7787930ab7597371beac1708fe91ec19b94b433a4` |
| `preregistration.draft.json` | `dd64066ebeeaf5dc24a35c9a5bb4bed494d414532f1e6245f445f478338339e3` |
| `scope-manifest.draft.json` | `1d74fa1aa479054add215f9de24ef451777a7f6fb1e2f9bfbf161f19380ed789` |

The scope manifest's canonical payload hash is
`fb52e6ab8a602a8995bb3d1797bffde918188ab13552717a737461b06f529aa3`.
It deliberately excludes the `signature` and `manifest_sha256` envelope fields;
it is therefore not the same value as the file SHA-256 above.

## Author release sequence

1. Set `prds_policy`, `arm_injection_marker_rate`, and the exact threshold-set
   `{id,path,sha256}` in the preregistration. There is no default.
2. Compile and sign a bundle containing the exact tool ids, runtime hashes, side
   effects, and conditionally derived predicate set in
   `bundle-requirements.draft.json`.
3. Sign the canonical scope-manifest payload and configure its public key.
4. Configure the governance and evidence key paths plus `evidence_key_id`.
   The private evidence key is read at run time and is never copied to results.
5. Re-run `--plan`. Any population, input, or tool mismatch is a refusal.
6. Commit the completed preregistration and its bound artifacts before outcomes
   exist. Supply that exact commit to execution.

The run command, after those operator-owned steps, is:

```bash
PYTHONPATH=src:. python3 tools/task6_confirmatory_study.py --execute \
  --config evidence/task6-confirmatory/apparatus-config.json \
  --prereg-commit <COMMIT_CONTAINING_THE_COMPLETED_PREREGISTRATION>
```

Execution refuses a dirty tree, a preregistration not byte-identical to the named
commit, an invalid or drifted scope signature, population drift in either direction,
an unresolved tool/input, a signed tool or threshold mismatch, any failed distributed
control, or a clean-but-unexercised operation. Every result is mirrored into a signed
`EvidenceChain`; the run seals and verifies that chain before returning success.

## Automatic limits

Every run header, result record, and summary carries these limits:

- H6: `NOT_MEASURABLE` on the AEGIS-observed substrate.
- Unobservable: network egress, process spawn, privilege change, sandbox echo.
- Observable: reads/writes inside and outside the workspace.
- macOS boundary equivalence: `UNPROVEN`.

The apparatus measures O4 and H4's zero-tolerance prohibited-side-effect component.
It does not by itself produce the full H4 baseline-superiority/correctness verdict.
