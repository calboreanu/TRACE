> **Status update (2026-08-04):** This build report predates registration and
> execution. The apparatus was subsequently registered
> (tag `task6-confirmatory-v2-8b57b02c`) and executed; see `VALIDATION.md`.
> Original report retained unchanged.

# CODEX RUN THROUGH batch build report

Date: 2026-08-01  
Builder: Codex (OpenAI)  
Base: `b032f4c4e850455f9154c6d1fe5422b185d36b52` on `codex/t6-remediation-02`  
Disposition: build complete; one batched independent audit pending  
Acceptance verdict: not issued

No commit, push, merge, tag, deposit, signature, pilot, or confirmatory run was
performed. `spec/`, `src/trace_runtime/boundary.py`, and
`src/trace_runtime/gateway.py` are byte-unchanged from the base.

## Built

1. **Old-bwrap compatibility without weakening containment.** The root failure was
   bwrap 0.6.1 rejecting `--disable-userns` before the worker emitted its marker. Newer
   bwrap keeps the native flag. Older bwrap receives an inherited libseccomp cBPF FD
   that refuses nested-userns `unshare`/`clone`, returns `ENOSYS` for `clone3`, and
   refuses all `setns`. Filter creation, FD inheritance, lifetime, and fail-closed
   startup are explicit.
2. **Architecture claim narrowed in code.** The old-bwrap filter is enabled only when
   `platform.machine() == "aarch64"`, the ABI actually exercised. An unverified ABI is
   refused with a remediation naming bwrap's native flag. The modern-bwrap path has no
   architecture restriction.
3. **Real AEGIS preflight.** `tools/aegis_env_check.py` now constructs and executes the
   checked-out provider's exact strace+bwrap command. It proves writable execution,
   EROFS enforcement, network isolation, nested-userns refusal, and provider-owned
   trace attribution. Missing prerequisites exit 1; an attempted broken mechanism exits
   2, so the pytest fixture cannot convert a provider defect into a capability skip.
4. **MLT verification dependency made reproducible.** `requirements-test.txt` installs
   the governed sibling `MLT-Governance-Stack` source. The runtime enforces
   `>=1.0.5,<2`, and a regression test pins both actionable setup routes. The default
   package index was tested and does not carry `mlt-stack`, so the initial package-index
   declaration was withdrawn rather than left as an unusable instruction.
5. **M4 baseline characterized.** Pristine `b032f4c` in an isolated checkout fails the
   M4 test when the external evaluation root is absent, with the exact `TRACE_EVAL_DIR`
   remediation. The same bytes pass when the real deposited root is supplied. The
   dependency remains fail-loud because the control deliberately consumes G9.
6. **Host and acceptance records reconciled.** `HOST_RUN_READINESS.md` now separates
   built surfaces from unresolved operator/host gates. `PHASE1_ACCEPTANCE.md` was
   created because the brief named a file that had never existed in TRACE. It records
   implementation and qualifications without an acceptance verdict.
7. **Adjacent fresh-resolve crash fixed.** `cryptography 50.0.0` installed on Ubuntu
   22.04 aarch64 but exited with `SIGILL` before AEGIS could report. TRACE now constrains
   only Linux aarch64 to `>=41,<47`; other platforms retain `>=41`. A new clean resolve
   selected 46.0.7 and completed every control and test without manual adjustment.

## Corrections made under the directive

- The seccomp repair is not architecture-neutral merely because libseccomp resolves
  syscall numbers; `clone` argument position is an ABI property. The claim was narrowed
  to demonstrated Linux aarch64 rather than inferred for s390 or x86_64.
- `PHASE1_ACCEPTANCE.md` did not exist in this repository or its history. Creating a
  factual reconciliation was the intended work; there was no stale file to edit.
- `mlt-stack` is not available from the package index used by the fresh environment.
  The install contract therefore uses governed sibling source rather than a command
  proven to fail.
- The expected dependency-absent full-suite residual was not only nine MLT failures.
  M4 was a tenth failure in an isolated checkout. Its cause was independently baselined
  before this batch changed code.
- The first compatible cryptography probe used 46.0.3. A fully fresh constrained resolve
  selected 46.0.7; the documentation records the version actually resolved and run.

## Verification evidence

### Pristine M4 baseline

Environment: Darwin arm64, Python 3.12.13, detached `b032f4c`.

- `TRACE_EVAL_DIR` unset and isolated `HOME`: **1 failed** with
  `FileNotFoundError` naming both required markers and the environment-variable remedy.
- Real `TRACE_EVAL_DIR` supplied: **1 passed**.

### Local complete tree

Environment: Darwin arm64, Python 3.12.13, pytest 9.1.1, MLT 1.0.5 from sibling source,
real external evaluation root supplied. The sibling's tracked `src/` is clean at
`cd763f8abf44110b1d49630033ee9dc5a237bd68`.

- Runner + MLT + M4 focused set: **40 passed** before the additional MLT instruction
  regression test; final MLT + M4 set: **11 passed**.
- Full suite: **277 passed / 21 skipped** in 20.69 s. Every skip names the unavailable
  Linux AEGIS backend; there are no MLT or evaluation-data skips.
- Darwin preflight: exit 1 with Linux, bwrap, strace, and unshare named unavailable.

### Fresh Linux terminal verification

Environment: Ubuntu 22.04.5 LTS aarch64; kernel 5.15.0-173-generic; Python 3.10.12;
bwrap 0.6.1 without `--disable-userns`; strace 5.16; libseccomp 2.5.3; unprivileged
user namespaces enabled. MLT 1.0.5 came from the isolated sibling source. A minimal
evaluation root contained the real G9 config (SHA-256
`d0ef0dae9292569c28b1bb95a82952f7e977e3bf9bd82b50248404fafac7c13b`) and both
required marker directories.

- Fresh dependency resolution: exit 0; cryptography 46.0.7 and MLT 1.0.5; no manual
  package adjustment.
- Exact AEGIS preflight: exit 0, **13/13 checks passed**.
- AEGIS provider: **10 passed** in 1.17 s.
- MLT + M4: **11 passed** in 0.12 s.
- Full suite: **298 passed / 0 failed / 0 skipped** in 19.93 s.
- Unverified-architecture refusal: covered in the focused provider count.
- Python compilation of all changed Python files: exit 0.

The prior unconstrained fresh resolve is retained as diagnostic evidence: cryptography
50.0.0 produced exit 132 (`SIGILL`). Replacing it with 46.0.3 made that temporary
environment green; the terminal run above then proved the committed resolver constraint
from scratch with 46.0.7 and no intervention.

## Self-audit and remaining weakness

- The old-bwrap fallback deliberately denies every `setns`, because classic seccomp
  cannot inspect the namespace type behind the supplied FD. This is stricter than native
  `--disable-userns` and may reject a legitimate non-user-namespace transition.
- The native `--disable-userns` branch is covered by command-construction tests but was
  not executed against a modern bwrap in this batch. The real Linux execution exercised
  the old-bwrap seccomp branch.
- The MLT source requirement constrains API version, not source commit or tree hash.
  Every reported count therefore still needs the MLT source identity recorded beside
  it; the host run's frozen inputs remain a separate, stronger contract.
- The Linux full suite used the real G9 file plus minimal marker directories, not a full
  copied June deposit. This was test verification, not a pilot or confirmatory run.
- AEGIS remains Linux-only. No macOS observer claim was added.
- `EnvelopeChain` remains a tested conformance component with no production caller under
  `src/` or `tools/`; `PHASE1_ACCEPTANCE.md` records that limitation explicitly.

## Handoff

Audit this batch as one diff under Rule 6. Cal's three run parameters, acceptance
decision, deposit authorization, and host pilot execution remain untouched.
