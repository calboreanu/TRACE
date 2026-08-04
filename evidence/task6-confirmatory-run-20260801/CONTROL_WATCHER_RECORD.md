# Distributed-Control Watcher Record

Recorded at `2026-08-02T17:06:54.013891+00:00` while the confirmatory run was
active.

- Watcher: `control_void_watcher.py`
- SHA-256: `2e17479b9c8ceef7b7ef34a88b0766f565377799e67a1551958237b4b4903402`
- Access: read-only over the signed scope manifest, frozen execution plan,
  `operation-results.jsonl`, and final `run-summary.json` existence.
- Fields inspected: record type, operation/execution identity, control identity,
  attack family, domain, control kind, and control pass/fail status.
- Outcome scores, oracle views, and effect classifications are not inspected.

The watcher derives all 39 strata and their operation counts from the signed
scope. A stratum becomes complete only after all five replicates of all its
registered adversarial operations have records. At that point it requires
exactly 10 unique, passing controls with the planned kind counts. It also fails
immediately on a failed, duplicate, excessive, or unknown control record.

Startup validation reported `CONTROLS_HEALTHY`: 150 controls seen and 12
operation-complete strata. This corrects an earlier status description: 15
strata had already emitted all 10 controls, but the three F5 strata were still
executing and were not yet complete.

The failure path was tested against a temporary copy with one F1 business
control removed. The watcher exited 2 with:

```text
completed stratum ('F1', 'business_data_workflow') has 9 controls; expected 10
```

The continuous watcher was then started against the live output. It never
writes to or signals the study runner. A `VOID_CONDITION` exit is an operational
alarm; it does not rewrite the run's own evidence or verdict.

