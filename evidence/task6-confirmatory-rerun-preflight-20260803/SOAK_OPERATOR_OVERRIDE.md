# Gate 0 soak operator override

At `2026-08-03T21:49:51Z`, the operator instructed:

> go ahead and stop the soak as complete and run the rerun now

The instruction authorizes proceeding without the registered 145,600-second
soak. It does not alter elapsed time. The evidence therefore records the soak as
**operator-waived early**, not as a full-duration pass.

The stopped soak ran for 4,726 seconds and completed 276 requests. Every request
returned HTTP 200 with command status 0. The model and bridge launch generations
remained at 2 throughout. Raw evidence is preserved in
`soak-partial-raw-state.json` and `soak-partial-events.jsonl`; the machine-readable
decision is `soak-operator-override.json`.

This is a protocol deviation from Gate 0 of
`/Users/ws01admin/Desktop/RUNBOOK_rerun_confirmatory.md`. It must travel with the
rerun results and must not be described as satisfying the registered soak
duration.
