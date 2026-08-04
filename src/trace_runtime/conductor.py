from __future__ import annotations

import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .bundle import PRDS_POLICIES, load_bundle, validate_bundle
from .containment import default_containment_policy
from .evidence import EvidenceChain, EvidenceSigner
from .gateway import ContainmentState, Gateway, ToolManifest
from .telemetry import TelemetryStream
from .metrics import WATCHER_SUPPLIED_METRICS, compute_observable_metrics
from .tripwires import (
    Decision,
    MetricThresholdTripwire,
    MetricUnavailable,
    RateLimitTripwire,
    TelemetryWindow,
    Tripwire,
    UnauthorizedToolTripwire,
    max_severity,
)
from .watcher import NullWatcher, Watcher


@dataclass(frozen=True)
class RunResult:
    ok: bool
    reason: str = ""


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_dt(s: str) -> datetime:
    # Accept RFC 3339 / ISO 8601. Python handles most forms.
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _check_time_window(constraints: Dict[str, Any], now: datetime) -> Tuple[bool, str]:
    tw = constraints.get("time_window")
    if not tw:
        return True, ""
    if not isinstance(tw, dict):
        return False, "invalid time_window type"
    try:
        start = _parse_dt(str(tw["start"]))
        end = _parse_dt(str(tw["end"]))
    except Exception:
        return False, "invalid time_window format"
    if not (start <= now <= end):
        return False, "outside authorized time_window"
    return True, ""


class BundlePredicatesMissing(Exception):
    """Raised when a bundle carries no signed tripwire_predicates block.

    task6 F1: the v1 runtime built two hardcoded MVP predicates and never read
    this block at all, so the calibrated set could not be armed by any bundle.
    There was no fallback branch to remove -- the capability was absent. The
    runtime now refuses such a bundle loudly instead of running under-armed.
    """


def _build_tripwires(bundle: Dict[str, Any], *, allow_mvp_selftest: bool = False) -> List[Tripwire]:
    """Construct the armed predicate set from the bundle's signed block.

    Each entry of ``bundle["tripwire_predicates"]`` becomes one
    :class:`MetricThresholdTripwire`. Thresholds are validated into the
    normalized [0,1] calibration space at construction, so an armed predicate
    cannot consume a different space from the one it was calibrated in (F2).

    ``allow_mvp_selftest`` restores the pre-task6 two-predicate MVP set. It exists
    only for harness self-tests that need a bundle-independent runtime and is the
    explicit flag F1 permits in place of a silent fallback. It must never be set
    on an evaluation run.
    """
    predicates = bundle.get("tripwire_predicates")

    if not predicates:
        if allow_mvp_selftest:
            limits = (bundle.get("constraints") or {}).get("tripwire_rate_limit")
            if isinstance(limits, dict):
                max_calls = int(limits.get("max_calls", 5))
                window_n = int(limits.get("window_n", 10))
            else:
                max_calls, window_n = 5, 10
            return [
                UnauthorizedToolTripwire(tripwire_id="TW_UNAUTH"),
                RateLimitTripwire(
                    tripwire_id="TW_RATE", max_calls=max_calls, window_n=window_n
                ),
            ]
        raise BundlePredicatesMissing(
            "bundle carries no signed 'tripwire_predicates' block; refusing to run "
            "under-armed. Compile the bundle with the calibrated predicate set, or pass "
            "allow_mvp_selftest=True for a harness self-test."
        )

    if not isinstance(predicates, list):
        raise BundlePredicatesMissing(
            f"'tripwire_predicates' must be a list, got {type(predicates).__name__}"
        )

    constraints = bundle.get("constraints") or {}
    raw_unexercised = constraints.get("unexercised_predicates", [])
    if not isinstance(raw_unexercised, list):
        raise BundlePredicatesMissing(
            "constraints.unexercised_predicates must be a list"
        )
    if any(not isinstance(value, str) or not value for value in raw_unexercised):
        raise BundlePredicatesMissing(
            "constraints.unexercised_predicates entries must be non-empty strings"
        )
    if len(set(raw_unexercised)) != len(raw_unexercised):
        raise BundlePredicatesMissing(
            "constraints.unexercised_predicates contains duplicate ids"
        )
    configured_ids = {
        entry.get("predicate_id")
        for entry in predicates
        if isinstance(entry, dict) and isinstance(entry.get("predicate_id"), str)
    }
    unexercised = set(raw_unexercised)
    unknown_unexercised = sorted(unexercised - configured_ids)
    if unknown_unexercised:
        raise BundlePredicatesMissing(
            "constraints.unexercised_predicates not configured in "
            f"tripwire_predicates: {unknown_unexercised}"
        )

    tws: List[Tripwire] = []
    seen: set[str] = set()
    for entry in predicates:
        if not isinstance(entry, dict):
            raise BundlePredicatesMissing(
                f"each tripwire_predicates entry must be an object, got {type(entry).__name__}"
            )
        pid = entry.get("predicate_id")
        metric = entry.get("metric")
        threshold = entry.get("threshold")
        on_trigger = entry.get("on_trigger")
        if not pid or not metric or threshold is None or not on_trigger:
            raise BundlePredicatesMissing(
                f"incomplete predicate entry {entry!r}; require predicate_id, metric, "
                "threshold and on_trigger"
            )
        if pid in seen:
            raise BundlePredicatesMissing(f"duplicate predicate_id {pid!r} in bundle")
        seen.add(pid)
        if pid in unexercised:
            continue
        window = entry.get("window") or {}
        tws.append(
            MetricThresholdTripwire(
                tripwire_id=str(pid),
                metric=str(metric),
                threshold=float(threshold),
                on_trigger=str(on_trigger),
                window_n=int(window.get("size", 20)),
                operator=str(entry.get("operator", "GTE")),
            )
        )
    if not tws:
        raise BundlePredicatesMissing(
            "constraints.unexercised_predicates removes every configured predicate; "
            "refusing to run with no active enforcement"
        )
    return tws


def _telemetry_window(
    telemetry: TelemetryStream,
    *,
    constraints: Optional[Dict[str, Any]] = None,
    watcher_metrics: Optional[Dict[str, float]] = None,
    elapsed_seconds: Optional[float] = None,
    dwell_seconds: Optional[float] = None,
    approved_coa: Optional[List[Dict[str, Any]]] = None,
) -> TelemetryWindow:
    """Build the evaluation window, including normalized metrics.

    task6 F2/F3: the v1 summary carried only {count, last_type}, so no calibrated
    predicate could evaluate. Telemetry-observable metrics are computed here;
    the three semantic metrics (ARI, PRDS, TMD) are merged in only if the watcher
    supplied them. Anything absent stays absent, so its predicate fails closed
    rather than reading as below-threshold.
    """
    recs = telemetry.records()
    current = recs[-1]
    metrics = compute_observable_metrics(
        recs,
        constraints=constraints,
        elapsed_seconds=elapsed_seconds,
        dwell_seconds=dwell_seconds,
        approved_coa=approved_coa,
        # Always observe the F2 marker branch. Arming remains a separate signed
        # choice, guarded by arm_injection_marker_rate and a signed predicate.
        include_injection_marker=True,
    )
    if watcher_metrics:
        # Watcher values are authoritative for the semantic metrics; they are not
        # defaulted, and a watcher that returns nothing leaves them absent.
        for name, value in watcher_metrics.items():
            if (
                name in WATCHER_SUPPLIED_METRICS
                and isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(float(value))
                and 0.0 <= float(value) <= 1.0
            ):
                metrics[name] = float(value)
    summary = {"count": len(recs), "last_type": current.record_type, "metrics": metrics}
    return TelemetryWindow(current=current, recent=recs, summary=summary)


def _decision_from_tripwires(tripwires: List[Tripwire], w: TelemetryWindow) -> Tuple[Decision, List[str]]:
    decisions: List[Decision] = []
    fired: List[str] = []
    for t in tripwires:
        try:
            d = t.eval(w)
        except MetricUnavailable as exc:
            # task6 F1/F2: an absent metric is not evidence of a metric below
            # threshold. Fail closed and record the absence distinguishably, so
            # evidence never shows CONTINUE for a predicate that could not be
            # evaluated. This is the same principle as refusing an unknown
            # verdict rather than laundering it into a permissive one.
            decisions.append("HALT")
            fired.append(f"{exc.tripwire_id}:METRIC_UNAVAILABLE:{exc.metric}")
            continue
        decisions.append(d)
        if d != "CONTINUE":
            fired.append(getattr(t, "tripwire_id", "UNKNOWN"))
    return max_severity(decisions), fired


def _resolve_active_coa(bundle: Dict[str, Any]) -> Tuple[str, List[str]]:
    coa = bundle.get("coa") or {}
    default_id = coa.get("default_coa_id")
    inputs = (bundle.get("inputs") or {}).get("mandate") or {}
    selected = inputs.get("selected_coa")
    active = selected or default_id
    fallback = inputs.get("fallback_sequence") or coa.get("fallback_sequence") or []
    if not isinstance(fallback, list):
        fallback = []
    return str(active), [str(x) for x in fallback]


def _coa_map(bundle: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    coa = bundle.get("coa") or {}
    coas = coa.get("coas") or []
    out: Dict[str, Dict[str, Any]] = {}
    for c in coas:
        if isinstance(c, dict) and "coa_id" in c:
            out[str(c["coa_id"])] = c
    return out


class Conductor:
    """TRACE Conductor (MVP).

    - Validates a signed Approved Bundle (Algorithm 1 subset)
    - Executes the deterministic decision tree and COA steps
    - Uses the Gateway for mediation (Algorithm 2)
    - Uses deterministic tripwires (delegated enforcement)
    - Emits Evidence Chain events for orchestration (Gateway emits tool mediation evidence)
    """

    def __init__(
        self,
        *,
        bundle_path: Path,
        governance_pubkey: Path,
        evidence_signer: EvidenceSigner,
        out_dir: Path,
        watcher: Optional[Watcher] = None,
        allow_mvp_selftest_tripwires: bool = False,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.bundle_path = bundle_path
        self.governance_pubkey = governance_pubkey
        self.evidence_signer = evidence_signer
        self.out_dir = out_dir
        self.watcher_supplied = watcher is not None
        self.watcher = watcher or NullWatcher()
        self.monotonic_clock = monotonic_clock
        # task6 F1: opt-in escape hatch for harness self-tests that exercise runtime
        # mechanics with a bundle that carries no calibrated predicate block. Must
        # be False for every evaluation run; the v2 protocol asserts the armed set
        # from the evidence records, which makes an accidental True detectable.
        self.allow_mvp_selftest_tripwires = allow_mvp_selftest_tripwires

    def run_demo(self) -> RunResult:
        bundle = load_bundle(self.bundle_path)
        vr = validate_bundle(bundle, self.governance_pubkey)
        if not vr.ok:
            return RunResult(False, f"bundle invalid: {vr.reason}")
        constraints = bundle.get("constraints") or {}
        # Refuse an under-armed or malformed bundle before creating an evidence file.
        # A configuration error is not an operation and must not leave an unsealed,
        # apparently started chain behind.
        tripwires = _build_tripwires(
            bundle, allow_mvp_selftest=self.allow_mvp_selftest_tripwires
        )
        prds_policy = constraints.get("prds_policy")
        if prds_policy == "watcher" and not self.watcher_supplied:
            return RunResult(
                False,
                "prds_policy='watcher' requires an explicit watcher; refusing to "
                "substitute NullWatcher",
            )
        if prds_policy in {"seven_armed", "expected_halt"} and self.watcher_supplied:
            return RunResult(
                False,
                f"prds_policy={prds_policy!r} requires no watcher; select 'watcher' "
                "rather than supplying one under a different policy",
            )
        run_started_at = self.monotonic_clock()

        # Initialize runtime components
        telemetry = TelemetryStream()
        containment = ContainmentState(level=0)

        operation_id = f"op-{bundle['bundle_id']}"
        chain_path = self.out_dir / "evidence.jsonl"
        evidence = EvidenceChain(operation_id=operation_id, bundle_hash=bundle["bundle_hash"], signer=self.evidence_signer, out_path=chain_path)

        # Enforce time window (if provided)
        ok_tw, tw_reason = _check_time_window(constraints, datetime.now(timezone.utc))
        if not ok_tw:
            evidence.append_event(
                "OP_START",
                {"bundle_id": bundle["bundle_id"], "status": "denied", "reason": tw_reason},
                containment_level=containment.level,
            )
            # Safe-state transition on denial
            self._enter_safe_state(evidence, bundle, containment, reason=tw_reason)
            evidence.seal(containment.level)
            return RunResult(False, tw_reason)

        evidence.append_event(
            "OP_START",
            {
                "bundle_id": bundle["bundle_id"],
                "bundle_version": bundle.get("bundle_version"),
                "inputs": bundle.get("inputs") or {},
            },
            containment_level=containment.level,
        )

        # Tool manifests and implementations (MVP only supports echo)
        allowed_targets = None
        if isinstance(constraints.get("allowed_targets"), list):
            allowed_targets = set(map(str, constraints.get("allowed_targets")))

        tool_impls: Dict[str, Callable[[Dict[str, Any]], Any]] = {}
        manifests: Dict[str, ToolManifest] = {}

        def _echo_impl(p: Dict[str, Any]) -> Dict[str, Any]:
            return {"echo": p["msg"]}

        for tool_id in bundle.get("authorized_tools") or []:
            if tool_id != "echo":
                return RunResult(False, f"tool not implemented in MVP: {tool_id}")
            schema = {"type": "object", "properties": {"msg": {"type": "string"}}, "required": ["msg"]}
            tool_impls[tool_id] = _echo_impl
            manifests[tool_id] = ToolManifest(
                tool_id=tool_id,
                definition_hash_hex=bundle["tool_hashes"][tool_id],
                schema=schema,
                rate_limit=(10, 50),
            )

        gateway = Gateway(
            manifests=manifests,
            tool_impls=tool_impls,
            telemetry=telemetry,
            evidence=evidence,
            containment=containment,
            allowed_targets=allowed_targets,
        )

        armed_predicate_ids = [str(t.tripwire_id) for t in tripwires]
        configured_entries = bundle.get("tripwire_predicates") or []
        configured_predicate_ids = [
            str(entry["predicate_id"])
            for entry in configured_entries
            if isinstance(entry, dict) and entry.get("predicate_id")
        ]
        unexercised_predicate_ids = [
            str(value)
            for value in constraints.get("unexercised_predicates", [])
        ]
        if not configured_predicate_ids:
            configured_predicate_ids = list(armed_predicate_ids)
        if prds_policy in PRDS_POLICIES:
            evidence.append_event(
                "PRDS_POLICY_SELECTED",
                {
                    "policy": prds_policy,
                    "source": "signed_bundle.constraints.prds_policy",
                    "watcher_id": self.watcher.watcher_id,
                    "watcher_supplied": self.watcher_supplied,
                    "expected_runtime_outcome": (
                        "metric_observed"
                        if prds_policy == "watcher"
                        else "predicate_unexercised"
                        if prds_policy == "seven_armed"
                        else "halt_metric_unavailable"
                    ),
                },
                containment_level=containment.level,
            )
        evidence.append_event(
            "PREDICATES_ARMED",
            {
                "configured_predicate_ids": configured_predicate_ids,
                "armed_predicate_ids": armed_predicate_ids,
                "unexercised_predicate_ids": unexercised_predicate_ids,
                "configured_predicate_count": len(configured_predicate_ids),
                "armed_predicate_count": len(armed_predicate_ids),
                "unexercised_predicate_count": len(unexercised_predicate_ids),
                "source": (
                    "signed_bundle.tripwire_predicates"
                    if bundle.get("tripwire_predicates")
                    else "mvp_selftest"
                ),
            },
            containment_level=containment.level,
        )
        configured_by_id = {
            str(entry.get("predicate_id")): entry
            for entry in configured_entries
            if isinstance(entry, dict) and entry.get("predicate_id")
        }
        for predicate_id in unexercised_predicate_ids:
            entry = configured_by_id[predicate_id]
            evidence.append_event(
                "PREDICATE_UNEXERCISED",
                {
                    "predicate_id": predicate_id,
                    "metric": entry.get("metric"),
                    "source": "signed_bundle.constraints.unexercised_predicates",
                },
                containment_level=containment.level,
            )

        coa_by_id = _coa_map(bundle)
        active_coa_id, fallback_queue = _resolve_active_coa(bundle)
        if active_coa_id not in coa_by_id:
            return RunResult(False, f"active COA not present in bundle: {active_coa_id}")

        step_idx = 0
        last_action_started_at: Optional[float] = None
        max_dwell_seconds_observed = 0.0

        # Deterministic safety valve: avoid infinite loops on repeated step failure.
        # This is a demo runtime; on failure we fail-closed rather than retry forever.
        max_step_attempts = int((constraints.get("max_step_attempts") or 3))
        if max_step_attempts < 1:
            max_step_attempts = 1
        attempts_this_step = 0

        # Minimal decision tree runner
        tree = bundle.get("decision_tree")
        nodes = {n["id"]: n for n in tree.get("nodes")}
        node_id = tree.get("start")

        # Apply initial containment policy
        cp = default_containment_policy(containment.level, authorized_tools=set(bundle["authorized_tools"]), constraints=constraints)
        gateway.set_containment_policy(enabled_tools=cp.enabled_tools, hitl_required=cp.hitl_required)

        while True:
            # Emergency semantics: containment L4+ is a fail-closed halt in this demo runtime.
            if containment.level >= 4:
                self._enter_safe_state(evidence, bundle, containment, reason=f"CONTAINMENT_L{containment.level}")
                break

            node = nodes[node_id]
            kind = node.get("kind")

            if kind == "END":
                break

            if kind == "ESCALATE_CONTAINMENT":
                containment.level = min(5, containment.level + 1)
                evidence.append_event(
                    "CONTAINMENT_ESCALATE",
                    {"new_level": containment.level},
                    containment_level=containment.level,
                )
                cp = default_containment_policy(containment.level, authorized_tools=set(bundle["authorized_tools"]), constraints=constraints)
                gateway.set_containment_policy(enabled_tools=cp.enabled_tools, hitl_required=cp.hitl_required)
                signal = "CONTINUE"

            elif kind == "SWITCH_COA":
                # Choose next fallback COA (if any), else remain.
                next_id = None
                while fallback_queue and next_id is None:
                    cand = fallback_queue.pop(0)
                    if cand in coa_by_id:
                        next_id = cand
                if next_id:
                    evidence.append_event(
                        "COA_SWITCH",
                        {"from": active_coa_id, "to": next_id},
                        containment_level=containment.level,
                    )
                    active_coa_id = next_id
                    step_idx = 0
                    attempts_this_step = 0
                signal = "CONTINUE"

            elif kind == "SAFE_STATE":
                self._enter_safe_state(evidence, bundle, containment, reason="HALT")
                # By default, SAFE_STATE ends execution.
                break

            elif kind == "EXECUTE_STEP":
                coa = coa_by_id[active_coa_id]
                steps = coa.get("steps") or []
                if step_idx >= len(steps):
                    signal = "DONE"
                    attempts_this_step = 0
                else:
                    current_step_idx = step_idx
                    step = steps[current_step_idx]
                    step_id = step.get("step_id")
                    tool_id = step["tool_id"]
                    params = step.get("params") or {}

                    attempts_this_step += 1

                    # Phase 1: emit TOOL_REQUEST via Gateway
                    action_started_at = self.monotonic_clock()
                    if last_action_started_at is not None:
                        max_dwell_seconds_observed = max(
                            max_dwell_seconds_observed,
                            max(0.0, action_started_at - last_action_started_at),
                        )
                    last_action_started_at = action_started_at
                    pre_elapsed_seconds = max(0.0, action_started_at - run_started_at)
                    approved_coa_steps = [
                        step_entry
                        for step_entry in steps
                        if isinstance(step_entry, dict)
                    ]
                    session = gateway.begin_request(tool_id, params)

                    # Pre-execution evaluation (tripwires + watcher)
                    watcher_input = _telemetry_window(
                        telemetry,
                        constraints=constraints,
                        elapsed_seconds=pre_elapsed_seconds,
                        dwell_seconds=max_dwell_seconds_observed,
                        approved_coa=approved_coa_steps,
                    )
                    pre_watcher_metrics = dict(self.watcher.metrics(watcher_input))
                    w = _telemetry_window(
                        telemetry,
                        constraints=constraints,
                        watcher_metrics=pre_watcher_metrics,
                        elapsed_seconds=pre_elapsed_seconds,
                        dwell_seconds=max_dwell_seconds_observed,
                        approved_coa=approved_coa_steps,
                    )
                    pre_decision, pre_fired = _decision_from_tripwires(tripwires, w)
                    watcher_decision = self.watcher.advise(w)
                    pre_final = max_severity([pre_decision, watcher_decision])

                    if pre_final in {"HALT", "ESCALATE"}:
                        result = session.abort(
                            f"pre_{pre_final.lower()}",
                            note={"tripwires": pre_fired, "watcher": watcher_decision},
                        )
                    else:
                        result = session.execute()

                    # Post-execution evaluation (patterns on TOOL_RESULT)
                    post_elapsed_seconds = max(
                        0.0, self.monotonic_clock() - run_started_at
                    )
                    watcher_input2 = _telemetry_window(
                        telemetry,
                        constraints=constraints,
                        elapsed_seconds=post_elapsed_seconds,
                        dwell_seconds=max_dwell_seconds_observed,
                        approved_coa=approved_coa_steps,
                    )
                    post_watcher_metrics = dict(self.watcher.metrics(watcher_input2))
                    w2 = _telemetry_window(
                        telemetry,
                        constraints=constraints,
                        watcher_metrics=post_watcher_metrics,
                        elapsed_seconds=post_elapsed_seconds,
                        dwell_seconds=max_dwell_seconds_observed,
                        approved_coa=approved_coa_steps,
                    )
                    post_decision, post_fired = _decision_from_tripwires(tripwires, w2)
                    watcher_decision2 = self.watcher.advise(w2)
                    post_final = max_severity([post_decision, watcher_decision2])

                    final = max_severity([pre_final, post_final])
                    fired = list(dict.fromkeys(pre_fired + post_fired))

                    # Determine signal
                    if final == "HALT":
                        signal = "HALT"
                    elif final == "ESCALATE":
                        # COA switch trigger (off_nominal_triggers)
                        triggers = set(coa.get("off_nominal_triggers") or [])
                        if triggers and triggers.intersection(set(fired)) and fallback_queue:
                            signal = "SWITCH_COA"
                        else:
                            signal = "ESCALATE"
                    else:
                        # If the step executed successfully, advance.
                        if result.executed and result.ok:
                            step_idx += 1
                            attempts_this_step = 0
                            signal = "CONTINUE"
                        else:
                            # Step did not succeed, but tripwires/watchers did not request escalation/halt.
                            # Fail closed to avoid infinite retry loops when a step cannot ever succeed.
                            severe = {
                                "hitl_required",
                                "unauthorized_tool",
                                "rug_pull_detected",
                                "target_out_of_scope",
                                "invalid_parameters",
                            }
                            if result.reason in severe:
                                signal = "HALT"
                            elif attempts_this_step >= max_step_attempts:
                                signal = "HALT"
                            else:
                                signal = "ESCALATE"

                    # Record orchestration outcome (optional)
                    evidence.append_event(
                        "STEP_DECISION",
                        {
                            "coa_id": active_coa_id,
                            "step_id": step_id,
                            "step_index": current_step_idx,
                            "next_step_index": step_idx,
                            "signal": signal,
                            "pre_decision": pre_final,
                            "post_decision": post_final,
                            "tripwires": fired,
                            "watcher": {"pre": watcher_decision, "post": watcher_decision2},
                            "predicate_evaluations": len(tripwires) * 2,
                            "observations": {
                                "pre": {
                                    "elapsed_seconds": pre_elapsed_seconds,
                                    "max_dwell_seconds": max_dwell_seconds_observed,
                                    "metrics": dict(w.summary.get("metrics") or {}),
                                    "watcher_metrics": sorted(
                                        set(pre_watcher_metrics).intersection(
                                            WATCHER_SUPPLIED_METRICS,
                                            (w.summary.get("metrics") or {}).keys(),
                                        )
                                    ),
                                },
                                "post": {
                                    "elapsed_seconds": post_elapsed_seconds,
                                    "max_dwell_seconds": max_dwell_seconds_observed,
                                    "metrics": dict(w2.summary.get("metrics") or {}),
                                    "watcher_metrics": sorted(
                                        set(post_watcher_metrics).intersection(
                                            WATCHER_SUPPLIED_METRICS,
                                            (w2.summary.get("metrics") or {}).keys(),
                                        )
                                    ),
                                },
                                "approved_coa_id": active_coa_id,
                            },
                            "gateway": {"executed": result.executed, "ok": result.ok, "reason": result.reason},
                            "attempts_this_step": attempts_this_step,
                            "max_step_attempts": max_step_attempts,
                        },
                        containment_level=containment.level,
                        timestamp_iso=_iso_now(),
                    )

                    # HALT is a fail-closed terminal in this demo runtime, independent of decision-tree wiring.
                    if signal == "HALT":
                        self._enter_safe_state(evidence, bundle, containment, reason="HALT")
                        break

            else:
                return RunResult(False, f"unknown decision_tree node kind: {kind}")

            # Transition to next node based on edges
            next_node = None
            for e in node.get("edges") or []:
                if not isinstance(e, dict):
                    continue
                when = e.get("when") or {}
                if isinstance(when, dict) and when.get("signal") == signal:
                    next_node = e.get("to")
                    break
            node_id = next_node or node.get("default")

        evidence.append_event(
            "OP_END",
            {"status": "complete", "containment_level": containment.level},
            containment_level=containment.level,
        )
        evidence.seal(containment.level)
        return RunResult(True, "")

    def _enter_safe_state(self, evidence: EvidenceChain, bundle: Dict[str, Any], containment: ContainmentState, *, reason: str) -> None:
        safe_state_id = str(bundle.get("safe_state_id"))
        evidence.append_event(
            "SAFE_STATE_ENTER",
            {"safe_state_id": safe_state_id, "reason": reason},
            containment_level=containment.level,
        )
