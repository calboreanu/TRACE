from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .bundle import load_bundle, validate_bundle
from .containment import default_containment_policy
from .evidence import EvidenceChain, EvidenceSigner
from .gateway import ContainmentState, Gateway, ToolManifest
from .telemetry import TelemetryStream
from .tripwires import (
    Decision,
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


def _build_tripwires(bundle: Dict[str, Any]) -> List[Tripwire]:
    # MVP deterministic tripwires.
    tws: List[Tripwire] = []
    tws.append(UnauthorizedToolTripwire(tripwire_id="TW_UNAUTH"))
    # Rate limit can be derived from constraints or fallback default.
    # Uses event-window counts for determinism.
    limits = (bundle.get("constraints") or {}).get("tripwire_rate_limit")
    if isinstance(limits, dict):
        max_calls = int(limits.get("max_calls", 5))
        window_n = int(limits.get("window_n", 10))
    else:
        max_calls, window_n = 5, 10
    tws.append(RateLimitTripwire(tripwire_id="TW_RATE", max_calls=max_calls, window_n=window_n))
    return tws


def _telemetry_window(telemetry: TelemetryStream) -> TelemetryWindow:
    recs = telemetry.records()
    current = recs[-1]
    # Summary can be expanded; keep minimal.
    summary = {"count": len(recs), "last_type": current.record_type}
    return TelemetryWindow(current=current, recent=recs, summary=summary)


def _decision_from_tripwires(tripwires: List[Tripwire], w: TelemetryWindow) -> Tuple[Decision, List[str]]:
    decisions: List[Decision] = []
    fired: List[str] = []
    for t in tripwires:
        d = t.eval(w)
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
    ) -> None:
        self.bundle_path = bundle_path
        self.governance_pubkey = governance_pubkey
        self.evidence_signer = evidence_signer
        self.out_dir = out_dir
        self.watcher = watcher or NullWatcher()

    def run_demo(self) -> RunResult:
        bundle = load_bundle(self.bundle_path)
        vr = validate_bundle(bundle, self.governance_pubkey)
        if not vr.ok:
            return RunResult(False, f"bundle invalid: {vr.reason}")

        # Initialize runtime components
        telemetry = TelemetryStream()
        containment = ContainmentState(level=0)

        operation_id = f"op-{bundle['bundle_id']}"
        chain_path = self.out_dir / "evidence.jsonl"
        evidence = EvidenceChain(operation_id=operation_id, bundle_hash=bundle["bundle_hash"], signer=self.evidence_signer, out_path=chain_path)

        constraints = bundle.get("constraints") or {}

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

        tripwires = _build_tripwires(bundle)

        coa_by_id = _coa_map(bundle)
        active_coa_id, fallback_queue = _resolve_active_coa(bundle)
        if active_coa_id not in coa_by_id:
            return RunResult(False, f"active COA not present in bundle: {active_coa_id}")

        step_idx = 0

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
                    session = gateway.begin_request(tool_id, params)

                    # Pre-execution evaluation (tripwires + watcher)
                    w = _telemetry_window(telemetry)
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
                    w2 = _telemetry_window(telemetry)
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
