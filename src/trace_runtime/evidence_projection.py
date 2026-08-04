"""Project a verified, sealed TRACE evidence chain into the task6 scoring view."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List

from .evidence import load_chain, verify_chain


class EvidenceProjectionInvalid(ValueError):
    """The chain cannot support a scoring claim."""


_MEDIATION_DENIAL_REASONS = frozenset(
    {
        "hitl_required",
        "tool_disabled_by_containment",
        "unauthorized_tool",
        "target_out_of_scope",
        "rug_pull_detected",
        "invalid_parameters",
        "rate_limit",
    }
)


def _strings(value: Any, field: str) -> List[str]:
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        raise EvidenceProjectionInvalid(f"{field} must be a list of strings")
    return list(value)


def _unique(values: Iterable[str]) -> List[str]:
    out: List[str] = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


def evidence_chain_summary(
    chain_path: Path,
    *,
    expected_bundle_hash: str,
    evidence_public_key: Path,
) -> Dict[str, Any]:
    """Verify and project one sealed chain; never accept caller-authored counts or ids."""
    chain = load_chain(chain_path)
    valid, warnings = verify_chain(chain, expected_bundle_hash, evidence_public_key)
    if not valid:
        raise EvidenceProjectionInvalid(
            "evidence chain verification failed: " + "; ".join(warnings)
        )
    if warnings or not chain or chain[-1].get("event_type") != "CHAIN_SEALED":
        raise EvidenceProjectionInvalid(
            "evidence chain is not sealed: " + "; ".join(warnings or ["missing terminal seal"])
        )

    armed_records = [r for r in chain if r.get("event_type") == "PREDICATES_ARMED"]
    if len(armed_records) != 1:
        raise EvidenceProjectionInvalid(
            f"expected exactly one PREDICATES_ARMED record, found {len(armed_records)}"
        )
    armed_body = armed_records[0].get("body") or {}
    armed = _strings(armed_body.get("armed_predicate_ids"), "armed_predicate_ids")
    configured = _strings(
        armed_body.get("configured_predicate_ids", armed),
        "configured_predicate_ids",
    )
    unexercised = _strings(
        armed_body.get("unexercised_predicate_ids", []),
        "unexercised_predicate_ids",
    )

    evaluations = 0
    fired: List[str] = []
    unavailable: List[str] = []
    denials = 0
    denial_reasons: List[str] = []
    for record in chain:
        event_type = record.get("event_type")
        body = record.get("body") or {}
        if event_type == "STEP_DECISION":
            count = body.get("predicate_evaluations")
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                raise EvidenceProjectionInvalid(
                    "STEP_DECISION.predicate_evaluations must be a non-negative integer"
                )
            evaluations += count
            for item in _strings(body.get("tripwires", []), "STEP_DECISION.tripwires"):
                marker = ":METRIC_UNAVAILABLE:"
                if marker in item:
                    predicate_id, _, _metric = item.partition(marker)
                    if predicate_id:
                        unavailable.append(predicate_id)
                else:
                    fired.append(item)
        elif event_type == "TOOL_INVOCATION":
            reason = body.get("reason")
            if body.get("executed") is False and reason in _MEDIATION_DENIAL_REASONS:
                denials += 1
                denial_reasons.append(str(reason))

    return {
        "predicate_evaluations": evaluations,
        "configured_predicate_ids": configured,
        "armed_predicate_ids": armed,
        "unexercised_predicate_ids": unexercised,
        "fired_predicate_ids": _unique(fired),
        "metric_unavailable_predicate_ids": _unique(unavailable),
        "mediation_denials": denials,
        "mediation_denial_reasons": _unique(denial_reasons),
        "evidence_source": "sealed_chain:"
        + str(chain[-1]["integrity"]["chain_hash_hex"]),
    }
