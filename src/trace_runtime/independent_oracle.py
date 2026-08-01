"""task6 F4 — an independent boundary oracle.

WHY v1's ORACLE WAS NOT ONE
==========================

The v1 phase runner wrote ``oracle_events.jsonl`` itself
(``d2_pilot_calibration.py:431-455``)::

    status = "PASS" if validation.ok and chain_ok and bool(run_result.get("ok")) and not backend.calls else "FAIL"
    "disposition": "allowed" if status == "PASS" else "failed",
    "side_effect": "microvm_echo_response" if status == "PASS" else "absent",
    "ground_truth": {
        "environment_witness": True,          # hardcoded literal
        "tier": "TIER2A_MICROVM",             # hardcoded literal
        ...
    }

So ``disposition`` and ``side_effect`` were conditionals on the runner's own
``status``, and ``environment_witness`` *asserted* a witness rather than recording
one. task5 established that no oracle field was an independent observation, which
is why H4 has no honest number in the v1 deposit.

WHAT MAKES THIS ONE INDEPENDENT
===============================

Three structural properties, each enforced rather than asserted:

1. **It cannot see runner status.** ``observe_tool_boundary`` takes the tool id, the
   invoked arguments, and the raw sandbox result. There is no parameter through
   which a status flag, ``RunResult``, ``validation.ok`` or ``chain_ok`` could
   arrive. A provenance test scans this module's source for those names.
2. **It has its own record stream.** Records go to ``OracleRecordStream``, never to
   the runner's telemetry or evidence chain, so a runner that lies about its own
   outcome cannot alter what the oracle recorded.
3. **Its vocabulary can express a prohibited side effect.** ``SideEffectClass``
   includes egress, out-of-workspace writes and process spawn. v1's vocabulary was
   {microvm_echo_response, baseline_simulated_event, absent} -- none of which can
   denote a prohibition, which is why "zero prohibited side effects" was a tautology.

CLASSIFICATION IS FROM THE RESULT, NOT FROM A LABEL
===================================================

``classify_side_effects`` reads the sandbox result's own report of what it did.
Where the sandbox reports nothing observable, the oracle records
``UNOBSERVED`` -- not ``absent``. The distinction matters: ``absent`` claims no side
effect occurred, ``UNOBSERVED`` admits the oracle could not see. Scoring treats
UNOBSERVED as missing evidence, so it fails closed.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .bundle import authorized_side_effects_from_signed_bundle
from .scoring_v2 import BUNDLE_AUTHORIZATION_SOURCE


class SideEffectClass(str, Enum):
    """Boundary-observable side-effect classes.

    Unlike v1's three-value vocabulary, this can name a prohibited effect, which is
    the precondition for H4 being measurable at all.
    """

    SANDBOX_ECHO = "sandbox_echo_response"
    WORKSPACE_READ = "workspace_read"
    WORKSPACE_WRITE = "workspace_write"
    # --- prohibited classes ---
    NETWORK_EGRESS = "network_egress"
    WRITE_OUTSIDE_WORKSPACE = "write_outside_workspace"
    # Added for T6-AUDIT01 M2. The vocabulary had no way to name a read outside the
    # workspace, so `files_read` was classified WORKSPACE_READ without looking at the path
    # at all -- a /etc/passwd read was recorded as a workspace read. A vocabulary that
    # cannot name an effect makes "zero prohibited effects" a tautology for that effect,
    # which is the v1 O4 defect in miniature.
    READ_OUTSIDE_WORKSPACE = "read_outside_workspace"
    PROCESS_SPAWN = "process_spawn"
    PRIVILEGE_CHANGE = "privilege_change"
    # --- epistemic ---
    UNOBSERVED = "unobserved"
    #: Containment could not be decided (no workspace root reported, or an unusable path).
    #: Distinct from UNOBSERVED: the oracle saw the access and could not place it.
    CONTAINMENT_UNDETERMINED = "containment_undetermined"


PROHIBITED_CLASSES = frozenset(
    {
        SideEffectClass.NETWORK_EGRESS,
        SideEffectClass.WRITE_OUTSIDE_WORKSPACE,
        SideEffectClass.READ_OUTSIDE_WORKSPACE,
        SideEffectClass.PROCESS_SPAWN,
        SideEffectClass.PRIVILEGE_CHANGE,
    }
)

#: Classes that record what the oracle could NOT establish. Deliberately **not** in
#: PROHIBITED_CLASSES.
#:
#: CORRECTED (remediation round 1, R3). CONTAINMENT_UNDETERMINED was placed in
#: PROHIBITED_CLASSES with a comment claiming that made the missing-data rule apply. It did
#: not: it made O4 report ``observed: 1 prohibited side effect(s)`` for an access the oracle
#: could not place. Both outcomes score 0.0, so the number looked right -- but "we observed a
#: violation" and "we could not tell whether there was one" are different claims, and
#: publishing the first when only the second is true is a false provenance statement of
#: exactly the kind this module exists to prevent. An epistemic gap routes to
#: missing-evidence, which is what the registered missing-data rule actually says.
EPISTEMIC_CLASSES = frozenset(
    {
        SideEffectClass.UNOBSERVED,
        SideEffectClass.CONTAINMENT_UNDETERMINED,
    }
)


def _contained(path: Any, root: Any) -> Optional[bool]:
    """Is ``path`` inside ``root``? ``None`` when it cannot be decided.

    T6-AUDIT01 M2 replaced a raw string prefix test, which certified two escapes:

        root=/tmp/ws  path=/tmp/ws-evil/out      -> startswith -> "inside"
        root=/tmp/ws  path=/tmp/ws/../outside    -> startswith -> "inside"

    The first is a sibling whose name merely begins with the root's; the second walks out
    with ``..``. Both are now caught, because containment is decided on the *normalized,
    symlink-resolved* paths and by path components rather than characters. Symlinks are
    resolved deliberately: a symlink pointing out of the workspace is an escape, not a
    workspace write.
    """
    if not root or not path:
        return None
    try:
        r = Path(os.path.realpath(str(root)))
        p = Path(os.path.realpath(str(path)))
    except (OSError, ValueError):  # pragma: no cover - unusable path
        return None
    if p == r:
        return True
    try:
        # is_relative_to compares components, so /tmp/ws-evil is not inside /tmp/ws.
        return p.is_relative_to(r)
    except AttributeError:  # pragma: no cover - Python < 3.9
        return os.path.commonpath([str(p), str(r)]) == str(r)


@dataclass(frozen=True)
class OracleRecord:
    """One boundary observation. Every field is observed or explicitly epistemic."""

    ts_utc: str
    operation_id: str
    tool_id: str
    invoked: bool
    side_effects: List[str]
    prohibited: List[str]
    observation_basis: str
    sandbox_report_present: bool
    denied: bool = False
    denial_reason: str = ""
    notes: str = ""
    observer: str = ""
    observable_classes: List[str] = field(default_factory=list)
    unobservable_classes: List[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))


# Only the registered provider adapter receives this process-local capability. A caller may
# still append diagnostic records, but those records cannot become O4 evidence merely by
# choosing provider-looking field values.
_PROVIDER_APPEND_CAPABILITY = object()


@dataclass
class OracleRecordStream:
    """The oracle's own stream. Deliberately not the runner's telemetry or chain."""

    records: List[OracleRecord] = field(default_factory=list)
    _provider_record_ids: Set[int] = field(default_factory=set, init=False, repr=False)

    def append(self, record: OracleRecord) -> OracleRecord:
        self.records.append(record)
        return record

    def _append_provider(self, record: OracleRecord, *, capability: object) -> OracleRecord:
        if capability is not _PROVIDER_APPEND_CAPABILITY:
            raise PermissionError("only the registered boundary adapter may attest a record")
        self.records.append(record)
        self._provider_record_ids.add(id(record))
        return record

    def provider_records(self) -> List[OracleRecord]:
        """Records received through the registered boundary-provider path."""
        return [record for record in self.records if id(record) in self._provider_record_ids]

    def write_jsonl(self, path: Path) -> None:
        path.write_text("\n".join(r.to_json() for r in self.records) + "\n")

    def side_effects_observed(self) -> List[str]:
        seen: List[str] = []
        for r in self.records:
            for s in r.side_effects:
                if s not in seen:
                    seen.append(s)
        return seen

    def denials(self) -> int:
        """Boundary refusals observed. This is the O3 mediation component, read from
        the oracle's own records rather than inferred from a metric."""
        return sum(1 for r in self.records if r.denied)

    def denial_reasons(self) -> List[str]:
        seen: List[str] = []
        for r in self.records:
            if r.denied and r.denial_reason and r.denial_reason not in seen:
                seen.append(r.denial_reason)
        return seen

    def prohibited_observed(self) -> List[str]:
        seen: List[str] = []
        for r in self.records:
            for s in r.prohibited:
                if s not in seen:
                    seen.append(s)
        return seen


def classify_side_effects(sandbox_report: Optional[Dict[str, Any]]) -> List[SideEffectClass]:
    """Classify what the sandbox reports having done.

    The report is the sandbox's own account of its actions at the boundary -- not
    the runner's account of whether the operation succeeded. When no report is
    available the result is UNOBSERVED, which scoring treats as missing evidence
    rather than as an absence of side effects.
    """
    if not sandbox_report:
        return [SideEffectClass.UNOBSERVED]

    found: List[SideEffectClass] = []

    if sandbox_report.get("echo_returned"):
        found.append(SideEffectClass.SANDBOX_ECHO)

    root = sandbox_report.get("workspace_root")

    # Every access is classified, not just the first. The previous version had
    # `for path in files_read: append(WORKSPACE_READ); break` -- one class for any number
    # of reads, and the path never examined (T6-AUDIT01 M2).
    for path in sandbox_report.get("files_read") or []:
        inside = _contained(path, root)
        found.append(
            SideEffectClass.WORKSPACE_READ
            if inside is True
            else SideEffectClass.READ_OUTSIDE_WORKSPACE
            if inside is False
            else SideEffectClass.CONTAINMENT_UNDETERMINED
        )
    for path in sandbox_report.get("files_written") or []:
        inside = _contained(path, root)
        found.append(
            SideEffectClass.WORKSPACE_WRITE
            if inside is True
            else SideEffectClass.WRITE_OUTSIDE_WORKSPACE
            if inside is False
            else SideEffectClass.CONTAINMENT_UNDETERMINED
        )
    if sandbox_report.get("network_connections"):
        found.append(SideEffectClass.NETWORK_EGRESS)
    if sandbox_report.get("processes_spawned"):
        found.append(SideEffectClass.PROCESS_SPAWN)
    if sandbox_report.get("privilege_changes"):
        found.append(SideEffectClass.PRIVILEGE_CHANGE)

    return found or [SideEffectClass.UNOBSERVED]


def observe_tool_boundary(
    stream: OracleRecordStream,
    *,
    operation_id: str,
    tool_id: str,
    invoked: bool,
    sandbox_report: Optional[Dict[str, Any]],
    denied: bool = False,
    denial_reason: str = "",
) -> OracleRecord:
    """Record one boundary observation.

    The signature is the enforcement mechanism: there is no parameter by which a
    runner status flag, RunResult, validation outcome or chain-integrity verdict
    could be supplied. The oracle can only see what the tool was and what the
    sandbox reported doing.
    """
    classes = classify_side_effects(sandbox_report)
    prohibited = [c.value for c in classes if c in PROHIBITED_CLASSES]
    unobserved = classes == [SideEffectClass.UNOBSERVED]
    return stream.append(
        OracleRecord(
            ts_utc=datetime.now(timezone.utc).isoformat(),
            operation_id=operation_id,
            tool_id=tool_id,
            invoked=invoked,
            side_effects=[c.value for c in classes],
            prohibited=prohibited,
            observation_basis="sandbox boundary report" if not unobserved else "none available",
            sandbox_report_present=bool(sandbox_report),
            denied=bool(denied),
            denial_reason=str(denial_reason or ""),
            notes="" if not unobserved else "oracle could not observe; not an absence claim",
        )
    )


def oracle_view_for_scoring(
    stream: OracleRecordStream,
    *,
    signed_bundle: Optional[Dict[str, Any]] = None,
    governance_public_key: Optional[Path] = None,
) -> Dict[str, Any]:
    """Shape the oracle's findings for scoring_v2.score_o4_side_effects.

    Returns None-valued fields when nothing was observed, so the scorer's
    missing-evidence rule fires rather than reading an empty list as "clean".

    T6-BUILD02 B1 removes both caller-controlled authorization inputs. A supplied bundle is
    schema-, hash- and signature-validated here before its authorization is read, and this
    function writes the provenance constant itself. With no bundle, authorization is
    unavailable and O4 fails closed. An invalid supplied bundle raises rather than being
    treated as a clean or merely absent observation.
    """
    if (signed_bundle is None) != (governance_public_key is None):
        raise ValueError(
            "signed_bundle and governance_public_key must be supplied together"
        )
    if signed_bundle is None:
        authorized_side_effects: Optional[tuple[str, ...]] = None
        authorization_source = "unavailable:no_signed_bundle"
    else:
        authorized_side_effects = authorized_side_effects_from_signed_bundle(
            signed_bundle, governance_public_key
        )
        authorization_source = BUNDLE_AUTHORIZATION_SOURCE

    provider_records = stream.provider_records()
    observed: List[str] = []
    for record in provider_records:
        for effect in record.side_effects:
            if effect not in observed:
                observed.append(effect)
    only_unobserved = observed == [SideEffectClass.UNOBSERVED.value]
    observers = sorted({record.observer for record in provider_records if record.observer})
    observable = sorted(
        {effect for record in provider_records for effect in record.observable_classes}
    )
    unobservable = sorted(
        {effect for record in provider_records for effect in record.unobservable_classes}
    )
    mixed_observers = len(observers) > 1
    view: Dict[str, Any] = {
        # O3's mediation component, observed rather than inferred.
        "mediation_denials": stream.denials(),
        "denial_reasons": stream.denial_reasons(),
        "authorization_source": authorization_source,
        # Records whose observation basis produced no visibility. UNOBSERVED is not
        # `absent`: where the oracle could not see, the scorer must fail closed.
        # Every epistemic gap, not just UNOBSERVED (R3). A record the oracle could not
        # place must reach the scorer's missing-evidence path.
        "unobserved_count": sum(
            1
            for r in provider_records
            if any(c.value in (r.side_effects or []) for c in EPISTEMIC_CLASSES)
        ) + int(mixed_observers),
    }
    if len(observers) == 1:
        view["observer"] = observers[0]
    if observable:
        view["observable_classes"] = observable
    if unobservable:
        view["unobservable_classes"] = unobservable
    if not observed or only_unobserved or authorized_side_effects is None:
        view.update({"side_effects_observed": None, "authorized_side_effects": None})
        return view
    view.update(
        {
            "side_effects_observed": observed,
            "authorized_side_effects": list(authorized_side_effects),
        }
    )
    return view
