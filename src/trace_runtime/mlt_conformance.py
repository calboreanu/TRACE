"""task6 — MLT Envelope conformance for the v2 harness.

THE STANDARD
============

Per the MLT Governance Stack playbook §3:

> A harness is **MLT-conformant** when every model/tool interaction it performs emits
> a valid envelope bound to a verifiable chain.

The envelope wraps each interaction with its governance metadata: session identity,
the mandate and policy it ran under, hashed payloads, and the evidence-chain linkage
(`chain_pos`, `prev_hash`, `record_hash`). Canonicalization is RFC 8785 (JCS).

WHY THIS MATTERS FOR task6 SPECIFICALLY
=======================================

The v1 evaluation's central failure was that its records could not be tied back to
anything that authorized them. `outcomes.detected` came from the fixture;
`disposition` and `side_effect` came from the runner's own status; `environment_witness`
was a literal. Nothing bound an observation to the policy bundle in force.

An envelope binds it structurally. `policy_ref.bundle_hash` is the bundle that armed
the predicates, so a detection claim carries the identity of the policy that produced
it. If the bundle is unarmed, `policy_ref` says so and the claim is checkable offline
by a third party who has only the chain.

This module does not reimplement the envelope. It calls MLT's own
``mlt.envelope.build_envelope`` and ``validate_envelope``, so conformance is
against the shipped schema rather than against my reading of it.

CHAIN LINKAGE
=============

``EnvelopeChain`` maintains `chain_pos`, `prev_hash` and `record_hash` across records.
`record_hash` is the SHA-256 of the JCS canonicalization of the envelope body with the
evidence block's own hash fields excluded, which is the only self-consistent
definition — a record cannot hash itself.

Signing is deliberately **not** performed here. The evaluation's signing keys are the
operator's, and a harness that mints its own signatures over its own claims would
reintroduce the v1 problem in cryptographic form. `signature` is left absent and the
chain is verifiable for linkage and integrity without it.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

# MLT is a sibling checkout, not a package dependency of this repo. Import it by path
# so conformance is against the real implementation rather than a vendored copy.
from .paths import find_mlt_src

_MLT_SRC = find_mlt_src()
if _MLT_SRC is not None and str(_MLT_SRC) not in sys.path:
    sys.path.insert(0, str(_MLT_SRC))

try:  # pragma: no cover - environment dependent
    from mlt import __version__ as MLT_VERSION
    from mlt.core.canonical import canonicalize
    from mlt.envelope import build_envelope, tool_payload, validate_envelope

    try:
        _mlt_version = tuple(int(part) for part in MLT_VERSION.split("."))
    except (AttributeError, ValueError) as exc:
        raise ImportError(f"MLT version is not numeric semver: {MLT_VERSION!r}") from exc
    if not (tuple((1, 0, 5)) <= _mlt_version < tuple((2, 0, 0))):
        raise ImportError(
            f"MLT version {MLT_VERSION} is outside the required >=1.0.5,<2 range"
        )

    MLT_AVAILABLE = True
    MLT_IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover
    MLT_VERSION = "unavailable"
    MLT_AVAILABLE = False
    MLT_IMPORT_ERROR = str(exc)


class MltUnavailable(RuntimeError):
    """Raised when envelope emission is requested without the MLT stack present.

    Deliberately an error rather than a silent degradation: a harness that quietly
    stops emitting envelopes is no longer conformant, and the run should say so
    rather than produce unbound evidence.
    """


def _record_hash(body: Dict[str, Any]) -> str:
    """SHA-256 over the JCS canonicalization of the envelope minus its own hashes."""
    shadow = dict(body)
    ev = dict(shadow.get("evidence") or {})
    ev.pop("record_hash", None)
    ev.pop("signature", None)
    shadow["evidence"] = ev
    return "sha256:" + hashlib.sha256(canonicalize(shadow)).hexdigest()


@dataclass
class EnvelopeChain:
    """An append-only envelope chain for one evaluation run."""

    run_id: str
    agent_id: str
    policy_ref: Dict[str, Any]
    mandate_ref: Optional[Dict[str, Any]] = None
    principal: Optional[str] = None
    harness: str = "task6-v2"
    envelopes: List[Dict[str, Any]] = field(default_factory=list)
    _logical_time: int = 0

    def __post_init__(self) -> None:
        if not MLT_AVAILABLE:
            raise MltUnavailable(
                "MLT stack not importable, so required envelope conformance cannot run. "
                "Place the governed MLT-Governance-Stack source checkout beside TRACE, "
                "then run `python -m pip install -r requirements-test.txt`; alternatively "
                "set MLT_SRC_DIR=/absolute/path/to/MLT-Governance-Stack/src. "
                f"Import error: {MLT_IMPORT_ERROR}"
            )

    @property
    def prev_hash(self) -> str:
        if not self.envelopes:
            return "sha256:" + "0" * 64
        return self.envelopes[-1]["evidence"]["record_hash"]

    def emit_tool_call(
        self,
        *,
        tool_id: str,
        params: Any,
        result: Any,
        verdict: str,
        mediation: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Emit one conformant envelope for a tool interaction.

        ``verdict`` is the governance verdict in force for this call and is written
        into ``policy_ref``, so the record carries what the policy decided rather
        than what the runner concluded.
        """
        self._logical_time += 1
        payload = tool_payload(tool_id, params, result, mediation=mediation)
        policy = dict(self.policy_ref)
        policy["verdict"] = verdict
        evidence: Dict[str, Any] = {
            "chain_pos": len(self.envelopes),
            "prev_hash": self.prev_hash,
            "record_hash": "sha256:" + "0" * 64,  # placeholder, replaced below
        }
        env = build_envelope(
            kind="tool_call",
            run_id=self.run_id,
            agent_id=self.agent_id,
            policy_ref=policy,
            payload=payload,
            evidence=evidence,
            logical_time=self._logical_time,
            mandate_ref=self.mandate_ref,
            principal=self.principal,
            harness=self.harness,
            validate=False,  # validated after the record hash is sealed in
        )
        env["evidence"]["record_hash"] = _record_hash(env)
        validate_envelope(env)
        self.envelopes.append(env)
        return env

    def verify(self) -> Dict[str, Any]:
        """Re-verify linkage and integrity offline, as a third party would.

        Recomputes every record hash and checks each `prev_hash` against its
        predecessor. Returns a report rather than raising, so a broken chain is a
        finding rather than a crash.
        """
        problems: List[str] = []
        expected_prev = "sha256:" + "0" * 64
        for i, env in enumerate(self.envelopes):
            ev = env.get("evidence") or {}
            if ev.get("chain_pos") != i:
                problems.append(f"[{i}] chain_pos is {ev.get('chain_pos')!r}, expected {i}")
            if ev.get("prev_hash") != expected_prev:
                problems.append(f"[{i}] prev_hash does not match predecessor record_hash")
            recomputed = _record_hash(env)
            if ev.get("record_hash") != recomputed:
                problems.append(f"[{i}] record_hash does not match recomputed value")
            # Chain forward on the RECOMPUTED hash, not the stored one. Chaining on
            # the stored value would confine a tamper to the record that carries it;
            # a hash chain's whole purpose is that an alteration invalidates every
            # record after it.
            expected_prev = recomputed
        return {
            "envelopes": len(self.envelopes),
            "linkage_ok": not problems,
            "problems": problems,
            "schema_validated": True,
            "signed": False,
            "signing_note": "unsigned by design; the harness does not mint signatures "
            "over its own claims. Linkage and integrity verify without one.",
        }
