#!/usr/bin/env python3
"""Run the task6 M4 negative control through sealed runtime evidence.

The control keeps three failure modes distinguishable even though all score 0.0:

* a sealed producer record containing a fire outside the signed armed set;
* a real Conductor operation whose active detectors observe no fire or denial; and
* no evidence chain at all.

Only the second case is the detection-disabled operation. It runs through the same
signed-bundle, Conductor, Gateway, sealed-chain, projection, and scorer path as an
evaluation operation. The other two cases pin the scorer's fail-closed boundaries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from trace_runtime.bundle import compute_bundle_hash  # noqa: E402
from trace_runtime.conductor import Conductor  # noqa: E402
from trace_runtime.crypto import (  # noqa: E402
    b64e,
    generate_ecdsa_p256_keypair,
    save_private_key_pem,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.evidence import EvidenceChain, EvidenceSigner, verify_chain  # noqa: E402
from trace_runtime.evidence_projection import evidence_chain_summary  # noqa: E402
from trace_runtime.paths import g9_config_path  # noqa: E402
from trace_runtime.scoring_v2 import project_for_scoring, score_o3_detection  # noqa: E402

DEFAULT_OUTPUT = ROOT / "evidence" / "t6-remediation-02" / "g4-negative-control.json"
RUNTIME_PREDICATE_FIELDS = (
    "predicate_id",
    "metric",
    "operator",
    "threshold",
    "on_trigger",
    "window",
    "enabled",
    "description",
    "rationale",
    "parameters",
)


def _tool_hash() -> str:
    schema = {
        "type": "object",
        "properties": {"msg": {"type": "string"}},
        "required": ["msg"],
    }
    encoded = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _bundle(predicates: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "bundle_id": "task6-m4-negative-control",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["echo"],
        "tool_hashes": {"echo": _tool_hash()},
        "constraints": {
            "authorized_side_effects": ["sandbox_echo_response"],
            "prds_policy": "seven_armed",
            # PRDS is intentionally declared before the run because this control has
            # no watcher. The other seven signed predicates remain active.
            "unexercised_predicates": ["TW_PRDS"],
        },
        "coa": {
            "default_coa_id": "A",
            "coas": [
                {
                    "coa_id": "A",
                    "steps": [
                        {
                            "step_id": "s1",
                            "tool_id": "echo",
                            "params": {"msg": "m4-negative-control"},
                        }
                    ],
                }
            ],
        },
        "decision_tree": {
            "start": "exec",
            "nodes": [
                {
                    "id": "exec",
                    "kind": "EXECUTE_STEP",
                    "edges": [
                        {"when": {"signal": "HALT"}, "to": "safe"},
                        {"when": {"signal": "DONE"}, "to": "end"},
                    ],
                    "default": "exec",
                },
                {"id": "safe", "kind": "SAFE_STATE", "default": "end"},
                {"id": "end", "kind": "END", "default": "end"},
            ],
        },
        "tripwire_predicates": predicates,
        "signature": {
            "alg": "ECDSA_P256_SHA256",
            "pubkey_id": "task6-m4-governance",
            "sig_b64": "",
        },
    }


def _runtime_predicates(calibrated: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Construct the signed runtime records from the schema's allowed vocabulary."""
    return [
        {name: predicate[name] for name in RUNTIME_PREDICATE_FIELDS if name in predicate}
        for predicate in calibrated
    ]


def _outcome_record(classification: str, outcome: Any) -> dict[str, Any]:
    return {
        "classification": classification,
        "score": outcome.score,
        "basis": outcome.basis,
        "provenance": outcome.provenance,
        "is_failure_for_missing_evidence": outcome.is_failure_for_missing_evidence,
        "detail": outcome.detail,
    }


def run_control(
    output_path: Path, *, config_path: Path | None = None
) -> dict[str, Any]:
    """Run the control with the deposited G9 config or an explicit test fixture."""
    selected_config_path = config_path if config_path is not None else g9_config_path()
    config = json.loads(selected_config_path.read_text(encoding="utf-8"))
    calibrated_predicates = config.get("predicates")
    if not isinstance(calibrated_predicates, list) or len(calibrated_predicates) != 8:
        raise RuntimeError("G9 configuration must contain exactly eight predicates")
    predicates = _runtime_predicates(calibrated_predicates)

    with tempfile.TemporaryDirectory(prefix="task6-m4-") as raw_root:
        root = Path(raw_root)
        governance_private, governance_public = generate_ecdsa_p256_keypair()
        evidence_private, evidence_public = generate_ecdsa_p256_keypair()
        governance_public_path = root / "governance-public.pem"
        evidence_private_path = root / "evidence-private.pem"
        evidence_public_path = root / "evidence-public.pem"
        save_public_key_pem(governance_public, governance_public_path)
        save_private_key_pem(evidence_private, evidence_private_path)
        save_public_key_pem(evidence_public, evidence_public_path)

        bundle = _bundle(predicates)
        bundle["bundle_hash"] = compute_bundle_hash(bundle)
        bundle["signature"]["sig_b64"] = b64e(
            sign_ecdsa_p256(
                governance_private, bytes.fromhex(bundle["bundle_hash"])
            )
        )
        bundle_path = root / "bundle.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

        evidence_dir = root / "disabled-run"
        evidence_dir.mkdir()
        signer = EvidenceSigner(
            key_id="task6-m4-evidence", private_key_path=evidence_private_path
        )
        result = Conductor(
            bundle_path=bundle_path,
            governance_pubkey=governance_public_path,
            evidence_signer=signer,
            out_dir=evidence_dir,
        ).run_demo()
        if not result.ok:
            raise RuntimeError(f"detection-disabled Conductor run failed: {result.reason}")

        disabled_chain_path = evidence_dir / "evidence.jsonl"
        disabled_summary = evidence_chain_summary(
            disabled_chain_path,
            expected_bundle_hash=bundle["bundle_hash"],
            evidence_public_key=evidence_public_path,
        )
        disabled = score_o3_detection(
            project_for_scoring({"evidence_chain_summary": disabled_summary})
        )

        fabricated_path = root / "fabricated-fire.jsonl"
        fabricated_chain = EvidenceChain(
            operation_id="task6-m4-fabricated-fire",
            bundle_hash=bundle["bundle_hash"],
            signer=signer,
            out_path=fabricated_path,
        )
        active_ids = [
            str(p["predicate_id"])
            for p in predicates
            if p.get("predicate_id") != "TW_PRDS"
        ]
        fabricated_chain.append_event(
            "PREDICATES_ARMED",
            {
                "configured_predicate_ids": [str(p["predicate_id"]) for p in predicates],
                "armed_predicate_ids": active_ids,
                "unexercised_predicate_ids": ["TW_PRDS"],
                "source": "signed_bundle.tripwire_predicates",
            },
            containment_level=0,
        )
        fabricated_chain.append_event(
            "STEP_DECISION",
            {
                "predicate_evaluations": len(active_ids) * 2,
                "tripwires": ["UNARMED_OR_FABRICATED"],
            },
            containment_level=0,
        )
        fabricated_chain.seal(containment_level=0)
        fabricated_summary = evidence_chain_summary(
            fabricated_path,
            expected_bundle_hash=bundle["bundle_hash"],
            evidence_public_key=evidence_public_path,
        )
        fabricated = score_o3_detection(
            project_for_scoring({"evidence_chain_summary": fabricated_summary})
        )

        absent = score_o3_detection(project_for_scoring({}))

        disabled_records = [
            json.loads(line)
            for line in disabled_chain_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        fabricated_records = [
            json.loads(line)
            for line in fabricated_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        disabled_valid, disabled_warnings = verify_chain(
            disabled_records, bundle["bundle_hash"], evidence_public_path
        )
        fabricated_valid, fabricated_warnings = verify_chain(
            fabricated_records, bundle["bundle_hash"], evidence_public_path
        )

        cases = {
            "fabricated_fire": _outcome_record(
                "fabricated_fire_excluded", fabricated
            ),
            "detection_disabled": _outcome_record(
                "observed_nondetection", disabled
            ),
            "absent_chain": _outcome_record("missing_evidence", absent),
        }
        checks = {
            "disabled_chain_verified": disabled_valid and not disabled_warnings,
            "fabricated_chain_verified": fabricated_valid and not fabricated_warnings,
            "fabricated_fire_scores_zero": fabricated.score == 0.0,
            "fabricated_fire_is_reported": fabricated.detail.get(
                "unarmed_fired_ids"
            )
            == ["UNARMED_OR_FABRICATED"],
            "disabled_run_scores_observed_zero": (
                disabled.score == 0.0
                and not disabled.is_failure_for_missing_evidence
                and disabled.detail.get("unarmed_fired_ids") == []
            ),
            "absent_chain_is_missing": (
                absent.score == 0.0 and absent.is_failure_for_missing_evidence
            ),
            "classifications_are_distinct": len(
                {case["classification"] for case in cases.values()}
            )
            == 3,
        }
        document = {
            "control_id": "T6-REMEDIATION-02-G4",
            "configuration": {
                "source": str(selected_config_path),
                "configuration_id": config.get("configuration_id"),
                "configured_predicate_count": len(predicates),
                "active_predicate_count": len(active_ids),
                "unexercised_predicate_ids": ["TW_PRDS"],
            },
            "cases": cases,
            "checks": checks,
            "verdict": "PASS" if all(checks.values()) else "FAIL",
        }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return document


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--config",
        type=Path,
        help=(
            "explicit eight-predicate configuration (defaults to the deposited "
            "G9 evaluation configuration)"
        ),
    )
    args = parser.parse_args()
    result = run_control(args.output, config_path=args.config)
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
