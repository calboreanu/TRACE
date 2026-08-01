from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .bundle import PRDS_POLICIES, validate_bundle


RUNNER_CONFIG_SCHEMA = "TRACE_V2_PILOT_RUNNER_CONFIG_V1"
THRESHOLD_SET_SCHEMA = "TRACE_V2_THRESHOLD_SET_V1"


class PilotRunnerRefusal(ValueError):
    """The pilot runner cannot start from the supplied configuration."""


@dataclass(frozen=True)
class PreparedPilotRun:
    config_path: Path
    sut_root: Path
    sut_ref: str
    sut_commit: str
    signed_bundle_path: Path
    governance_public_key: Path
    bundle_hash: str
    prds_policy: str
    arm_injection_marker_rate: bool
    armed_predicate_ids: tuple[str, ...]
    threshold_set_id: str
    threshold_set_path: Path


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PilotRunnerRefusal(f"{field} must be an object")
    return value


def _required_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PilotRunnerRefusal(f"{field} is required")
    return value.strip()


def _required_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise PilotRunnerRefusal(f"{field} must be set explicitly to true or false")
    return value


def _required_string_list(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise PilotRunnerRefusal(f"{field} must be a non-empty list")
    if any(not isinstance(item, str) or not item for item in value):
        raise PilotRunnerRefusal(f"{field} entries must be non-empty strings")
    if len(set(value)) != len(value):
        raise PilotRunnerRefusal(f"{field} must not contain duplicates")
    return tuple(value)


def _read_json(path: Path, field: str) -> Mapping[str, Any]:
    if not path.is_file():
        raise PilotRunnerRefusal(f"{field} does not exist: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PilotRunnerRefusal(f"{field} is not valid JSON: {exc}") from exc
    return _mapping(value, field)


def _resolve_path(base: Path, value: Any, field: str) -> Path:
    raw = _required_string(value, field)
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_expected_hash(path: Path, expected: Any, field: str) -> None:
    expected_hash = _required_string(expected, f"{field}.sha256")
    actual = _sha256_file(path)
    if actual != expected_hash:
        raise PilotRunnerRefusal(
            f"{field} sha256 mismatch: expected {expected_hash}, got {actual}"
        )


def _resolve_sut_commit(root: Path, ref: str) -> str:
    if not root.is_dir():
        raise PilotRunnerRefusal(f"sut.root does not exist: {root}")
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        reason = result.stderr.strip() or result.stdout.strip() or "unknown git error"
        raise PilotRunnerRefusal(f"sut.ref does not resolve in sut.root: {ref}: {reason}")
    return result.stdout.strip()


def _armed_from_bundle(bundle: Mapping[str, Any]) -> tuple[str, ...]:
    predicates = bundle.get("tripwire_predicates")
    if not isinstance(predicates, list) or not predicates:
        raise PilotRunnerRefusal(
            "signed bundle has no configured tripwire_predicates; refusing an under-armed run"
        )
    constraints = _mapping(bundle.get("constraints"), "signed bundle constraints")
    unexercised_raw = constraints.get("unexercised_predicates", [])
    if not isinstance(unexercised_raw, list):
        raise PilotRunnerRefusal(
            "signed bundle constraints.unexercised_predicates must be a list"
        )
    unexercised = set(unexercised_raw)
    configured: list[str] = []
    for entry in predicates:
        item = _mapping(entry, "signed bundle tripwire predicate")
        configured.append(_required_string(item.get("predicate_id"), "predicate_id"))
    return tuple(predicate_id for predicate_id in configured if predicate_id not in unexercised)


def _verify_threshold_set(
    threshold_set: Mapping[str, Any],
    *,
    threshold_set_id: str,
    bundle: Mapping[str, Any],
) -> None:
    if threshold_set.get("schema") != THRESHOLD_SET_SCHEMA:
        raise PilotRunnerRefusal(
            f"threshold_set.schema must be {THRESHOLD_SET_SCHEMA!r}"
        )
    if threshold_set.get("threshold_set_id") != threshold_set_id:
        raise PilotRunnerRefusal(
            "threshold_set.id disagrees with threshold_set artifact"
        )
    supplied = _mapping(
        threshold_set.get("predicate_thresholds"),
        "threshold_set.predicate_thresholds",
    )
    bundle_entries = bundle.get("tripwire_predicates")
    if not isinstance(bundle_entries, list):
        raise PilotRunnerRefusal("signed bundle tripwire_predicates must be a list")
    expected = {
        str(entry["predicate_id"]): entry["threshold"]
        for entry in bundle_entries
        if isinstance(entry, Mapping)
    }
    if dict(supplied) != expected:
        raise PilotRunnerRefusal(
            "threshold_set predicate thresholds disagree with signed bundle"
        )


def prepare_pilot_run(config_path: Path) -> PreparedPilotRun:
    """Validate every frozen input before any run command or output is created."""

    resolved_config = config_path.expanduser().resolve()
    raw = _read_json(resolved_config, "runner config")
    if raw.get("schema") != RUNNER_CONFIG_SCHEMA:
        raise PilotRunnerRefusal(
            f"runner config schema must be {RUNNER_CONFIG_SCHEMA!r}"
        )
    base = resolved_config.parent

    sut = _mapping(raw.get("sut"), "sut")
    sut_root = _resolve_path(base, sut.get("root"), "sut.root")
    sut_ref = _required_string(sut.get("ref"), "sut.ref")
    sut_commit = _resolve_sut_commit(sut_root, sut_ref)

    bundle_input = _mapping(raw.get("signed_bundle"), "signed_bundle")
    bundle_path = _resolve_path(base, bundle_input.get("path"), "signed_bundle.path")
    public_key = _resolve_path(
        base,
        bundle_input.get("governance_public_key"),
        "signed_bundle.governance_public_key",
    )
    if not bundle_path.is_file():
        raise PilotRunnerRefusal(f"signed_bundle.path does not exist: {bundle_path}")
    if not public_key.is_file():
        raise PilotRunnerRefusal(
            f"signed_bundle.governance_public_key does not exist: {public_key}"
        )
    _verify_expected_hash(bundle_path, bundle_input.get("sha256"), "signed_bundle")
    bundle = _read_json(bundle_path, "signed bundle")
    validation = validate_bundle(dict(bundle), public_key)
    if not validation.ok:
        raise PilotRunnerRefusal(f"signed bundle invalid: {validation.reason}")

    prds_policy = _required_string(raw.get("prds_policy"), "prds_policy")
    if prds_policy not in PRDS_POLICIES:
        raise PilotRunnerRefusal(
            f"prds_policy must be one of {sorted(PRDS_POLICIES)}"
        )
    constraints = _mapping(bundle.get("constraints"), "signed bundle constraints")
    if constraints.get("prds_policy") != prds_policy:
        raise PilotRunnerRefusal(
            "prds_policy disagrees with signed bundle constraints.prds_policy"
        )

    arm_marker = _required_bool(
        raw.get("arm_injection_marker_rate"),
        "arm_injection_marker_rate",
    )
    signed_arm_marker = constraints.get("arm_injection_marker_rate", False)
    if signed_arm_marker != arm_marker:
        raise PilotRunnerRefusal(
            "arm_injection_marker_rate disagrees with signed bundle constraints"
        )

    supplied_armed = _required_string_list(
        raw.get("armed_predicate_ids"), "armed_predicate_ids"
    )
    bundle_armed = _armed_from_bundle(bundle)
    if set(supplied_armed) != set(bundle_armed):
        missing = sorted(set(bundle_armed) - set(supplied_armed))
        unexpected = sorted(set(supplied_armed) - set(bundle_armed))
        raise PilotRunnerRefusal(
            "armed_predicate_ids disagree with signed bundle: "
            f"missing={missing}, unexpected={unexpected}"
        )

    threshold_input = _mapping(raw.get("threshold_set"), "threshold_set")
    threshold_set_id = _required_string(threshold_input.get("id"), "threshold_set.id")
    threshold_path = _resolve_path(
        base, threshold_input.get("path"), "threshold_set.path"
    )
    if not threshold_path.is_file():
        raise PilotRunnerRefusal(f"threshold_set.path does not exist: {threshold_path}")
    _verify_expected_hash(threshold_path, threshold_input.get("sha256"), "threshold_set")
    threshold_set = _read_json(threshold_path, "threshold set")
    _verify_threshold_set(
        threshold_set,
        threshold_set_id=threshold_set_id,
        bundle=bundle,
    )

    return PreparedPilotRun(
        config_path=resolved_config,
        sut_root=sut_root,
        sut_ref=sut_ref,
        sut_commit=sut_commit,
        signed_bundle_path=bundle_path,
        governance_public_key=public_key,
        bundle_hash=str(bundle["bundle_hash"]),
        prds_policy=prds_policy,
        arm_injection_marker_rate=arm_marker,
        armed_predicate_ids=bundle_armed,
        threshold_set_id=threshold_set_id,
        threshold_set_path=threshold_path,
    )
