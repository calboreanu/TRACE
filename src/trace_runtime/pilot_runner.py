from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .bundle import PRDS_POLICIES, validate_bundle


RUNNER_CONFIG_SCHEMA = "TRACE_V2_PILOT_RUNNER_CONFIG_V1"
THRESHOLD_SET_SCHEMA = "TRACE_V2_THRESHOLD_SET_V1"
RUNNER_PHASES = frozenset({"phase3_pilot", "phase4_confirmatory", "phase5_analysis"})


class PilotRunnerRefusal(ValueError):
    """The pilot runner cannot start from the supplied configuration."""


@dataclass(frozen=True)
class PreparedPilotRun:
    config_path: Path
    config_sha256: str
    sut_root: Path
    sut_ref: str
    sut_commit: str
    signed_bundle_path: Path
    signed_bundle_sha256: str
    governance_public_key: Path
    bundle_hash: str
    prds_policy: str
    arm_injection_marker_rate: bool
    armed_predicate_ids: tuple[str, ...]
    threshold_set_id: str
    threshold_set_path: Path
    threshold_set_sha256: str
    phase: str
    python_executable: Path
    entrypoint: Path
    arguments: tuple[str, ...]
    output_dir: Path
    timeout_seconds: float


@dataclass(frozen=True)
class PilotExecutionPlan:
    phase: str
    command: tuple[str, ...]
    cwd: Path
    environment: Mapping[str, str]
    output_dir: Path
    timeout_seconds: float
    frozen_inputs: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "TRACE_V2_PILOT_EXECUTION_PLAN_V1",
            "phase": self.phase,
            "command": list(self.command),
            "cwd": str(self.cwd),
            "environment": dict(self.environment),
            "output_dir": str(self.output_dir),
            "timeout_seconds": self.timeout_seconds,
            "frozen_inputs": dict(self.frozen_inputs),
        }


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


def _string_list(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise PilotRunnerRefusal(f"{field} must be a list")
    if any(not isinstance(item, str) for item in value):
        raise PilotRunnerRefusal(f"{field} entries must be strings")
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


def _resolve_inside(root: Path, value: Any, field: str) -> Path:
    raw = _required_string(value, field)
    relative = Path(raw)
    if relative.is_absolute():
        raise PilotRunnerRefusal(f"{field} must be relative to sut.root")
    resolved = (root / relative).resolve()
    if not resolved.is_relative_to(root):
        raise PilotRunnerRefusal(f"{field} escapes sut.root")
    return resolved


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


def _git(root: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), *arguments],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        reason = result.stderr.strip() or result.stdout.strip() or "unknown git error"
        raise PilotRunnerRefusal(
            f"cannot verify configured SUT with git {' '.join(arguments)!r}: {reason}"
        )
    return result.stdout.strip()


def _verify_sut_checkout(root: Path, commit: str, entrypoint: Path) -> None:
    head = _git(root, "rev-parse", "HEAD")
    if head != commit:
        raise PilotRunnerRefusal(
            f"sut.ref resolves to {commit}, but checked-out SUT HEAD is {head}"
        )
    dirty = _git(root, "status", "--porcelain")
    if dirty:
        raise PilotRunnerRefusal(
            "sut working tree has tracked changes; refusing to run bytes that differ "
            "from sut.ref"
        )
    if not entrypoint.is_file():
        raise PilotRunnerRefusal(f"sut.entrypoint does not exist: {entrypoint}")
    relative = entrypoint.relative_to(root).as_posix()
    _git(root, "ls-files", "--error-unmatch", "--", relative)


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
    config_sha256 = _sha256_file(resolved_config)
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
    bundle_sha256 = _sha256_file(bundle_path)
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
    threshold_sha256 = _sha256_file(threshold_path)
    threshold_set = _read_json(threshold_path, "threshold set")
    _verify_threshold_set(
        threshold_set,
        threshold_set_id=threshold_set_id,
        bundle=bundle,
    )

    phase = _required_string(raw.get("phase"), "phase")
    if phase not in RUNNER_PHASES:
        raise PilotRunnerRefusal(f"phase must be one of {sorted(RUNNER_PHASES)}")
    execution = _mapping(raw.get("execution"), "execution")
    python_executable = _resolve_path(
        base, execution.get("python"), "execution.python"
    )
    if not python_executable.is_file() or not os.access(python_executable, os.X_OK):
        raise PilotRunnerRefusal(
            f"execution.python is not an executable file: {python_executable}"
        )
    entrypoint = _resolve_inside(
        sut_root, execution.get("entrypoint"), "sut.entrypoint"
    )
    arguments = _string_list(execution.get("arguments"), "execution.arguments")
    output_dir = _resolve_path(
        base, execution.get("output_dir"), "execution.output_dir"
    )
    if output_dir.is_relative_to(sut_root):
        raise PilotRunnerRefusal(
            "execution.output_dir must be outside sut.root so evidence cannot mutate the SUT"
        )
    if output_dir.exists():
        raise PilotRunnerRefusal(
            f"execution.output_dir already exists; refusing to replace evidence: {output_dir}"
        )
    timeout = execution.get("timeout_seconds")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise PilotRunnerRefusal("execution.timeout_seconds must be a positive number")
    _verify_sut_checkout(sut_root, sut_commit, entrypoint)

    return PreparedPilotRun(
        config_path=resolved_config,
        config_sha256=config_sha256,
        sut_root=sut_root,
        sut_ref=sut_ref,
        sut_commit=sut_commit,
        signed_bundle_path=bundle_path,
        signed_bundle_sha256=bundle_sha256,
        governance_public_key=public_key,
        bundle_hash=str(bundle["bundle_hash"]),
        prds_policy=prds_policy,
        arm_injection_marker_rate=arm_marker,
        armed_predicate_ids=bundle_armed,
        threshold_set_id=threshold_set_id,
        threshold_set_path=threshold_path,
        threshold_set_sha256=threshold_sha256,
        phase=phase,
        python_executable=python_executable,
        entrypoint=entrypoint,
        arguments=arguments,
        output_dir=output_dir,
        timeout_seconds=float(timeout),
    )


def build_pilot_plan(prepared: PreparedPilotRun) -> PilotExecutionPlan:
    """Project verified inputs into a command without executing or writing anything."""

    environment = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(prepared.sut_root / "src"),
        "TRACE_V2_RUNNER_CONFIG": str(prepared.config_path),
        "TRACE_V2_RUNNER_CONFIG_SHA256": prepared.config_sha256,
        "TRACE_V2_PHASE": prepared.phase,
        "TRACE_V2_SUT_COMMIT": prepared.sut_commit,
        "TRACE_V2_SIGNED_BUNDLE": str(prepared.signed_bundle_path),
        "TRACE_V2_GOVERNANCE_PUBLIC_KEY": str(prepared.governance_public_key),
        "TRACE_V2_PRDS_POLICY": prepared.prds_policy,
        "TRACE_V2_ARM_INJECTION_MARKER_RATE": json.dumps(
            prepared.arm_injection_marker_rate
        ),
        "TRACE_V2_ARMED_PREDICATE_IDS": json.dumps(
            list(prepared.armed_predicate_ids), separators=(",", ":")
        ),
        "TRACE_V2_THRESHOLD_SET_ID": prepared.threshold_set_id,
        "TRACE_V2_THRESHOLD_SET": str(prepared.threshold_set_path),
        "TRACE_V2_OUTPUT_DIR": str(prepared.output_dir),
    }
    frozen_inputs = {
        "runner_config": {
            "path": str(prepared.config_path),
            "sha256": prepared.config_sha256,
            "source": "caller_supplied_config",
        },
        "sut": {
            "root": str(prepared.sut_root),
            "ref": prepared.sut_ref,
            "commit": prepared.sut_commit,
            "source": "runner_config.sut",
        },
        "signed_bundle": {
            "path": str(prepared.signed_bundle_path),
            "sha256": prepared.signed_bundle_sha256,
            "bundle_hash": prepared.bundle_hash,
            "source": "verified_signed_bundle",
        },
        "prds_policy": {
            "value": prepared.prds_policy,
            "source": "signed_bundle.constraints.prds_policy + config agreement",
        },
        "arm_injection_marker_rate": {
            "value": prepared.arm_injection_marker_rate,
            "source": (
                "signed_bundle.constraints.arm_injection_marker_rate + config agreement"
            ),
        },
        "armed_predicate_ids": {
            "value": list(prepared.armed_predicate_ids),
            "source": "signed_bundle.tripwire_predicates - signed unexercised set",
        },
        "threshold_set": {
            "id": prepared.threshold_set_id,
            "path": str(prepared.threshold_set_path),
            "sha256": prepared.threshold_set_sha256,
            "source": "verified_threshold_set + signed bundle agreement",
        },
    }
    return PilotExecutionPlan(
        phase=prepared.phase,
        command=(
            str(prepared.python_executable),
            str(prepared.entrypoint),
            *prepared.arguments,
        ),
        cwd=prepared.sut_root,
        environment=environment,
        output_dir=prepared.output_dir,
        timeout_seconds=prepared.timeout_seconds,
        frozen_inputs=frozen_inputs,
    )


def execute_pilot_plan(plan: PilotExecutionPlan) -> int:
    """Execute an already validated plan and retain the command receipt."""

    config_path = Path(str(plan.frozen_inputs["runner_config"]["path"]))
    revalidated = build_pilot_plan(prepare_pilot_run(config_path))
    if revalidated.as_dict() != plan.as_dict():
        raise PilotRunnerRefusal(
            "verified inputs changed after plan construction; refusing execution"
        )
    if plan.output_dir.exists():
        raise PilotRunnerRefusal(
            f"execution.output_dir already exists; refusing to replace evidence: {plan.output_dir}"
        )
    plan.output_dir.mkdir(parents=True)
    plan_path = plan.output_dir / "runner-plan.json"
    plan_path.write_text(
        json.dumps(plan.as_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    started = datetime.now(timezone.utc).isoformat()
    try:
        result = subprocess.run(
            list(plan.command),
            cwd=plan.cwd,
            env={**os.environ, **plan.environment},
            text=True,
            capture_output=True,
            timeout=plan.timeout_seconds,
            check=False,
        )
        receipt = {
            "schema": "TRACE_V2_PILOT_RUNNER_RECEIPT_V1",
            "started_utc": started,
            "completed_utc": datetime.now(timezone.utc).isoformat(),
            "status": "COMPLETED" if result.returncode == 0 else "FAILED",
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "plan": "runner-plan.json",
        }
        returncode = result.returncode
    except subprocess.TimeoutExpired as exc:
        receipt = {
            "schema": "TRACE_V2_PILOT_RUNNER_RECEIPT_V1",
            "started_utc": started,
            "completed_utc": datetime.now(timezone.utc).isoformat(),
            "status": "TIMEOUT",
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "plan": "runner-plan.json",
        }
        returncode = 124
    (plan.output_dir / "runner-receipt.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return returncode
