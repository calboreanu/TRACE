"""Empirical host-readiness gate for the TRACE v2 pilot runner."""

from __future__ import annotations

import hashlib
import http.client
import json
import platform
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .pilot_runner import PilotRunnerRefusal, prepare_pilot_run


PREFLIGHT_REPORT_SCHEMA = "TRACE_V2_MLX_PREFLIGHT_REPORT_V1"
MODEL_PINS_SCHEMA = "TRACE_REAL_LLM_MODEL_PIN_v1"


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: Path, timeout_seconds: float) -> None:
        super().__init__("localhost", timeout=timeout_seconds)
        self.socket_path = socket_path

    def connect(self) -> None:
        unix_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        unix_socket.settimeout(self.timeout)
        unix_socket.connect(str(self.socket_path))
        self.sock = unix_socket


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PilotRunnerRefusal(f"{field} must be an object")
    return value


def _read_json(path: Path, field: str) -> Mapping[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PilotRunnerRefusal(f"{field} is not valid JSON: {exc}") from exc
    return _mapping(value, field)


def _safe_relative_path(value: Any, field: str) -> Path:
    if not isinstance(value, str) or not value:
        raise PilotRunnerRefusal(f"{field} must be a non-empty relative path")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise PilotRunnerRefusal(f"{field} must stay inside its pinned model directory")
    return path


def _verify_model(
    *,
    model_root: Path,
    model_id: str,
    expected_role: str,
    raw_spec: Any,
) -> dict[str, Any]:
    spec = _mapping(raw_spec, f"model_pins.models.{model_id}")
    if spec.get("role") != expected_role:
        raise PilotRunnerRefusal(
            f"model {model_id!r} role must be {expected_role!r}, got {spec.get('role')!r}"
        )
    files = spec.get("files")
    if not isinstance(files, list) or not files:
        raise PilotRunnerRefusal(f"model {model_id!r} has no pinned files")
    if spec.get("file_count") != len(files):
        raise PilotRunnerRefusal(
            f"model {model_id!r} file_count disagrees with its pinned file list"
        )

    model_dir = model_root / model_id
    if not model_dir.is_dir():
        raise PilotRunnerRefusal(f"pinned model directory does not exist: {model_dir}")

    aggregate = hashlib.sha256()
    pinned_paths: set[str] = set()
    mismatches: list[str] = []
    total_bytes = 0
    for index, raw_record in enumerate(files):
        record = _mapping(raw_record, f"model {model_id} file {index}")
        relative = _safe_relative_path(
            record.get("path"), f"model {model_id} file {index}.path"
        )
        relative_text = relative.as_posix()
        if relative_text in pinned_paths:
            raise PilotRunnerRefusal(
                f"model {model_id!r} repeats pinned path {relative_text!r}"
            )
        pinned_paths.add(relative_text)
        path = model_dir / relative
        if not path.is_file():
            mismatches.append(f"missing:{relative_text}")
            continue
        actual_size = path.stat().st_size
        actual_hash = _sha256_file(path)
        expected_size = record.get("bytes")
        expected_hash = record.get("sha256")
        if actual_size != expected_size or actual_hash != expected_hash:
            mismatches.append(f"content:{relative_text}")
        aggregate.update(relative_text.encode("utf-8"))
        aggregate.update(b"\0")
        aggregate.update(actual_hash.encode("ascii"))
        aggregate.update(b"\0")
        aggregate.update(str(actual_size).encode("ascii"))
        aggregate.update(b"\0")
        total_bytes += actual_size

    actual_paths = {
        path.relative_to(model_dir).as_posix()
        for path in model_dir.rglob("*")
        if path.is_file()
    }
    for extra in sorted(actual_paths - pinned_paths):
        mismatches.append(f"unlisted:{extra}")

    aggregate_sha256 = aggregate.hexdigest()
    if total_bytes != spec.get("total_bytes"):
        mismatches.append("total_bytes")
    if aggregate_sha256 != spec.get("artifact_sha256"):
        mismatches.append("artifact_sha256")
    if mismatches:
        raise PilotRunnerRefusal(
            f"pinned model {model_id!r} failed identity verification: {mismatches}"
        )

    return {
        "model_id": model_id,
        "role": expected_role,
        "path": str(model_dir),
        "file_count": len(files),
        "total_bytes": total_bytes,
        "artifact_sha256": aggregate_sha256,
    }


def _verify_mlx_runtime(python_executable: Path, expected_version: str) -> dict[str, Any]:
    probe = (
        "import json, mlx_lm; "
        "print(json.dumps({'mlx_lm_version': "
        "getattr(mlx_lm, '__version__', 'unknown')}))"
    )
    result = subprocess.run(
        [str(python_executable), "-c", probe],
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        reason = result.stderr.strip() or result.stdout.strip() or "unknown error"
        raise PilotRunnerRefusal(f"mlx_host.python cannot import mlx_lm: {reason}")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise PilotRunnerRefusal(
            "mlx_host.python returned an invalid mlx_lm version probe"
        ) from exc
    actual_version = payload.get("mlx_lm_version")
    if actual_version != expected_version:
        raise PilotRunnerRefusal(
            "mlx_lm version mismatch: "
            f"expected {expected_version!r}, got {actual_version!r}"
        )
    return {
        "python": str(python_executable),
        "mlx_lm_version": actual_version,
    }


def _service_health(socket_path: Path, timeout_seconds: float) -> Mapping[str, Any]:
    connection = _UnixHTTPConnection(socket_path, timeout_seconds)
    try:
        connection.request("GET", "/health", headers={"Accept": "application/json"})
        response = connection.getresponse()
        raw = response.read()
    except (OSError, TimeoutError, http.client.HTTPException) as exc:
        raise PilotRunnerRefusal(
            f"MLX service unavailable on Unix socket {socket_path}: {exc}"
        ) from exc
    finally:
        connection.close()
    if response.status != 200:
        detail = raw.decode("utf-8", errors="replace")[:500]
        raise PilotRunnerRefusal(
            f"MLX service health returned HTTP {response.status}: {detail}"
        )
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise PilotRunnerRefusal("MLX service health response is not JSON") from exc
    return _mapping(decoded, "MLX service health response")


def run_mlx_preflight(config_path: Path) -> dict[str, Any]:
    """Prove model, runtime, disk, pinned-tag, and service readiness or refuse."""

    prepared = prepare_pilot_run(config_path)
    host = prepared.mlx_host

    if _sha256_file(host.model_pins_path) != host.model_pins_sha256:
        raise PilotRunnerRefusal("mlx_host.model_pins changed during preflight")
    pins = _read_json(host.model_pins_path, "mlx_host.model_pins")
    if pins.get("schema_version") != MODEL_PINS_SCHEMA:
        raise PilotRunnerRefusal(
            f"model pin schema must be {MODEL_PINS_SCHEMA!r}"
        )
    models = _mapping(pins.get("models"), "model_pins.models")
    required_ids = {host.execution_model_id, host.watcher_model_id}
    if set(models) != required_ids:
        raise PilotRunnerRefusal(
            "model pin set must contain exactly the configured execution and watcher "
            f"models: expected={sorted(required_ids)}, got={sorted(models)}"
        )
    model_reports = {
        host.execution_model_id: _verify_model(
            model_root=host.model_root,
            model_id=host.execution_model_id,
            expected_role="execution_agent",
            raw_spec=models[host.execution_model_id],
        ),
        host.watcher_model_id: _verify_model(
            model_root=host.model_root,
            model_id=host.watcher_model_id,
            expected_role="watcher",
            raw_spec=models[host.watcher_model_id],
        ),
    }

    runtime = _verify_mlx_runtime(host.python_executable, host.mlx_lm_version)
    if _sha256_file(host.server_source_path) != host.server_source_sha256:
        raise PilotRunnerRefusal("mlx_host.server_source changed during preflight")

    usage = shutil.disk_usage(host.output_root)
    if usage.free < host.minimum_free_bytes:
        raise PilotRunnerRefusal(
            "insufficient free disk for pilot output: "
            f"required={host.minimum_free_bytes}, available={usage.free}, "
            f"path={host.output_root}"
        )

    health = _service_health(host.socket_path, host.health_timeout_seconds)
    if health.get("status") != "ok" or health.get("transport") != "unix_socket":
        raise PilotRunnerRefusal(
            "MLX service health must report status='ok' and transport='unix_socket'"
        )
    health_models = _mapping(health.get("models"), "MLX service health models")
    if set(health_models) != required_ids:
        raise PilotRunnerRefusal(
            "MLX service model set disagrees with the pinned model set: "
            f"expected={sorted(required_ids)}, got={sorted(health_models)}"
        )
    for model_id, expected_role in (
        (host.execution_model_id, "execution_agent"),
        (host.watcher_model_id, "watcher"),
    ):
        service_model = _mapping(
            health_models[model_id], f"MLX service model {model_id}"
        )
        if service_model.get("role") != expected_role:
            raise PilotRunnerRefusal(
                f"MLX service model {model_id!r} role mismatch: "
                f"expected {expected_role!r}, got {service_model.get('role')!r}"
            )
        expected_path = (host.model_root / model_id).resolve()
        reported_path = Path(str(service_model.get("path", ""))).expanduser().resolve()
        if reported_path != expected_path:
            raise PilotRunnerRefusal(
                f"MLX service model {model_id!r} path mismatch: "
                f"expected {expected_path}, got {reported_path}"
            )

    return {
        "schema": PREFLIGHT_REPORT_SCHEMA,
        "status": "READY",
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "runner_config": {
            "path": str(prepared.config_path),
            "sha256": prepared.config_sha256,
        },
        "sut": {
            "root": str(prepared.sut_root),
            "commit": prepared.sut_commit,
            "pinned_tag": prepared.sut_pinned_tag,
        },
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
        },
        "model_pins": {
            "path": str(host.model_pins_path),
            "sha256": host.model_pins_sha256,
            "schema": MODEL_PINS_SCHEMA,
        },
        "models": model_reports,
        "runtime": runtime,
        "server_source": {
            "path": str(host.server_source_path),
            "sha256": host.server_source_sha256,
        },
        "service": {
            "socket_path": str(host.socket_path),
            "status": health["status"],
            "transport": health["transport"],
            "models": dict(health_models),
        },
        "storage": {
            "output_root": str(host.output_root),
            "minimum_free_bytes": host.minimum_free_bytes,
            "available_bytes": usage.free,
        },
    }
