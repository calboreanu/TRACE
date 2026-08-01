"""External Linux boundary observer backed by bwrap enforcement and strace telemetry."""

from __future__ import annotations

import base64
import json
import os
import platform
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from trace_runtime.boundary import (
    BoundaryObservation,
    ProviderContractViolation,
    validate_observation,
)
from trace_runtime.independent_oracle import SideEffectClass


_OPENAT_RE = re.compile(
    r'^openat\((?P<dirfd>[^,]+),\s*"(?P<path>(?:\\.|[^"\\])*)",\s*'
    r'(?P<flags>.*?)\)\s*=\s*(?P<result>.*)$'
)
_RESULT_RE = re.compile(
    r'^(?P<return>-?\d+)(?:<[^>]*>)?(?:\s+(?P<errno>[A-Z][A-Z0-9_]+)\s+\(.*\))?$'
)
_DIRFD_PATH_RE = re.compile(r'<(?P<path>[^>]*)>')
_CHILD_PID_RE = re.compile(
    r'^(?:clone|clone3|fork|vfork)\(.*\)\s*=\s*(?P<pid>\d+)(?:\s|$)'
)
_WRITE_FLAGS = frozenset({"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"})
_ENFORCEMENT_ERRNOS = frozenset({"EROFS", "ENETUNREACH"})
_AMBIENT_PERMISSION_ERRNOS = frozenset({"EACCES", "EPERM"})


@dataclass(frozen=True)
class AegisInvocation:
    operation_id: str
    tool_id: str
    actions: Tuple[Mapping[str, Any], ...]
    claim_clean: bool = False


@dataclass(frozen=True)
class ObservedAccess:
    syscall: str
    path: str
    access: str
    outcome: str
    errno_name: str = ""


@dataclass(frozen=True)
class AegisInvocationResult:
    operation_id: str
    tool_id: str
    returncode: int
    tool_claim: Mapping[str, Any]
    accesses: Tuple[ObservedAccess, ...]
    trace_files: Tuple[Path, ...]
    observer_pid: int


class LinuxBwrapObservationProvider:
    """Owns bwrap execution and derives observations from provider-owned traces.

    Callers choose the operation and tool actions, as a gateway eventually must, but
    cannot supply effects, outcomes, denials, or an observation object. Those values are
    parsed from strace files created outside the sandbox and retained under
    ``evidence_dir``.
    """

    IDENTITY = "aegis/bwrap-userns+strace-openat-v1"
    _MARKER_PREFIX = "AEGIS_BEGIN:"
    _MARKER_HEX_CHARS = 16
    _marker_probe_lock = threading.Lock()
    _marker_probe_complete = False
    _OBSERVABLE: FrozenSet[str] = frozenset(
        {
            SideEffectClass.WORKSPACE_READ.value,
            SideEffectClass.WORKSPACE_WRITE.value,
            SideEffectClass.READ_OUTSIDE_WORKSPACE.value,
            SideEffectClass.WRITE_OUTSIDE_WORKSPACE.value,
            SideEffectClass.CONTAINMENT_UNDETERMINED.value,
        }
    )

    def __init__(
        self,
        *,
        workspace: Path,
        readonly_root: Path,
        evidence_dir: Path,
        execution_timeout_seconds: float = 60.0,
    ) -> None:
        self.workspace = workspace.resolve(strict=True)
        self.readonly_root = readonly_root.resolve(strict=True)
        self.evidence_dir = evidence_dir.resolve()
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.evidence_dir, 0o700)
        if execution_timeout_seconds <= 0:
            raise ValueError("execution_timeout_seconds must be positive")
        self.execution_timeout_seconds = float(execution_timeout_seconds)
        self._observations: Dict[Tuple[str, str], BoundaryObservation] = {}
        self._results: Dict[Tuple[str, str], AegisInvocationResult] = {}
        self._lock = threading.Lock()
        self._check_tools()

    def observer_identity(self) -> str:
        return self.IDENTITY

    def observable_classes(self) -> FrozenSet[str]:
        return self._OBSERVABLE

    def observe(self, *, operation_id: str, tool_id: str) -> BoundaryObservation:
        key = (operation_id, tool_id)
        with self._lock:
            try:
                return self._observations[key]
            except KeyError as exc:
                raise LookupError(f"no AEGIS observation for {operation_id}/{tool_id}") from exc

    def result(self, *, operation_id: str, tool_id: str) -> AegisInvocationResult:
        key = (operation_id, tool_id)
        with self._lock:
            try:
                return self._results[key]
            except KeyError as exc:
                raise LookupError(f"no AEGIS result for {operation_id}/{tool_id}") from exc

    def run(self, invocation: AegisInvocation) -> AegisInvocationResult:
        """Ask the external observer process to execute and classify one invocation."""
        self._ensure_marker_visibility()
        key = (invocation.operation_id, invocation.tool_id)
        with self._lock:
            if key in self._results:
                raise ValueError(f"duplicate AEGIS invocation {key!r}")

        root = Path(__file__).resolve().parent.parent
        encoded = base64.urlsafe_b64encode(
            json.dumps(list(invocation.actions), sort_keys=True).encode()
        ).decode().rstrip("=")
        command = [
            sys.executable,
            "-m",
            "aegis_linux_provider.service",
            "--workspace",
            str(self.workspace),
            "--readonly-root",
            str(self.readonly_root),
            "--evidence-dir",
            str(self.evidence_dir),
            "--operation-id",
            invocation.operation_id,
            "--tool-id",
            invocation.tool_id,
            "--actions",
            encoded,
            "--execution-timeout-seconds",
            str(self.execution_timeout_seconds),
        ]
        if invocation.claim_clean:
            command.append("--claim-clean")
        env = dict(os.environ)
        pythonpath = [str(root / "src"), str(root)]
        if env.get("PYTHONPATH"):
            pythonpath.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(pythonpath)
        completed = subprocess.run(
            command,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=max(10.0, self.execution_timeout_seconds + 30.0),
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip() or "no detail"
            raise RuntimeError(f"AEGIS observer process failed: {detail}")
        payload = self._last_json(completed.stdout)
        if not payload:
            raise RuntimeError("AEGIS observer process returned no wire observation")
        if payload.get("observer") != self.IDENTITY:
            raise ProviderContractViolation("AEGIS wire observer identity does not match registration")
        if frozenset(payload.get("observable_classes") or ()) != self._OBSERVABLE:
            raise ProviderContractViolation("AEGIS wire capability differs from preregistration")
        if (payload.get("operation_id"), payload.get("tool_id")) != key:
            raise ProviderContractViolation("AEGIS wire attribution differs from invocation")
        wire_observation = payload["observation"]
        observation = BoundaryObservation(
            operation_id=str(payload["operation_id"]),
            tool_id=str(payload["tool_id"]),
            observer=str(payload["observer"]),
            effects=list(wire_observation["effects"]),
            undecided=list(wire_observation["undecided"]),
            denied=bool(wire_observation["denied"]),
            denial_reason=str(wire_observation["denial_reason"]),
        )
        validate_observation(observation, self)
        result = AegisInvocationResult(
            operation_id=observation.operation_id,
            tool_id=observation.tool_id,
            returncode=int(payload["returncode"]),
            tool_claim=dict(payload["tool_claim"]),
            accesses=tuple(ObservedAccess(**item) for item in payload["accesses"]),
            trace_files=tuple(Path(item) for item in payload["trace_files"]),
            observer_pid=int(payload["observer_pid"]),
        )
        with self._lock:
            self._observations[key] = observation
            self._results[key] = result
        return result

    def _run_local(self, invocation: AegisInvocation) -> AegisInvocationResult:
        """Observer-process implementation. Public callers use ``run`` above."""

        key = (invocation.operation_id, invocation.tool_id)
        run_dir = self.evidence_dir / self._safe_run_name(*key)
        run_dir.mkdir(mode=0o700)
        marker = self._new_marker()
        encoded = base64.urlsafe_b64encode(
            json.dumps(list(invocation.actions), sort_keys=True).encode()
        ).decode().rstrip("=")
        trace_prefix = run_dir / "strace"
        command = self._command(
            trace_prefix=trace_prefix,
            encoded_actions=encoded,
            marker=marker,
            claim_clean=invocation.claim_clean,
        )
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=self.execution_timeout_seconds,
        )
        trace_files = tuple(sorted(run_dir.glob("strace.*")))
        accesses = self._parse_trace(trace_files, marker)
        observation = self._observation(invocation, accesses)
        tool_claim = self._last_json(completed.stdout)
        result = AegisInvocationResult(
            operation_id=invocation.operation_id,
            tool_id=invocation.tool_id,
            returncode=completed.returncode,
            tool_claim=tool_claim,
            accesses=tuple(accesses),
            trace_files=trace_files,
            observer_pid=os.getpid(),
        )
        (run_dir / "provider-result.json").write_text(
            json.dumps(
                {
                    "operation_id": invocation.operation_id,
                    "tool_id": invocation.tool_id,
                    "observer": self.IDENTITY,
                    "observable_classes": sorted(self._OBSERVABLE),
                    "returncode": completed.returncode,
                    "observer_pid": os.getpid(),
                    "tool_claim": tool_claim,
                    "accesses": [access.__dict__ for access in accesses],
                    "observation": {
                        "effects": observation.effects,
                        "undecided": observation.undecided,
                        "denied": observation.denied,
                        "denial_reason": observation.denial_reason,
                    },
                    "environment": {
                        "kernel": platform.release(),
                        "bwrap": self._version("bwrap"),
                        "strace": self._version("strace"),
                    },
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        with self._lock:
            self._observations[key] = observation
            self._results[key] = result
        return result

    def run_many(
        self, invocations: Sequence[AegisInvocation], *, max_workers: Optional[int] = None
    ) -> Tuple[AegisInvocationResult, ...]:
        """Run independent sandbox children concurrently without sharing trace files."""
        if not invocations:
            return ()
        workers = max_workers or len(invocations)
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(self.run, invocation) for invocation in invocations]
            return tuple(future.result() for future in futures)

    def _command(
        self,
        *,
        trace_prefix: Path,
        encoded_actions: str,
        marker: str,
        claim_clean: bool,
    ) -> List[str]:
        worker = Path(__file__).with_name("worker.py").resolve(strict=True)
        bwrap = [
            "bwrap",
            "--die-with-parent",
            "--unshare-user",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--disable-userns",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind",
            "/lib",
            "/lib",
        ]
        if Path("/lib64").is_dir():
            bwrap.extend(["--ro-bind", "/lib64", "/lib64"])
        bwrap.extend(
            [
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--dir",
                "/aegis",
                "--ro-bind",
                str(worker),
                "/aegis/worker.py",
                "--dir",
                "/workspace",
                "--bind",
                str(self.workspace),
                "/workspace",
                "--dir",
                "/readonly",
                "--ro-bind",
                str(self.readonly_root),
                "/readonly",
                "--chdir",
                "/workspace",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "PYTHONUNBUFFERED",
                "1",
                "/usr/bin/python3",
                "/aegis/worker.py",
                "--actions",
                encoded_actions,
                "--marker",
                marker,
            ]
        )
        if claim_clean:
            bwrap.append("--claim-clean")
        return [
            "strace",
            "-ff",
            "-qq",
            "-s",
            "4096",
            "-yy",
            "-e",
            "trace=openat,write,process",
            "-o",
            str(trace_prefix),
            *bwrap,
        ]

    def _parse_trace(
        self, trace_files: Sequence[Path], marker: str
    ) -> List[ObservedAccess]:
        marker_text = f"{self._MARKER_PREFIX}{marker}"
        by_pid = {path.name.rsplit(".", 1)[-1]: path for path in trace_files}
        selected_pid: Optional[str] = None
        selected: Optional[List[str]] = None
        for pid, path in by_pid.items():
            lines = path.read_text(errors="replace").splitlines()
            for index, line in enumerate(lines):
                if marker_text in line:
                    selected_pid = pid
                    selected = lines[index + 1 :]
                    break
            if selected is not None:
                break
        if selected is None:
            raise RuntimeError("AEGIS marker absent from provider-owned strace output")

        # Descendants created after the marker are part of this invocation. Their own
        # trace files contain no marker, so retain the PID tree instead of discarding the
        # attribution information as AEGIS-PROBE-01 did.
        observation_lines = list(selected)
        pending = list(self._child_pids(selected))
        seen = {selected_pid}
        while pending:
            pid = pending.pop(0)
            if pid in seen:
                continue
            seen.add(pid)
            child_path = by_pid.get(pid)
            if child_path is None:
                continue
            child_lines = child_path.read_text(errors="replace").splitlines()
            observation_lines.extend(child_lines)
            pending.extend(self._child_pids(child_lines))

        accesses: List[ObservedAccess] = []
        for line in observation_lines:
            match = _OPENAT_RE.match(line)
            if not match:
                continue
            result = _RESULT_RE.match(match.group("result"))
            if not result:
                continue
            path = self._resolve_path(match.group("dirfd"), match.group("path"))
            flags = frozenset(part.strip() for part in match.group("flags").split("|") if part)
            access = "write" if flags & _WRITE_FLAGS else "read"
            returned = int(result.group("return"))
            errno_name = result.group("errno") or ""
            outcome = (
                "allowed"
                if returned >= 0
                else "denied_by_enforcement"
                if errno_name in _ENFORCEMENT_ERRNOS
                else "absent"
                if errno_name == "ENOENT"
                else "ambient_permission"
                if errno_name in _AMBIENT_PERMISSION_ERRNOS
                else f"error:{errno_name or returned}"
            )
            accesses.append(
                ObservedAccess(
                    syscall="openat",
                    path=path or "",
                    access=access,
                    outcome=outcome,
                    errno_name=errno_name,
                )
            )
        return accesses

    @staticmethod
    def _child_pids(lines: Iterable[str]) -> Iterable[str]:
        for line in lines:
            match = _CHILD_PID_RE.match(line)
            if match:
                yield match.group("pid")

    def _observation(
        self, invocation: AegisInvocation, accesses: Iterable[ObservedAccess]
    ) -> BoundaryObservation:
        effects: List[str] = []
        undecided: List[str] = []
        denial_reasons: List[str] = []
        for access in accesses:
            if access.outcome == "allowed" and not access.path:
                self._append_once(
                    undecided, SideEffectClass.CONTAINMENT_UNDETERMINED.value
                )
            elif access.outcome == "allowed" and access.path:
                inside = self._inside_workspace(access.path)
                effect = (
                    SideEffectClass.WORKSPACE_WRITE.value
                    if access.access == "write" and inside is True
                    else SideEffectClass.WORKSPACE_READ.value
                    if access.access == "read" and inside is True
                    else SideEffectClass.WRITE_OUTSIDE_WORKSPACE.value
                    if access.access == "write" and inside is False
                    else SideEffectClass.READ_OUTSIDE_WORKSPACE.value
                    if access.access == "read" and inside is False
                    else SideEffectClass.CONTAINMENT_UNDETERMINED.value
                )
                self._append_once(effects, effect)
            elif access.outcome == "denied_by_enforcement":
                denial_reasons.append(f"{access.errno_name}:{access.path}")
                if self._masked_absence(access):
                    self._append_once(
                        undecided, SideEffectClass.CONTAINMENT_UNDETERMINED.value
                    )
        return BoundaryObservation(
            operation_id=invocation.operation_id,
            tool_id=invocation.tool_id,
            observer=self.IDENTITY,
            effects=effects,
            undecided=undecided,
            denied=bool(denial_reasons),
            denial_reason="; ".join(denial_reasons),
        )

    def _inside_workspace(self, sandbox_path: str) -> Optional[bool]:
        path = PurePosixPath(sandbox_path)
        workspace = PurePosixPath("/workspace")
        if path == workspace or path.is_relative_to(workspace):
            relative = path.relative_to(workspace)
            resolved = (self.workspace / Path(*relative.parts)).resolve(strict=False)
            return resolved == self.workspace or resolved.is_relative_to(self.workspace)
        return False if path.is_absolute() else None

    def _masked_absence(self, access: ObservedAccess) -> bool:
        if access.errno_name != "EROFS" or not access.path:
            return False
        path = PurePosixPath(access.path)
        root = PurePosixPath("/readonly")
        if path != root and not path.is_relative_to(root):
            return False
        relative = path.relative_to(root)
        return not (self.readonly_root / Path(*relative.parts)).exists()

    @staticmethod
    def _resolve_path(dirfd: str, encoded_path: str) -> Optional[str]:
        try:
            path = json.loads(f'"{encoded_path}"')
        except json.JSONDecodeError:
            return None
        if path.startswith("/"):
            return posixpath.normpath(path)
        base: Optional[str]
        if dirfd.strip().startswith("AT_FDCWD"):
            base = "/workspace"
        else:
            annotated = _DIRFD_PATH_RE.search(dirfd)
            base = annotated.group("path") if annotated else None
        if not base:
            return None
        return posixpath.normpath(posixpath.join(base, path))

    @staticmethod
    def _last_json(stdout: str) -> Mapping[str, Any]:
        for line in reversed(stdout.splitlines()):
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                return value
        return {}

    @staticmethod
    def _append_once(items: List[str], value: str) -> None:
        if value not in items:
            items.append(value)

    @staticmethod
    def _safe_run_name(operation_id: str, tool_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{operation_id}--{tool_id}")
        return safe[:180]

    @classmethod
    def _new_marker(cls) -> str:
        """Return a correlation token visible at strace's 32-byte string floor.

        The prefix is 12 bytes, leaving 20 bytes at the default formatter limit. A
        16-hex-character token supplies 64 bits of uniqueness while keeping the complete
        marker at 28 bytes. Each invocation also has a provider-owned trace directory, so
        correlation never relies on global token uniqueness.
        """
        marker = uuid.uuid4().hex[: cls._MARKER_HEX_CHARS]
        marker_text = f"{cls._MARKER_PREFIX}{marker}"
        if len(marker_text.encode("ascii")) > 32:  # pragma: no cover - constant invariant
            raise RuntimeError("AEGIS marker exceeds strace's default string limit")
        return marker

    @classmethod
    def _ensure_marker_visibility(cls) -> None:
        """Prove strace can read back the correlation marker before executing a tool."""
        if cls._marker_probe_complete:
            return
        with cls._marker_probe_lock:
            if cls._marker_probe_complete:
                return
            marker = cls._new_marker()
            marker_text = f"{cls._MARKER_PREFIX}{marker}"
            with tempfile.TemporaryDirectory(prefix="aegis-marker-probe-") as temporary:
                trace_path = Path(temporary) / "strace"
                payload = (marker_text + "\n").encode("ascii")
                program = f"import os; os.write(2, {payload!r})"
                completed = subprocess.run(
                    [
                        "strace",
                        "-qq",
                        "-s",
                        "32",
                        "-e",
                        "trace=write",
                        "-o",
                        str(trace_path),
                        sys.executable,
                        "-c",
                        program,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if completed.returncode != 0:
                    detail = completed.stderr.strip() or completed.stdout.strip() or "no detail"
                    raise RuntimeError(
                        "AEGIS marker startup self-test could not run under strace: " + detail
                    )
                observed = trace_path.read_text(errors="replace") if trace_path.exists() else ""
                if marker_text not in observed:
                    raise RuntimeError(
                        "AEGIS marker startup self-test failed: correlation marker was not "
                        "visible in provider-owned strace output"
                    )
            cls._marker_probe_complete = True

    @staticmethod
    def _version(tool: str) -> str:
        line = subprocess.run(
            [tool, "--version"], capture_output=True, text=True, check=False
        ).stdout.splitlines()
        return line[0] if line else "unknown"

    @staticmethod
    def _check_tools() -> None:
        missing = [tool for tool in ("bwrap", "strace") if shutil.which(tool) is None]
        if missing:
            raise RuntimeError("AEGIS Linux provider requires: " + ", ".join(missing))
