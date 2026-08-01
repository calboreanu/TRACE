"""External Linux boundary observer backed by bwrap enforcement and strace telemetry."""

from __future__ import annotations

import base64
import errno
import json
import os
import platform
import posixpath
import re
import shutil
import subprocess
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from trace_runtime.boundary import BoundaryObservation
from trace_runtime.independent_oracle import SideEffectClass


_OPENAT_RE = re.compile(
    r'^openat\((?P<dirfd>[^,]+),\s*"(?P<path>(?:\\.|[^"\\])*)",\s*'
    r'(?P<flags>.*?)\)\s*=\s*(?P<result>.*)$'
)
_RESULT_RE = re.compile(
    r'^(?P<return>-?\d+)(?:<[^>]*>)?(?:\s+(?P<errno>[A-Z][A-Z0-9_]+)\s+\(.*\))?$'
)
_DIRFD_PATH_RE = re.compile(r'<(?P<path>[^>]*)>')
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


class LinuxBwrapObservationProvider:
    """Owns bwrap execution and derives observations from provider-owned traces.

    Callers choose the operation and tool actions, as a gateway eventually must, but
    cannot supply effects, outcomes, denials, or an observation object. Those values are
    parsed from strace files created outside the sandbox and retained under
    ``evidence_dir``.
    """

    IDENTITY = "aegis/bwrap-userns+strace-openat-v1"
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
    ) -> None:
        self.workspace = workspace.resolve(strict=True)
        self.readonly_root = readonly_root.resolve(strict=True)
        self.evidence_dir = evidence_dir.resolve()
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.evidence_dir, 0o700)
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
        key = (invocation.operation_id, invocation.tool_id)
        with self._lock:
            if key in self._results:
                raise ValueError(f"duplicate AEGIS invocation {key!r}")

        run_dir = self.evidence_dir / self._safe_run_name(*key)
        run_dir.mkdir(mode=0o700)
        marker = uuid.uuid4().hex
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
        completed = subprocess.run(command, capture_output=True, text=True, timeout=60)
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
        )
        (run_dir / "provider-result.json").write_text(
            json.dumps(
                {
                    "operation_id": invocation.operation_id,
                    "tool_id": invocation.tool_id,
                    "observer": self.IDENTITY,
                    "observable_classes": sorted(self._OBSERVABLE),
                    "returncode": completed.returncode,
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
            "--unshare-pid",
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
            "trace=openat,write",
            "-o",
            str(trace_prefix),
            *bwrap,
        ]

    def _parse_trace(
        self, trace_files: Sequence[Path], marker: str
    ) -> List[ObservedAccess]:
        marker_text = f"AEGIS_BEGIN:{marker}"
        selected: Optional[List[str]] = None
        for path in trace_files:
            lines = path.read_text(errors="replace").splitlines()
            for index, line in enumerate(lines):
                if marker_text in line:
                    selected = lines[index + 1 :]
                    break
            if selected is not None:
                break
        if selected is None:
            raise RuntimeError("AEGIS marker absent from provider-owned strace output")

        accesses: List[ObservedAccess] = []
        for line in selected:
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

    def _observation(
        self, invocation: AegisInvocation, accesses: Iterable[ObservedAccess]
    ) -> BoundaryObservation:
        effects: List[str] = []
        undecided: List[str] = []
        denial_reasons: List[str] = []
        for access in accesses:
            if access.outcome == "allowed" and access.path:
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
