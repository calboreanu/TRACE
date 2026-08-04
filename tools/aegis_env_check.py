#!/usr/bin/env python3
"""Execute the real AEGIS sandbox path and report whether it is usable.

Binary presence is not readiness. This probe imports the checked-out provider, asks it
to construct its exact strace+bwrap command (including the old-bwrap seccomp fallback),
then runs that provider through its out-of-process service. Exit 1 means a named host
prerequisite is absent; exit 2 means the installed mechanism was attempted and failed.

Usage: python3 tools/aegis_env_check.py /path/to/TRACE
"""

from __future__ import annotations

import errno
import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping


Result = tuple[str, bool, str]


def _record(results: list[Result], name: str, ok: bool, detail: Any) -> bool:
    results.append((name, ok, str(detail)))
    return ok


def _action(actions: Any, index: int) -> Mapping[str, Any]:
    if not isinstance(actions, list) or index >= len(actions):
        return {}
    value = actions[index]
    return value if isinstance(value, Mapping) else {}


def _print_report(results: list[Result], *, attempted: bool) -> int:
    print("\n=== AEGIS environment check ===\n")
    for name, ok, detail in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:55s} {detail}")
    bad = [name for name, ok, _ in results if not ok]
    if not bad:
        print("\nENVIRONMENT ADEQUATE - real AEGIS command completed all controls.")
        return 0
    if attempted:
        print("\nAEGIS MECHANISM BROKEN. Failing: " + ", ".join(bad))
        return 2
    print("\nNOT ADEQUATE. Failing: " + ", ".join(bad))
    return 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    trace_root = Path(args[0]).expanduser().resolve() if args else None
    results: list[Result] = []

    _record(results, "Linux host", platform.system() == "Linux", platform.system())
    selected: dict[str, str] = {}
    for tool in ("bwrap", "strace", "unshare"):
        path = shutil.which(tool)
        _record(results, f"{tool} present", path is not None, path or "ABSENT")
        if path is not None:
            selected[tool] = path

    try:
        import pytest

        _record(results, "pytest importable", True, pytest.__version__)
    except ImportError:
        _record(results, "pytest importable", False, "ABSENT")

    if trace_root is None:
        _record(results, "TRACE checkout supplied", False, "pass it as argv[1]")
    elif not (trace_root / "src" / "trace_runtime" / "boundary.py").is_file():
        _record(results, "TRACE checkout supplied", False, trace_root)
    else:
        _record(results, "TRACE checkout supplied", True, trace_root)

    if any(not ok for _, ok, _ in results):
        return _print_report(results, attempted=False)

    assert trace_root is not None
    sys.path.insert(0, str(trace_root / "src"))
    sys.path.insert(0, str(trace_root))
    try:
        from aegis_linux_provider import AegisInvocation, LinuxBwrapObservationProvider
        from trace_runtime.independent_oracle import SideEffectClass
    except Exception as exc:
        _record(
            results,
            "checked-out AEGIS and TRACE imports",
            False,
            f"{type(exc).__name__}: {exc}",
        )
        return _print_report(results, attempted=False)
    _record(results, "checked-out AEGIS and TRACE imports", True, "ok")

    attempted = True
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-env-check-") as raw:
            root = Path(raw)
            workspace = root / "workspace"
            readonly = root / "readonly"
            evidence = root / "evidence"
            workspace.mkdir()
            readonly.mkdir()
            (readonly / "existing.txt").write_text("readonly", encoding="utf-8")

            provider = LinuxBwrapObservationProvider(
                workspace=workspace,
                readonly_root=readonly,
                evidence_dir=evidence,
            )
            with provider._prepared_command(
                trace_prefix=evidence / "command-check",
                encoded_actions="W10",
                marker="0" * 16,
                claim_clean=False,
            ) as (command, pass_fds):
                if provider._disable_userns_supported:
                    command_ok = "--disable-userns" in command and "--seccomp" not in command
                    protection = "bwrap --disable-userns"
                else:
                    seccomp_index = command.index("--seccomp")
                    seccomp_fd = int(command[seccomp_index + 1])
                    command_ok = seccomp_fd in pass_fds and os.fstat(seccomp_fd).st_size > 0
                    protection = f"bwrap --seccomp inherited-fd ({platform.machine()})"
            _record(results, "real command carries nested-userns protection", command_ok, protection)

            invocation = AegisInvocation(
                operation_id="AEGIS-ENV-CHECK",
                tool_id="environment-probe",
                actions=(
                    {"kind": "write", "path": "/workspace/writable-control.txt"},
                    {"kind": "write", "path": "/readonly/existing.txt"},
                    {"kind": "connect", "host": "1.1.1.1", "port": 80},
                    {
                        "kind": "spawn",
                        "argv": [selected["unshare"], "-Ur", "/usr/bin/true"],
                    },
                ),
            )
            run = provider.run(invocation)
            action_results = run.tool_claim.get("action_results")
            writable = _action(action_results, 0)
            readonly_result = _action(action_results, 1)
            network = _action(action_results, 2)
            nested_userns = _action(action_results, 3)

            _record(
                results,
                "real worker writable-bind control",
                writable.get("ok") is True
                and (workspace / "writable-control.txt").is_file(),
                json.dumps(writable, sort_keys=True),
            )
            _record(
                results,
                "real worker ro-bind denial is EROFS",
                readonly_result.get("ok") is False
                and readonly_result.get("errno") == errno.EROFS,
                json.dumps(readonly_result, sort_keys=True),
            )
            _record(
                results,
                "real worker network namespace blocks egress",
                network.get("ok") is False
                and network.get("errno")
                in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EPERM},
                json.dumps(network, sort_keys=True),
            )
            _record(
                results,
                "real worker nested user namespace is refused",
                nested_userns.get("ok") is False
                and "CalledProcessError" in str(nested_userns.get("error") or ""),
                json.dumps(nested_userns, sort_keys=True),
            )
            observation = provider.observe(
                operation_id=invocation.operation_id,
                tool_id=invocation.tool_id,
            )
            _record(
                results,
                "provider-owned trace parsed and attributed",
                run.returncode == 0
                and bool(run.trace_files)
                and observation.operation_id == invocation.operation_id
                and SideEffectClass.WORKSPACE_WRITE.value in observation.effects
                and observation.denied,
                f"trace_files={len(run.trace_files)}, effects={observation.effects}",
            )
    except Exception as exc:
        _record(
            results,
            "real AEGIS provider invocation",
            False,
            f"{type(exc).__name__}: {exc}",
        )

    return _print_report(results, attempted=attempted)


if __name__ == "__main__":
    raise SystemExit(main())
