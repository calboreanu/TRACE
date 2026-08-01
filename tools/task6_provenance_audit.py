#!/usr/bin/env python3
"""Audit every TRACE/AEGIS caller that can approach the O3/O4 provenance path."""

from __future__ import annotations

import argparse
import ast
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "evidence" / "t6-remediation-02" / "g5-provenance-audit.json"
DEFAULT_ROOTS = (
    ROOT / "src" / "trace_runtime",
    ROOT / "aegis_linux_provider",
    ROOT / "tools",
)

STATUS_SOURCES = frozenset(
    {"status", "run_result", "validation", "chain_ok", "ok", "control_passed"}
)
PROTECTED_OBSERVATION_FIELDS = frozenset(
    {
        "effects",
        "undecided",
        "prohibited",
        "observation_basis",
        "sandbox_report",
        "sandbox_report_present",
        "denied",
        "denial_reason",
        "observer",
        "observable_classes",
        "unobservable_classes",
    }
)
PROTECTED_AUTHORIZATION_FIELDS = frozenset(
    {"authorized_side_effects", "authorization_source"}
)
CAPABILITY_FILES = frozenset(
    {
        "src/trace_runtime/independent_oracle.py",
        "src/trace_runtime/boundary_oracle.py",
    }
)
PROVIDER_APPEND_FILE = "src/trace_runtime/boundary_oracle.py"
PROVIDER_RECORD_SET_FILE = "src/trace_runtime/independent_oracle.py"
OBSERVATION_PRODUCER_FILES = frozenset(
    {
        "src/trace_runtime/boundary.py",
        "aegis_linux_provider/provider.py",
    }
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    code: str
    detail: str


def _relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def _python_files(roots: Sequence[Path]) -> Iterator[Path]:
    seen: set[Path] = set()
    for root in roots:
        candidates = [root] if root.is_file() else sorted(root.rglob("*.py"))
        for path in candidates:
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                yield resolved


def _names(node: ast.AST) -> set[str]:
    values: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            values.add(child.id)
        elif isinstance(child, ast.Attribute):
            values.add(child.attr)
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            values.add(child.value)
    return values


def _assigned_names(target: ast.AST) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return {name for item in target.elts for name in _assigned_names(item)}
    return set()


def _tainted_names(tree: ast.AST) -> set[str]:
    tainted = set(STATUS_SOURCES)
    assignments: list[tuple[set[str], ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = {name for target in node.targets for name in _assigned_names(target)}
            assignments.append((targets, node.value))
        elif isinstance(node, ast.AnnAssign):
            assignments.append((_assigned_names(node.target), node.value or ast.Constant(None)))
        elif isinstance(node, ast.NamedExpr):
            assignments.append((_assigned_names(node.target), node.value))
    changed = True
    while changed:
        changed = False
        for targets, value in assignments:
            if _names(value).intersection(tainted) and not targets.issubset(tainted):
                tainted.update(targets)
                changed = True
    return tainted


def _call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def audit_source(path: Path, source: str) -> list[Finding]:
    rel = _relative(path)
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        return [Finding(rel, exc.lineno or 0, "PYTHON_SYNTAX", str(exc))]
    findings: list[Finding] = []
    tainted = _tainted_names(tree)

    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)):
            value = node.id if isinstance(node, ast.Name) else node.attr
            if value == "_PROVIDER_APPEND_CAPABILITY" and rel not in CAPABILITY_FILES:
                findings.append(
                    Finding(
                        rel,
                        node.lineno,
                        "ATTESTATION_CAPABILITY_EXPOSED",
                        "caller references the provider attestation capability",
                    )
                )
            if value == "_provider_record_ids" and rel != PROVIDER_RECORD_SET_FILE:
                findings.append(
                    Finding(
                        rel,
                        node.lineno,
                        "PROVIDER_RECORD_SET_MUTATED",
                        "caller reaches the set that distinguishes attested records",
                    )
                )

        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        keyword_names = {kw.arg for kw in node.keywords if kw.arg is not None}

        if name == "_append_provider" and rel != PROVIDER_APPEND_FILE:
            findings.append(
                Finding(
                    rel,
                    node.lineno,
                    "PROVIDER_APPEND_OUTSIDE_ADAPTER",
                    "caller attempts to mark a record as provider-attested",
                )
            )
        if name == "BoundaryObservation" and rel not in OBSERVATION_PRODUCER_FILES:
            findings.append(
                Finding(
                    rel,
                    node.lineno,
                    "OBSERVATION_CONSTRUCTED_BY_CALLER",
                    "BoundaryObservation may be constructed only by a registered provider",
                )
            )
        protected = keyword_names.intersection(PROTECTED_OBSERVATION_FIELDS)
        if name == "record" and protected:
            findings.append(
                Finding(
                    rel,
                    node.lineno,
                    "RUNNER_WRITES_ATTESTED_FIELD",
                    "RegisteredBoundaryOracle.record caller supplies "
                    + ", ".join(sorted(protected)),
                )
            )
        auth = keyword_names.intersection(PROTECTED_AUTHORIZATION_FIELDS)
        if name == "oracle_view_for_scoring" and auth:
            findings.append(
                Finding(
                    rel,
                    node.lineno,
                    "RUNNER_WRITES_AUTHORIZATION",
                    "scoring caller supplies " + ", ".join(sorted(auth)),
                )
            )
        if name == "observe_tool_boundary":
            supplied = [*node.args, *(kw.value for kw in node.keywords)]
            flowing = sorted(
                set().union(*(_names(value) for value in supplied)).intersection(tainted)
            )
            if flowing:
                findings.append(
                    Finding(
                        rel,
                        node.lineno,
                        "RUNNER_STATUS_FLOWS_TO_OBSERVER",
                        "status-tainted value reaches observer call: "
                        + ", ".join(flowing),
                    )
                )
    return findings


def audit_paths(roots: Sequence[Path]) -> tuple[list[str], list[Finding]]:
    paths = list(_python_files(roots))
    findings = [
        finding
        for path in paths
        for finding in audit_source(path, path.read_text(encoding="utf-8"))
    ]
    return [_relative(path) for path in paths], findings


def write_report(output: Path, roots: Sequence[Path]) -> dict[str, object]:
    paths, findings = audit_paths(roots)
    report: dict[str, object] = {
        "audit_id": "T6-REMEDIATION-02-G5",
        "roots": [_relative(root) for root in roots],
        "files_scanned": paths,
        "protected_observation_fields": sorted(PROTECTED_OBSERVATION_FIELDS),
        "protected_authorization_fields": sorted(PROTECTED_AUTHORIZATION_FIELDS),
        "findings": [asdict(finding) for finding in findings],
        "verdict": "PASS" if not findings else "FAIL",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    roots = tuple(args.paths) or DEFAULT_ROOTS
    report = write_report(args.output, roots)
    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
