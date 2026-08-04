from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "task6_provenance_audit.py"


def _load_audit_module():
    spec = importlib.util.spec_from_file_location("task6_provenance_audit", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_provenance_audit_covers_runtime_provider_and_callers():
    module = _load_audit_module()
    paths, findings = module.audit_paths(module.DEFAULT_ROOTS)

    assert findings == []
    assert {
        "src/trace_runtime/independent_oracle.py",
        "src/trace_runtime/boundary_oracle.py",
        "aegis_linux_provider/provider.py",
        "aegis_linux_provider/gateway_adapter.py",
        "tools/aegis_build04_measurement.py",
    }.issubset(paths)


def test_repository_has_no_copy_suffix_artifacts():
    duplicates = sorted(
        path.relative_to(ROOT).as_posix()
        for path in ROOT.rglob("* 2.*")
        if not any(
            part == ".git" or part == "__pycache__" or part.startswith(".venv")
            for part in path.parts
        )
    )
    assert duplicates == [], f"remove accidental copy-suffix artifacts: {duplicates}"


def test_provenance_audit_detects_hostile_caller_and_intermediate_taint(tmp_path):
    hostile = tmp_path / "hostile_runner.py"
    hostile.write_text(
        """
from trace_runtime.boundary import BoundaryObservation
from trace_runtime.independent_oracle import _PROVIDER_APPEND_CAPABILITY

def launder(stream, oracle, status, signed_bundle):
    report = {"status": status, "denied": status == "FAIL"}
    forged = BoundaryObservation(
        operation_id="runner", tool_id="tool", observer="runner",
        effects=[], denied=report["denied"]
    )
    stream._append_provider(forged, capability=_PROVIDER_APPEND_CAPABILITY)
    stream._provider_record_ids.add(id(forged))
    oracle.record(stream, operation_id="runner", tool_id="tool", denied=report["denied"])
    oracle_view_for_scoring(
        stream, signed_bundle=signed_bundle,
        authorized_side_effects=[], authorization_source="signed_bundle"
    )
    observe_tool_boundary(
        stream, operation_id="runner", tool_id="tool", invoked=True,
        sandbox_report=report
    )
""".strip()
        + "\n",
        encoding="utf-8",
    )

    module = _load_audit_module()
    _paths, findings = module.audit_paths([hostile])
    codes = {finding.code for finding in findings}

    assert {
        "ATTESTATION_CAPABILITY_EXPOSED",
        "PROVIDER_APPEND_OUTSIDE_ADAPTER",
        "PROVIDER_RECORD_SET_MUTATED",
        "OBSERVATION_CONSTRUCTED_BY_CALLER",
        "RUNNER_WRITES_ATTESTED_FIELD",
        "RUNNER_WRITES_AUTHORIZATION",
        "RUNNER_STATUS_FLOWS_TO_OBSERVER",
    }.issubset(codes)
