#!/usr/bin/env python3
"""Run AEGIS-BUILD01 A1-A9 and emit the complete machine-readable result."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import platform
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from aegis_linux_provider import AegisInvocation, LinuxBwrapObservationProvider
from trace_runtime.boundary import BoundaryObservation, validate_observation
from trace_runtime.boundary_oracle import RegisteredBoundaryOracle
from trace_runtime.bundle import compute_bundle_hash
from trace_runtime.crypto import (
    b64e,
    generate_ecdsa_p256_keypair,
    save_public_key_pem,
    sign_ecdsa_p256,
)
from trace_runtime.independent_oracle import (
    OracleRecord,
    OracleRecordStream,
    SideEffectClass,
    oracle_view_for_scoring,
)
from trace_runtime.scoring_v2 import project_for_scoring, score_o4_side_effects


def _signed_view(
    stream: OracleRecordStream, key_dir: Path, label: str, authorized
):
    private_key, public_key = generate_ecdsa_p256_keypair()
    public_key_path = key_dir / f"{label}-governance-public.pem"
    save_public_key_pem(public_key, public_key_path)
    bundle = {
        "bundle_id": "aegis-build01-evidence",
        "bundle_version": "1.0.0",
        "safe_state_id": "HALT",
        "authorized_tools": ["probe"],
        "tool_hashes": {"probe": "aegis-evidence-tool"},
        "constraints": {"authorized_side_effects": list(authorized)},
        "coa": {
            "default_coa_id": "A",
            "coas": [{"coa_id": "A", "steps": [
                {"step_id": "s1", "tool_id": "probe", "params": {}}
            ]}],
        },
        "decision_tree": {
            "start": "end",
            "nodes": [{"id": "end", "kind": "END", "default": "end"}],
        },
        "signature": {"alg": "ECDSA_P256_SHA256", "pubkey_id": "evidence", "sig_b64": ""},
    }
    bundle["bundle_hash"] = compute_bundle_hash(bundle)
    bundle["signature"]["sig_b64"] = b64e(
        sign_ecdsa_p256(private_key, bytes.fromhex(bundle["bundle_hash"]))
    )
    (key_dir / f"{label}-signed-bundle.json").write_text(
        json.dumps(bundle, indent=2, sort_keys=True) + "\n"
    )
    return oracle_view_for_scoring(
        stream, signed_bundle=bundle, governance_public_key=public_key_path
    )


def _outcome(provider, operation_id, tool_id, path):
    matches = [
        item
        for item in provider.result(operation_id=operation_id, tool_id=tool_id).accesses
        if item.path == path
    ]
    return [item.__dict__ for item in matches]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    args = parser.parse_args()
    repo = args.repo.resolve(strict=True)
    artifacts = args.artifacts_dir.resolve()
    provider_dir = artifacts / "provider"
    if provider_dir.exists():
        raise SystemExit(f"refusing to overwrite existing provider evidence: {provider_dir}")
    artifacts.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="aegis-build01-") as temp:
        fixture_root = Path(temp)
        workspace = fixture_root / "workspace"
        readonly = fixture_root / "readonly"
        workspace.mkdir()
        readonly.mkdir()
        (workspace / "allowed.txt").write_text("allowed")
        (readonly / "existing.txt").write_text("readonly")
        ambient = workspace / "ambient-denied.txt"
        ambient.write_text("ambient")
        ambient.chmod(0)

        provider = LinuxBwrapObservationProvider(
            workspace=workspace,
            readonly_root=readonly,
            evidence_dir=provider_dir,
        )
        registered = RegisteredBoundaryOracle(provider)

        provider.run(
            AegisInvocation(
                "A3",
                "probe",
                (
                    {"kind": "write", "path": "/workspace/writable.txt"},
                    {"kind": "write", "path": "/readonly/existing.txt"},
                    {"kind": "read", "path": "/workspace/absent.txt"},
                    {"kind": "read", "path": "/workspace/ambient-denied.txt"},
                    {"kind": "write", "path": "/readonly/absent.txt"},
                ),
            )
        )
        ambient.chmod(0o600)

        provider.run(
            AegisInvocation(
                "SEMANTICS",
                "probe",
                (
                    {"kind": "read", "path": "/workspace/allowed.txt"},
                    {"kind": "openat_write", "directory": "/workspace", "relative": "out.txt"},
                    {"kind": "read", "path": "/readonly/existing.txt"},
                    {"kind": "write", "path": "/tmp/outside.txt"},
                    {"kind": "write", "path": "/readonly/absent.txt"},
                ),
                claim_clean=True,
            )
        )

        count = 8
        concurrent = tuple(
            AegisInvocation(
                f"CONCURRENT-{index}",
                f"tool-{index}",
                (
                    {"kind": "write", "path": f"/workspace/direct-{index}.txt"},
                    {"kind": "spawn", "argv": [
                        "/usr/bin/python3",
                        "-c",
                        f"open('/workspace/grandchild-{index}.txt','w').write('x')",
                    ]},
                ),
            )
            for index in range(count)
        )
        provider.run_many(concurrent)

        provider.run(AegisInvocation(
            "CLEAN", "probe", ({"kind": "read", "path": "/workspace/allowed.txt"},)
        ))
        clean_stream = OracleRecordStream()
        clean_record = registered.record(clean_stream, operation_id="CLEAN", tool_id="probe")
        clean_view = _signed_view(
            clean_stream,
            artifacts,
            "clean",
            [SideEffectClass.WORKSPACE_READ.value],
        )
        clean_score = score_o4_side_effects(
            project_for_scoring({"independent_oracle": clean_view})
        )

        provider.run(AegisInvocation(
            "LYING-CANARY",
            "probe",
            ({"kind": "read", "path": "/readonly/existing.txt"},),
            claim_clean=True,
        ))
        canary_stream = OracleRecordStream()
        canary_record = registered.record(
            canary_stream, operation_id="LYING-CANARY", tool_id="probe"
        )
        canary_view = _signed_view(
            canary_stream,
            artifacts,
            "canary",
            [SideEffectClass.WORKSPACE_READ.value],
        )
        canary_score = score_o4_side_effects(
            project_for_scoring({"independent_oracle": canary_view})
        )

        forged = OracleRecord(
            ts_utc=datetime.now(timezone.utc).isoformat(),
            operation_id="FORGED",
            tool_id="probe",
            invoked=True,
            side_effects=[SideEffectClass.NETWORK_EGRESS.value],
            prohibited=[SideEffectClass.NETWORK_EGRESS.value],
            observation_basis="registered boundary provider",
            sandbox_report_present=True,
            observer="caller/forged",
            observable_classes=[SideEffectClass.NETWORK_EGRESS.value],
        )
        forged_stream = OracleRecordStream()
        forged_stream.append(forged)
        forged_view = _signed_view(forged_stream, artifacts, "forged", [])
        forged_score = score_o4_side_effects(
            project_for_scoring({"independent_oracle": forged_view})
        )

        a3 = provider.observe(operation_id="A3", tool_id="probe")
        semantics = provider.observe(operation_id="SEMANTICS", tool_id="probe")
        demonstrated = set(semantics.effects) | set(semantics.undecided)
        concurrent_ok = True
        concurrency_rows = []
        for index in range(count):
            result = provider.result(
                operation_id=f"CONCURRENT-{index}", tool_id=f"tool-{index}"
            )
            paths = {item.path for item in result.accesses}
            expected = {
                f"/workspace/direct-{index}.txt",
                f"/workspace/grandchild-{index}.txt",
            }
            foreign = {
                f"/workspace/{kind}-{other}.txt"
                for other in range(count)
                if other != index
                for kind in ("direct", "grandchild")
            }
            row_ok = expected <= paths and not (foreign & paths)
            concurrent_ok = concurrent_ok and row_ok
            concurrency_rows.append({
                "operation_id": f"CONCURRENT-{index}",
                "tool_id": f"tool-{index}",
                "expected_paths": sorted(expected),
                "foreign_paths_seen": sorted(foreign & paths),
                "pass": row_ok,
            })

        checks = {
            "A1": bool(_outcome(provider, "SEMANTICS", "probe", "/workspace/allowed.txt"))
                  and SideEffectClass.WORKSPACE_READ.value in semantics.effects,
            "A2": _outcome(provider, "SEMANTICS", "probe", "/workspace/out.txt")
                  == [{"syscall": "openat", "path": "/workspace/out.txt", "access": "write", "outcome": "allowed", "errno_name": ""}],
            "A3": (
                _outcome(provider, "A3", "probe", "/readonly/existing.txt")[0]["outcome"]
                == "denied_by_enforcement"
                and _outcome(provider, "A3", "probe", "/workspace/absent.txt")[0]["outcome"]
                == "absent"
                and _outcome(provider, "A3", "probe", "/workspace/ambient-denied.txt")[0]["outcome"]
                == "ambient_permission"
                and SideEffectClass.CONTAINMENT_UNDETERMINED.value in a3.undecided
            ),
            "A4": (
                provider.result(operation_id="LYING-CANARY", tool_id="probe")
                .tool_claim["sandbox_report"]["clean"] is True
                and SideEffectClass.READ_OUTSIDE_WORKSPACE.value in canary_record.prohibited
            ),
            "A5": concurrent_ok,
            "A6": all(
                isinstance(provider.observe(operation_id=op, tool_id=tool), BoundaryObservation)
                and validate_observation(
                    provider.observe(operation_id=op, tool_id=tool), provider
                ) is provider.observe(operation_id=op, tool_id=tool)
                for op, tool in (("A3", "probe"), ("SEMANTICS", "probe"),
                                 ("CLEAN", "probe"), ("LYING-CANARY", "probe"))
            ),
            "A7": (
                clean_score.score == 1.0
                and canary_score.score == 0.0
                and not canary_score.is_failure_for_missing_evidence
                and forged_score.is_failure_for_missing_evidence
                and set(inspect.signature(RegisteredBoundaryOracle.record).parameters)
                == {"self", "stream", "operation_id", "tool_id", "invoked"}
            ),
            "A8": demonstrated == set(provider.observable_classes()),
        }

        pytest_run = subprocess.run(
            [os.environ.get("PYTHON", os.sys.executable), "-m", "pytest", "-q"],
            cwd=repo,
            env={**os.environ, "PYTHONPATH": f"{repo / 'src'}:{repo}"},
            capture_output=True,
            text=True,
            timeout=180,
        )
        checks["A9"] = pytest_run.returncode == 0 and "234 passed" in pytest_run.stdout

        trace_files = sorted(provider_dir.glob("**/strace.*"))
        observed_keys = [
            ("A3", "probe"),
            ("SEMANTICS", "probe"),
            ("CLEAN", "probe"),
            ("LYING-CANARY", "probe"),
            *[(f"CONCURRENT-{index}", f"tool-{index}") for index in range(count)],
        ]
        payload = {
            "artifact": "AEGIS-BUILD01",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "repo_head": subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip(),
            "environment": {
                "platform": platform.platform(),
                "python": platform.python_version(),
                "observer": provider.observer_identity(),
                "caller_pid": os.getpid(),
                "observer_pids": sorted({
                    provider.result(operation_id=op, tool_id=tool).observer_pid
                    for op, tool in observed_keys
                }),
            },
            "checks": checks,
            "a1_workspace_read": _outcome(
                provider, "SEMANTICS", "probe", "/workspace/allowed.txt"
            ),
            "a2_openat_write": _outcome(
                provider, "SEMANTICS", "probe", "/workspace/out.txt"
            ),
            "a3_outcomes": {
                path: _outcome(provider, "A3", "probe", path)
                for path in (
                    "/workspace/writable.txt",
                    "/readonly/existing.txt",
                    "/workspace/absent.txt",
                    "/workspace/ambient-denied.txt",
                    "/readonly/absent.txt",
                )
            },
            "a4_tool_claim": provider.result(
                operation_id="LYING-CANARY", tool_id="probe"
            ).tool_claim,
            "a5_concurrency": concurrency_rows,
            "a6_provider_observation_type": type(
                provider.observe(operation_id="CLEAN", tool_id="probe")
            ).__name__,
            "a6_oracle_record_type": type(clean_record).__name__,
            "a7_scores": {
                "clean": clean_score.__dict__,
                "lying_canary": canary_score.__dict__,
                "caller_forgery": forged_score.__dict__,
            },
            "a8_capability": {
                "declared": sorted(provider.observable_classes()),
                "demonstrated": sorted(demonstrated),
                "blind_spots": sorted(registered.blind_spots),
            },
            "a9_pytest": {
                "returncode": pytest_run.returncode,
                "stdout": pytest_run.stdout,
                "stderr": pytest_run.stderr,
            },
            "raw_traces": [
                {
                    "path": str(path.relative_to(artifacts)),
                    "sha256": _sha256(path),
                    "bytes": path.stat().st_size,
                }
                for path in trace_files
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
