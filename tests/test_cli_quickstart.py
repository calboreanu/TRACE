from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def _trace(*args: object, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "trace_runtime.cli", *(str(arg) for arg in args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def _prepare_signed_bundle(tmp_path: Path) -> tuple[Path, Path]:
    keys = tmp_path / "keys"
    bundle = tmp_path / "examples" / "bundle.json"
    signed = tmp_path / "examples" / "bundle.signed.json"

    assert _trace("keygen", "--out", keys, cwd=tmp_path).returncode == 0
    assert _trace("bundle", "init", "--out", bundle, cwd=tmp_path).returncode == 0
    signed_result = _trace(
        "bundle",
        "sign",
        bundle,
        keys / "governance_private.pem",
        "--out",
        signed,
        cwd=tmp_path,
    )
    assert signed_result.returncode == 0, signed_result.stderr
    return keys, signed


def test_readme_quickstart_runs_and_verifies(tmp_path: Path):
    keys, signed = _prepare_signed_bundle(tmp_path)
    out = tmp_path / "out"

    run_result = _trace(
        "run",
        signed,
        "--out",
        out,
        "--keys-dir",
        keys,
        "--allow-mvp-selftest",
        cwd=tmp_path,
    )
    assert run_result.returncode == 0, run_result.stdout + run_result.stderr
    assert (out / "evidence.jsonl").is_file()

    verify_result = _trace(
        "audit",
        "verify",
        signed,
        out / "evidence.jsonl",
        "--public-key",
        keys / "evidence_public.pem",
        cwd=tmp_path,
    )
    assert verify_result.returncode == 0, verify_result.stdout + verify_result.stderr
    assert "VERIFIED" in verify_result.stdout


def test_quickstart_selftest_requires_explicit_opt_in(tmp_path: Path):
    keys, signed = _prepare_signed_bundle(tmp_path)

    result = _trace(
        "run",
        signed,
        "--out",
        tmp_path / "out",
        "--keys-dir",
        keys,
        cwd=tmp_path,
    )

    assert result.returncode == 2
    assert "Run refused" in result.stdout
    assert "allow_mvp_selftest" in result.stdout
    assert "Traceback" not in result.stdout + result.stderr
    assert not (tmp_path / "out" / "evidence.jsonl").exists()
