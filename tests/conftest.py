import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# Allow tests to import the package without requiring an editable install.
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


@pytest.fixture(scope="session")
def functional_aegis_backend() -> None:
    """Skip AEGIS integration only when its independent capability probe fails.

    Binary presence is insufficient: bwrap may be installed while user namespaces are
    disabled, and strace may be installed while ptrace is blocked. The probe exercises
    both mechanisms independently of the provider implementation, so a provider defect
    still reaches the tests as a failure on an adequate host.
    """
    if platform.system() != "Linux":
        pytest.skip(f"AEGIS backend unavailable: requires Linux, found {platform.system()}")

    missing = [tool for tool in ("bwrap", "strace") if shutil.which(tool) is None]
    if missing:
        pytest.skip("AEGIS backend unavailable: missing " + ", ".join(missing))

    completed = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "aegis_env_check.py"), str(ROOT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if completed.returncode == 0:
        return

    output = "\n".join(
        part.strip()
        for part in (completed.stdout, completed.stderr)
        if part.strip()
    )
    if completed.returncode == 1 and "NOT ADEQUATE. Failing:" in output:
        detail = output.rsplit("NOT ADEQUATE. Failing:", 1)[-1].splitlines()[0].strip()
        pytest.skip(f"AEGIS backend unavailable: {detail}")

    pytest.fail(
        "AEGIS readiness probe failed unexpectedly rather than reporting an unavailable "
        f"capability (exit {completed.returncode}): {output or 'no output'}"
    )
