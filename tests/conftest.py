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
    """Skip AEGIS integration only when a named host prerequisite is absent.

    Binary presence is insufficient. The probe constructs and executes the checked-out
    provider's real strace+bwrap command, including its old-bwrap seccomp fallback. Exit
    1 is reserved for missing prerequisites and produces a named skip; an attempted
    mechanism failure exits 2 and fails collection instead of laundering a provider
    regression into an unavailable-capability skip.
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
