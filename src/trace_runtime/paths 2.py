"""Repository-relative discovery of the evaluation inputs task6 reads.

WHY THIS EXISTS (T6-AUDIT01 M8)
===============================

Every task6 tool and two source modules hardcoded an absolute path into the builder's
sandbox mount, ``/sessions/<session>/mnt/...``. Those paths exist only inside the container
the harness was built in. On the operator's own machine the same files live under
``~/Desktop/...``, so the exact reproduction commands in the audit brief failed with
``FileNotFoundError`` -- and nine MLT-conformance tests plus the
recalibrated-threshold pinning test *skipped* rather than failed, so the suite still
reported green.

That is worse than a broken path. A skipped conformance test reads as a pass in the
summary line: the builder reported "162 passed" from inside the sandbox while the auditor
got "152 passed, 10 skipped" on the real host. A signed protocol cannot carry reproduction
commands that only work on the machine that wrote them.

HOW IT RESOLVES
===============

In order, first hit wins:

1. an explicit environment variable (``TRACE_EVAL_DIR``, ``MLT_SRC_DIR``) -- the operator
   override, and what CI should set;
2. a walk upward from this file looking for the known sibling layout, which covers every
   checkout where ``Repos/TRACE`` and ``Repos/lattice-ws01`` share a parent;
3. a small set of conventional locations.

**Nothing is silently defaulted.** ``require_eval_dir`` raises with the search path listed
when the inputs are absent, so a missing input is a loud failure rather than a skip.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

#: Set to override discovery. Documented in the runbook so a host can be explicit.
EVAL_DIR_ENV = "TRACE_EVAL_DIR"
MLT_SRC_ENV = "MLT_SRC_DIR"

#: A directory is the evaluation root when it contains these.
_EVAL_MARKERS = ("R1_revision_inputs_20260730", "DEPOSIT_20260603_1044Z")
_MLT_MARKER = Path("mlt") / "envelope"


class ExplicitPathInvalid(FileNotFoundError):
    """An operator set the override to a directory that is not the evaluation root.

    Separate from "not found" because the remedies differ, and because falling back to
    discovery here would be the silent-default this module exists to prevent: an operator
    who points the harness at the wrong directory must be told, not quietly redirected to
    a different one that happens to look right.
    """


def _candidate_eval_dirs() -> List[Path]:
    """Discovery candidates. Only consulted when no override is set."""
    here = Path(__file__).resolve()
    out: List[Path] = []
    # Walk up from src/trace_runtime/, checking each ancestor for the sibling layout.
    for parent in here.parents:
        out.append(parent / "lattice-ws01" / "TRACE Evaluation")
        out.append(parent / "Repos" / "lattice-ws01" / "TRACE Evaluation")
        out.append(parent / "TRACE Evaluation")
    home = Path.home()
    out.append(home / "Desktop" / "Repos" / "lattice-ws01" / "TRACE Evaluation")
    return out


def _has_markers(d: Path) -> bool:
    try:
        return all((d / m).exists() for m in _EVAL_MARKERS)
    except OSError:  # pragma: no cover - unreadable candidate
        return False


def find_eval_dir() -> Optional[Path]:
    """The TRACE Evaluation directory, or None.

    An explicit ``TRACE_EVAL_DIR`` is **authoritative**: if it is set and does not contain
    the markers, this raises rather than searching elsewhere.
    """
    env = os.environ.get(EVAL_DIR_ENV)
    if env:
        d = Path(env).expanduser()
        if _has_markers(d):
            return d.resolve()
        raise ExplicitPathInvalid(
            f"{EVAL_DIR_ENV}={env!r} is not a TRACE Evaluation directory "
            f"(missing: {', '.join(m for m in _EVAL_MARKERS if not (d / m).exists())}). "
            "Point it at the directory containing them, or unset it to use discovery. "
            "Not falling back to discovery: an explicit override is honoured or refused."
        )
    for c in _candidate_eval_dirs():
        if _has_markers(c):
            return c.resolve()
    return None


def require_eval_dir() -> Path:
    """The TRACE Evaluation directory, or raise with the search path.

    Raises rather than returning a placeholder: a tool that cannot find its inputs must
    stop, not proceed on defaults and report a number.
    """
    found = find_eval_dir()
    if found is not None:
        return found
    searched = "\n  ".join(str(c) for c in _candidate_eval_dirs())
    raise FileNotFoundError(
        "Could not locate the TRACE Evaluation directory. Set "
        f"{EVAL_DIR_ENV}=/path/to/'TRACE Evaluation', or place the checkout beside "
        f"lattice-ws01.\nMarkers required: {', '.join(_EVAL_MARKERS)}\nSearched:\n  {searched}"
    )


def find_mlt_src() -> Optional[Path]:
    """The MLT-Governance-Stack ``src`` directory, or None.

    Optional by design: MLT-conformance tests skip when the stack is genuinely absent. The
    M8 defect was skipping because the path was *wrong*, not because MLT was missing.
    """
    env = os.environ.get(MLT_SRC_ENV)
    if env:
        # Authoritative, same rule as TRACE_EVAL_DIR.
        d = Path(env).expanduser()
        if (d / _MLT_MARKER).exists():
            return d.resolve()
        raise ExplicitPathInvalid(
            f"{MLT_SRC_ENV}={env!r} does not contain {_MLT_MARKER}. Point it at "
            "MLT-Governance-Stack/src, or unset it to use discovery."
        )
    cands: List[Path] = []
    here = Path(__file__).resolve()
    for parent in here.parents:
        cands.append(parent / "MLT-Governance-Stack" / "src")
        cands.append(parent / "Repos" / "MLT-Governance-Stack" / "src")
    cands.append(Path.home() / "Desktop" / "MLT-Governance-Stack" / "src")
    cands.append(Path.home() / "Desktop" / "Repos" / "MLT-Governance-Stack" / "src")
    for c in cands:
        try:
            if (c / _MLT_MARKER).exists():
                return c.resolve()
        except OSError:  # pragma: no cover
            continue
    return None


def g9_config_path() -> Path:
    """The deposited G9 tripwire configuration."""
    return (
        require_eval_dir()
        / "R1_revision_inputs_20260730/task1_e3_per_case/tripwire_configuration_g9.json"
    )


def v2_protocol_dir() -> Path:
    """Where task6's v2 protocol artifacts live."""
    return require_eval_dir() / "R1_revision_inputs_20260730/task6_v2_protocol"


def deposit_dir() -> Path:
    """The immutable June deposit. Read-only for every task6 consumer."""
    return require_eval_dir() / "DEPOSIT_20260603_1044Z"
