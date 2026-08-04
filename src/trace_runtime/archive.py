"""Safe extraction helpers for repository-generated tar archives."""

from __future__ import annotations

import sys
import tarfile
from pathlib import Path


def safe_extract_tar(archive: tarfile.TarFile, destination: Path) -> None:
    """Extract regular archive content without allowing path traversal or links.

    TRACE's verification tools build these archives with ``git archive``.  The
    explicit validation remains necessary on Python 3.10 and 3.11, which do not
    provide the standard-library ``data`` extraction filter.
    """

    root = destination.resolve()
    members = archive.getmembers()
    for member in members:
        target = (root / member.name).resolve()
        if target != root and root not in target.parents:
            raise ValueError(f"archive member escapes destination: {member.name!r}")
        if member.issym() or member.islnk():
            raise ValueError(f"archive links are not permitted: {member.name!r}")
        if member.isdev() or member.isfifo():
            raise ValueError(f"archive special files are not permitted: {member.name!r}")

    if sys.version_info >= (3, 12):
        archive.extractall(root, members=members, filter="data")
    else:  # pragma: no cover - exercised by the Python 3.10 CI job
        # Members have been constrained to descendants and links/devices rejected.
        archive.extractall(root, members=members)  # nosec B202
