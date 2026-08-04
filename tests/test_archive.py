from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from trace_runtime.archive import safe_extract_tar


def _archive_with(member: tarfile.TarInfo, payload: bytes = b"") -> tarfile.TarFile:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    buffer.seek(0)
    return tarfile.open(fileobj=buffer, mode="r:")


def test_safe_extract_tar_extracts_regular_file(tmp_path: Path) -> None:
    with _archive_with(tarfile.TarInfo("nested/value.txt"), b"verified") as archive:
        safe_extract_tar(archive, tmp_path)

    assert (tmp_path / "nested" / "value.txt").read_bytes() == b"verified"


@pytest.mark.parametrize("name", ["../escape.txt", "/absolute.txt"])
def test_safe_extract_tar_rejects_path_escape(tmp_path: Path, name: str) -> None:
    with _archive_with(tarfile.TarInfo(name), b"blocked") as archive:
        with pytest.raises(ValueError, match="escapes destination"):
            safe_extract_tar(archive, tmp_path)


def test_safe_extract_tar_rejects_links(tmp_path: Path) -> None:
    member = tarfile.TarInfo("link")
    member.type = tarfile.SYMTYPE
    member.linkname = "../outside"
    with _archive_with(member) as archive:
        with pytest.raises(ValueError, match="links are not permitted"):
            safe_extract_tar(archive, tmp_path)
