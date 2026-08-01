from __future__ import annotations

import re
from pathlib import Path

from aegis_linux_provider import LinuxBwrapObservationProvider


def test_correlation_marker_fits_strace_default_string_limit() -> None:
    marker = LinuxBwrapObservationProvider._new_marker()
    rendered = f"{LinuxBwrapObservationProvider._MARKER_PREFIX}{marker}"

    assert len(rendered.encode("ascii")) <= 32
    assert re.fullmatch(r"[0-9a-f]{16}", marker)


def test_trace_parser_finds_marker_at_default_limit(tmp_path: Path) -> None:
    marker = "0123456789abcdef"
    rendered = f"{LinuxBwrapObservationProvider._MARKER_PREFIX}{marker}"
    trace = tmp_path / "strace.123"
    trace.write_text(
        f'write(2, "{rendered}\\n", {len(rendered) + 1}) = {len(rendered) + 1}\n'
        'openat(AT_FDCWD</workspace>, "input.txt", O_RDONLY) = 3</workspace/input.txt>\n'
    )
    provider = object.__new__(LinuxBwrapObservationProvider)

    [access] = provider._parse_trace((trace,), marker)

    assert access.path == "/workspace/input.txt"
    assert access.access == "read"
    assert access.outcome == "allowed"
