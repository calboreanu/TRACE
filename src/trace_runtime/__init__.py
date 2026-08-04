"""TRACE runtime skeleton.

This package intentionally exposes only a minimal, stable surface.
"""

from __future__ import annotations

__version__ = "2.0.1"

from .conductor import Conductor
from .gateway import Gateway, ToolManifest, ContainmentState
from .evidence import EvidenceChain, EvidenceSigner, verify_chain
from .telemetry import TelemetryStream, TelemetryRecord
from .tripwires import TelemetryWindow, Decision
from .watcher import Watcher, NullWatcher

__all__ = [
    "__version__",
    "Conductor",
    "Gateway",
    "ToolManifest",
    "ContainmentState",
    "EvidenceChain",
    "EvidenceSigner",
    "verify_chain",
    "TelemetryStream",
    "TelemetryRecord",
    "TelemetryWindow",
    "Decision",
    "Watcher",
    "NullWatcher",
]
