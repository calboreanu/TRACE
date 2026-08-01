"""Linux AEGIS boundary provider.

This package intentionally lives outside ``trace_runtime``. TRACE consumes the
frozen boundary protocol; the process that owns bwrap and strace implements it.
"""

from .provider import (
    AegisInvocation,
    AegisInvocationResult,
    LinuxBwrapObservationProvider,
    ObservedAccess,
)
from .gateway_adapter import AegisGatewayToolAdapter, ObservedChildExecutionError

__all__ = [
    "AegisInvocation",
    "AegisInvocationResult",
    "LinuxBwrapObservationProvider",
    "ObservedAccess",
    "AegisGatewayToolAdapter",
    "ObservedChildExecutionError",
]
