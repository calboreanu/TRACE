"""Process boundary for the Linux AEGIS provider.

Only invocation intent crosses into this process. bwrap execution, provider-owned
strace files, classification, and the wire observation are all produced here.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

from .provider import AegisInvocation, LinuxBwrapObservationProvider


def _actions(encoded: str):
    padding = "=" * (-len(encoded) % 4)
    value = json.loads(base64.urlsafe_b64decode(encoded + padding))
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("actions must decode to a list of objects")
    return tuple(value)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--readonly-root", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--tool-id", required=True)
    parser.add_argument("--actions", required=True)
    parser.add_argument("--execution-timeout-seconds", type=float, required=True)
    parser.add_argument("--claim-clean", action="store_true")
    args = parser.parse_args()

    provider = LinuxBwrapObservationProvider(
        workspace=args.workspace,
        readonly_root=args.readonly_root,
        evidence_dir=args.evidence_dir,
        execution_timeout_seconds=args.execution_timeout_seconds,
    )
    invocation = AegisInvocation(
        operation_id=args.operation_id,
        tool_id=args.tool_id,
        actions=_actions(args.actions),
        claim_clean=args.claim_clean,
    )
    result = provider._run_local(invocation)
    observation = provider.observe(
        operation_id=args.operation_id, tool_id=args.tool_id
    )
    print(
        json.dumps(
            {
                "operation_id": observation.operation_id,
                "tool_id": observation.tool_id,
                "observer": observation.observer,
                "observable_classes": sorted(provider.observable_classes()),
                "observation": {
                    "effects": observation.effects,
                    "undecided": observation.undecided,
                    "denied": observation.denied,
                    "denial_reason": observation.denial_reason,
                },
                "returncode": result.returncode,
                "tool_claim": result.tool_claim,
                "accesses": [access.__dict__ for access in result.accesses],
                "trace_files": [str(path) for path in result.trace_files],
                "observer_pid": result.observer_pid,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
