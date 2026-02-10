from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass(frozen=True)
class ContainmentPolicyDecision:
    enabled_tools: Optional[Set[str]]
    hitl_required: bool


def default_containment_policy(
    level: int,
    *,
    authorized_tools: Set[str],
    constraints: Dict[str, Any],
) -> ContainmentPolicyDecision:
    """A minimal containment policy mapping levels -> runtime restrictions.

    This is intentionally simple, but it makes containment *real*:
    - L0-L1: normal
    - L2: only essential tools (if provided)
    - L3: HITL required (no tool execution)
    - L4-L5: emergency halt semantics (implemented by Conductor)
    """
    if level <= 1:
        return ContainmentPolicyDecision(enabled_tools=None, hitl_required=False)

    if level == 2:
        essential = constraints.get("essential_tools")
        if isinstance(essential, list) and essential:
            return ContainmentPolicyDecision(enabled_tools=set(map(str, essential)), hitl_required=False)
        # If not specified, fall back to a conservative subset: first tool only.
        one = next(iter(authorized_tools), None)
        return ContainmentPolicyDecision(enabled_tools=set([one]) if one else set(), hitl_required=False)

    if level == 3:
        return ContainmentPolicyDecision(enabled_tools=None, hitl_required=True)

    # L4-L5 handled by Conductor as safe-state transitions.
    return ContainmentPolicyDecision(enabled_tools=set(), hitl_required=True)
