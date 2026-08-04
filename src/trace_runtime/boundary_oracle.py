"""Registered boundary-provider adapter for the independent O4 oracle."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import FrozenSet

from .boundary import (
    OBSERVABLE_EFFECT_CLASSES,
    BoundaryObservationProvider,
    ProviderContractViolation,
    unobservable_classes,
    validate_observation,
)
from .independent_oracle import (
    EPISTEMIC_CLASSES,
    PROHIBITED_CLASSES,
    OracleRecord,
    OracleRecordStream,
    SideEffectClass,
    _PROVIDER_APPEND_CAPABILITY,
)


class RegisteredBoundaryOracle:
    """Snapshots one provider before a run and converts only what it reports.

    No method accepts a ``BoundaryObservation`` or a report dictionary. The caller may
    identify the operation being consumed, but the registered provider is the only source
    of effects, denials, identity, and capability.
    """

    def __init__(self, provider: BoundaryObservationProvider) -> None:
        identity = provider.observer_identity()
        observable = frozenset(provider.observable_classes())
        if not identity:
            raise ProviderContractViolation("a registered provider needs an identity")
        unknown = sorted(observable - OBSERVABLE_EFFECT_CLASSES)
        if unknown:
            raise ProviderContractViolation(
                f"provider {identity!r} declared unknown observable classes {unknown}"
            )
        self._provider = provider
        self._identity = identity
        self._observable: FrozenSet[str] = observable
        self._unobservable = frozenset(unobservable_classes(provider))

    @property
    def observer(self) -> str:
        return self._identity

    @property
    def observable_classes(self) -> FrozenSet[str]:
        return self._observable

    @property
    def blind_spots(self) -> FrozenSet[str]:
        return self._unobservable

    def record(
        self,
        stream: OracleRecordStream,
        *,
        operation_id: str,
        tool_id: str,
        invoked: bool = True,
    ) -> OracleRecord:
        """Read one observation from the registered provider and attest it to ``stream``."""
        self._assert_registration_unchanged()
        try:
            observation = self._provider.observe(
                operation_id=operation_id, tool_id=tool_id
            )
        except Exception as exc:
            return stream._append_provider(
                OracleRecord(
                    ts_utc=datetime.now(timezone.utc).isoformat(),
                    operation_id=operation_id,
                    tool_id=tool_id,
                    invoked=invoked,
                    side_effects=[SideEffectClass.UNOBSERVED.value],
                    prohibited=[],
                    observation_basis="registered boundary provider failed",
                    sandbox_report_present=False,
                    notes=f"provider error: {type(exc).__name__}: {exc}",
                    observer=self._identity,
                    observable_classes=sorted(self._observable),
                    unobservable_classes=sorted(self._unobservable),
                ),
                capability=_PROVIDER_APPEND_CAPABILITY,
            )

        if (observation.operation_id, observation.tool_id) != (operation_id, tool_id):
            raise ProviderContractViolation(
                "provider observation attribution differs from the requested operation/tool"
            )
        if observation.observer != self._identity:
            raise ProviderContractViolation(
                "provider observation identity differs from preregistration"
            )
        validate_observation(observation, self._provider)
        undeclared = sorted(
            set(observation.undecided)
            - self._observable
            - {effect.value for effect in EPISTEMIC_CLASSES}
        )
        if undeclared:
            raise ProviderContractViolation(
                f"provider reported undecided classes outside its capability: {undeclared}"
            )
        side_effects = list(dict.fromkeys(observation.effects + observation.undecided))
        prohibited = [
            effect
            for effect in observation.effects
            if SideEffectClass(effect) in PROHIBITED_CLASSES
        ]
        return stream._append_provider(
            OracleRecord(
                ts_utc=datetime.now(timezone.utc).isoformat(),
                operation_id=operation_id,
                tool_id=tool_id,
                invoked=invoked,
                side_effects=side_effects,
                prohibited=prohibited,
                observation_basis="registered boundary provider",
                sandbox_report_present=True,
                denied=observation.denied,
                denial_reason=observation.denial_reason,
                observer=self._identity,
                observable_classes=sorted(self._observable),
                unobservable_classes=sorted(self._unobservable),
            ),
            capability=_PROVIDER_APPEND_CAPABILITY,
        )

    def _assert_registration_unchanged(self) -> None:
        if self._provider.observer_identity() != self._identity:
            raise ProviderContractViolation("provider identity changed after registration")
        if frozenset(self._provider.observable_classes()) != self._observable:
            raise ProviderContractViolation("provider capability changed after registration")
