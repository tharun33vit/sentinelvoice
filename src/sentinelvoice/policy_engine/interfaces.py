"""Contracts for Module 5: Deterministic Policy Engine."""

from typing import Protocol

from sentinelvoice.domain.models import NormalizedConversationEvent, PolicyFinding


class DeterministicPolicyEngineProtocol(Protocol):
    """Pure, side-effect-free evaluator executing versioned deterministic rules."""

    @property
    def policy_version(self) -> str:
        """Semantic version of the deterministic ruleset."""
        ...

    def evaluate(self, event: NormalizedConversationEvent) -> tuple[PolicyFinding, ...]:
        """Evaluate canonicalized turns deterministically under policy_version."""
        ...
