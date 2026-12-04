"""Contracts for Module 5: Deterministic Policy Engine."""

from typing import Protocol

from sentinelvoice.domain.models import NormalizedConversationEvent, PolicyFinding
from sentinelvoice.policy_engine.models import (
    AgentAction,
    PolicyDecision,
    PolicyEvaluationContext,
)


class DeterministicPolicyEngineProtocol(Protocol):
    """Pure, side-effect-free evaluator executing versioned deterministic rules."""

    @property
    def policy_version(self) -> str:
        """Semantic version of the deterministic ruleset."""
        ...

    def evaluate(self, event: NormalizedConversationEvent) -> tuple[PolicyFinding, ...]:
        """Evaluate canonicalized turns deterministically under policy_version."""
        ...


class DeterministicSafetyPolicyEvaluatorProtocol(Protocol):
    """Typed integration boundary for evaluating agent actions under policy context."""

    @property
    def policy_set_version(self) -> str:
        """Semantic version of the active policy registry."""
        ...

    @property
    def policy_set_digest(self) -> str:
        """Deterministic SHA-256 digest of the active policy set."""
        ...

    def evaluate_action(
        self,
        action: AgentAction,
        context: PolicyEvaluationContext,
    ) -> PolicyDecision:
        """Evaluate an agent action deterministically and return an explained decision."""
        ...
