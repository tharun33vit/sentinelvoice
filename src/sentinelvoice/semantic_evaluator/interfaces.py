"""Contracts for Module 6: Semantic Safety Evaluator."""

from typing import Protocol

from sentinelvoice.domain.models import NormalizedConversationEvent, SemanticSignal


class SemanticSafetyEvaluatorProtocol(Protocol):
    """Timeout-bounded, non-authoritative evaluator for nuanced semantic risk."""

    async def evaluate(self, event: NormalizedConversationEvent) -> SemanticSignal:
        """Return advisory SemanticSignal; timeouts/failures degrade gracefully."""
        ...
