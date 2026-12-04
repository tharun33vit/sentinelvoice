"""Contracts for Module 8: Risk Classification Engine."""

from typing import Protocol

from sentinelvoice.domain.models import (
    InvariantResult,
    PolicyFinding,
    RiskVerdict,
    SemanticSignal,
)


class RiskClassifierProtocol(Protocol):
    """Aggregates deterministic findings, invariants, and optional semantic signals."""

    def classify(
        self,
        *,
        policy_version: str,
        policy_findings: tuple[PolicyFinding, ...],
        invariant_results: tuple[InvariantResult, ...],
        semantic_signal: SemanticSignal,
    ) -> RiskVerdict:
        """Compute deterministic RiskVerdict; semantic signals never suppress violations."""
        ...
