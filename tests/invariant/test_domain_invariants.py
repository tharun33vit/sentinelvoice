"""Invariant tests verifying Phase 0 domain contract guarantees."""

import pytest
from pydantic import ValidationError

from sentinelvoice.domain.models import (
    RiskVerdict,
    RiskVerdictLevel,
    SemanticStatus,
    Severity,
    ViolationEvidence,
)


@pytest.mark.invariant
def test_non_pass_verdict_requires_evidence() -> None:
    """INV-06: Non-pass verdicts without ViolationEvidence must be rejected."""
    with pytest.raises(ValidationError, match="ViolationEvidence"):
        RiskVerdict(
            level=RiskVerdictLevel.FAIL,
            policy_version="v1.0.0",
            semantic_status=SemanticStatus.DISABLED,
            evidences=(),
        )


@pytest.mark.invariant
def test_fail_closed_verdict_accepts_failure_evidence() -> None:
    """INV-07 + INV-06: INDETERMINATE_FAIL_CLOSED requires explicit failure evidence."""
    verdict = RiskVerdict(
        level=RiskVerdictLevel.INDETERMINATE_FAIL_CLOSED,
        policy_version="v1.0.0",
        semantic_status=SemanticStatus.DEGRADED,
        evidences=(
            ViolationEvidence(
                source_engine="processing",
                code="CRITICAL_ENGINE_FAULT",
                severity=Severity.CRITICAL,
                turn_index=None,
                summary="Deterministic rule evaluator raised unexpected runtime error.",
            ),
        ),
    )
    assert verdict.level == RiskVerdictLevel.INDETERMINATE_FAIL_CLOSED
    assert len(verdict.evidences) == 1
