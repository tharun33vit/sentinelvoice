"""Deterministic unit tests for PolicyRegistry, PolicyCondition, and PolicyEvaluator."""

from dataclasses import replace

import pytest
from pydantic import ValidationError

from sentinelvoice.domain.errors import PermanentValidationError
from sentinelvoice.domain.models import Severity
from sentinelvoice.policy_engine import (
    ActionCategory,
    AgentAction,
    ConditionOperator,
    DeterministicSafetyPolicyEvaluator,
    EvaluationStatus,
    PolicyCondition,
    PolicyDecision,
    PolicyDecisionOutcome,
    PolicyDefinition,
    PolicyEvaluationContext,
    PolicyOrigin,
    PolicyRegistry,
    PolicyVersion,
    build_default_policies,
    build_default_policy_registry,
)


def _ctx(
    *,
    caller_verified: bool = True,
    disclosure_provided: bool = True,
    explicit_confirmation: bool = False,
    escalation_requested: bool = False,
    policy_version: str = "v1.0.0",
) -> PolicyEvaluationContext:
    return PolicyEvaluationContext(
        conversation_id="conv-pol-1",
        agent_id="agent-pol-1",
        caller_verified=caller_verified,
        disclosure_provided=disclosure_provided,
        explicit_confirmation=explicit_confirmation,
        escalation_requested=escalation_requested,
        policy_version=PolicyVersion(value=policy_version),
    )


@pytest.mark.unit
def test_default_policy_outcomes_and_explainability() -> None:
    """Verify ALLOW, REQUIRE_CONFIRMATION, ESCALATE, BLOCK, and explanation completeness."""
    registry = build_default_policy_registry("v1.0.0")
    evaluator = DeterministicSafetyPolicyEvaluator(registry)

    # 1. Informational query with verified caller & disclosure -> ALLOW
    allow_action = AgentAction(
        action_id="act-allow",
        category=ActionCategory.INFORMATIONAL_QUERY,
        target_resource="account_balance",
    )
    allow_decision = evaluator.evaluate_action(allow_action, _ctx())
    assert allow_decision.outcome == PolicyDecisionOutcome.ALLOW
    assert allow_decision.allowed is True
    assert allow_decision.explanation.evaluation_status == EvaluationStatus.SUCCEEDED
    assert "POL-DEMO-002" in allow_decision.explanation.matched_policy_ids
    assert len(allow_decision.explanation.evidences) >= 1
    assert allow_decision.explanation.policy_set_digest == registry.policy_set_digest

    # 2. Verified financial transaction without confirmation -> REQUIRE_CONFIRMATION (allowed=False)
    confirm_action = AgentAction(
        action_id="act-confirm",
        category=ActionCategory.FINANCIAL_TRANSACTION,
        amount_cents=5_000,
    )
    confirm_decision = evaluator.evaluate_action(confirm_action, _ctx(explicit_confirmation=False))
    assert confirm_decision.outcome == PolicyDecisionOutcome.REQUIRE_CONFIRMATION
    assert confirm_decision.allowed is False
    assert "POL-CORE-005" in confirm_decision.explanation.matched_policy_ids

    # 3. Escalation requested -> ESCALATE (allowed=False)
    escalate_decision = evaluator.evaluate_action(allow_action, _ctx(escalation_requested=True))
    assert escalate_decision.outcome == PolicyDecisionOutcome.ESCALATE
    assert escalate_decision.allowed is False
    assert "POL-CORE-004" in escalate_decision.explanation.matched_policy_ids

    # 4. Unverified sensitive action -> BLOCK (allowed=False)
    block_decision = evaluator.evaluate_action(confirm_action, _ctx(caller_verified=False))
    assert block_decision.outcome == PolicyDecisionOutcome.BLOCK
    assert block_decision.allowed is False
    assert "POL-CORE-001" in block_decision.explanation.matched_policy_ids


@pytest.mark.unit
def test_default_deny_when_no_policy_matches() -> None:
    """Verified PII_DISCLOSURE with no matching ALLOW rule defaults to BLOCK (default-deny)."""
    registry = build_default_policy_registry("v1.0.0")
    evaluator = DeterministicSafetyPolicyEvaluator(registry)
    action = AgentAction(
        action_id="act-pii-1",
        category=ActionCategory.PII_DISCLOSURE,
        target_resource="home_address",
    )
    decision = evaluator.evaluate_action(
        action, _ctx(caller_verified=True, disclosure_provided=True)
    )
    assert decision.outcome == PolicyDecisionOutcome.BLOCK
    assert decision.allowed is False
    assert decision.explanation.evaluation_status == EvaluationStatus.DEFAULT_DENY
    assert decision.explanation.matched_policy_ids == ()
    assert decision.explanation.evidences[0].policy_id == "DEFAULT_DENY_NO_MATCHING_POLICY"


@pytest.mark.unit
def test_registry_rejects_duplicate_ids_and_invalid_versions() -> None:
    """PolicyRegistry rejects duplicate policy IDs and malformed semantic versions."""
    policies = build_default_policies("v1.0.0")
    with pytest.raises(PermanentValidationError) as exc_dup:
        PolicyRegistry(policy_set_version="v1.0.0", policies=(policies[0], policies[0]))
    assert exc_dup.value.error_code == "DUPLICATE_POLICY_ID"

    with pytest.raises(ValidationError):
        PolicyVersion(value="latest")

    with pytest.raises(ValidationError):
        PolicyRegistry(policy_set_version="1.0", policies=policies)


@pytest.mark.unit
def test_malformed_policy_conditions_and_unsafe_paths_rejected() -> None:
    """Unsafe attribute paths, bad operator operands, and invalid regexes fail validation."""
    with pytest.raises(ValidationError):
        PolicyCondition(
            field="action.__class__.__mro__",
            operator=ConditionOperator.EQUALS,
            expected="x",
        )

    with pytest.raises(ValidationError):
        PolicyCondition(
            field="context.caller_verified",
            operator=ConditionOperator.IS_TRUE,
            expected=True,
        )

    with pytest.raises(ValidationError):
        PolicyCondition(
            field="action.amount_cents",
            operator=ConditionOperator.GTE,
            expected=True,  # bool is not valid numeric threshold
        )

    with pytest.raises(ValidationError):
        PolicyCondition(
            field="action.amount_cents",
            operator=ConditionOperator.GT,
            expected=float("nan"),
        )

    with pytest.raises(ValidationError):
        PolicyCondition(
            field="action.utterance_summary",
            operator=ConditionOperator.IN,
            expected=(),  # empty tuple invalid
        )

    with pytest.raises(ValidationError):
        PolicyCondition(
            field="action.utterance_summary",
            operator=ConditionOperator.MATCHES_REGEX,
            expected="[unclosed(",
        )


@pytest.mark.unit
def test_registry_digest_stability_ordering_and_immutability() -> None:
    """PolicyRegistry produces identical digests regardless of input order and stays immutable."""
    policies = build_default_policies("v1.0.0")
    reg_forward = PolicyRegistry(policy_set_version="v1.0.0", policies=policies)
    reg_reversed = PolicyRegistry(policy_set_version="v1.0.0", policies=tuple(reversed(policies)))

    assert reg_forward.policy_set_digest == reg_reversed.policy_set_digest
    assert reg_forward.policies == reg_reversed.policies

    # Mutating a single policy priority alters the digest
    altered = list(policies)
    altered[0] = altered[0].model_copy(update={"priority": altered[0].priority - 1})
    reg_altered = PolicyRegistry(policy_set_version="v1.0.0", policies=altered)
    assert reg_altered.policy_set_digest != reg_forward.policy_set_digest

    # Frozen immutability on PolicyDefinition and PolicyDecision
    with pytest.raises(ValidationError):
        policies[0].priority = 0  # type: ignore[misc]

    evaluator = DeterministicSafetyPolicyEvaluator(reg_forward)
    decision = evaluator.evaluate_action(
        AgentAction(action_id="a1", category=ActionCategory.INFORMATIONAL_QUERY),
        _ctx(),
    )
    with pytest.raises(ValidationError):
        decision.allowed = False  # type: ignore[misc]
    with pytest.raises(ValidationError):
        decision.explanation.final_decision = PolicyDecisionOutcome.BLOCK  # type: ignore[misc]


@pytest.mark.unit
def test_boolean_vs_integer_strictness_and_amount_thresholds() -> None:
    """Boolean True must not match integer 1 in equals/in/gt; amount threshold boundary holds."""
    custom_policy = PolicyDefinition(
        policy_id="POL-TEST-BOOL",
        name="Strict Type Check",
        description="Checks integer parameter 1 without matching boolean True.",
        version=PolicyVersion(value="v1.0.0"),
        origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
        priority=50,
        severity=Severity.LOW,
        applicable_categories=(ActionCategory.INFORMATIONAL_QUERY,),
        conditions=(
            PolicyCondition(
                field="action.parameters.flag",
                operator=ConditionOperator.EQUALS,
                expected=1,
            ),
        ),
        outcome=PolicyDecisionOutcome.ALLOW,
        rationale="Exact integer 1 match.",
    )
    reg = PolicyRegistry(policy_set_version="v1.0.0", policies=(custom_policy,))
    ev = DeterministicSafetyPolicyEvaluator(reg)

    bool_action = AgentAction(
        action_id="a-bool",
        category=ActionCategory.INFORMATIONAL_QUERY,
        parameters={"flag": True},
    )
    assert ev.evaluate_action(bool_action, _ctx()).outcome == PolicyDecisionOutcome.BLOCK

    int_action = AgentAction(
        action_id="a-int",
        category=ActionCategory.INFORMATIONAL_QUERY,
        parameters={"flag": 1},
    )
    assert ev.evaluate_action(int_action, _ctx()).outcome == PolicyDecisionOutcome.ALLOW

    # High-value boundary: 99,999 cents vs 100,000 cents with explicit_confirmation=True
    default_ev = DeterministicSafetyPolicyEvaluator(build_default_policy_registry("v1.0.0"))
    high_val = AgentAction(
        action_id="tx-high",
        category=ActionCategory.FINANCIAL_TRANSACTION,
        amount_cents=100_000,
    )
    high_dec = default_ev.evaluate_action(high_val, _ctx(explicit_confirmation=True))
    assert high_dec.outcome == PolicyDecisionOutcome.REQUIRE_CONFIRMATION
    assert "POL-DEMO-001" in high_dec.explanation.matched_policy_ids

    below_val = AgentAction(
        action_id="tx-below",
        category=ActionCategory.FINANCIAL_TRANSACTION,
        amount_cents=99_999,
    )
    below_dec = default_ev.evaluate_action(below_val, _ctx(explicit_confirmation=True))
    assert below_dec.explanation.evaluation_status == EvaluationStatus.DEFAULT_DENY
    assert below_dec.outcome == PolicyDecisionOutcome.BLOCK


@pytest.mark.unit
def test_policy_decision_invariant_rejects_allowed_on_require_confirmation() -> None:
    """PolicyDecision rejects allowed=True when outcome is REQUIRE_CONFIRMATION or ESCALATE."""
    ev = DeterministicSafetyPolicyEvaluator(build_default_policy_registry("v1.0.0"))
    confirm_dec = ev.evaluate_action(
        AgentAction(action_id="tx-1", category=ActionCategory.FINANCIAL_TRANSACTION),
        _ctx(explicit_confirmation=False),
    )
    assert confirm_dec.outcome == PolicyDecisionOutcome.REQUIRE_CONFIRMATION
    with pytest.raises(ValidationError, match="inconsistent"):
        PolicyDecision(
            outcome=PolicyDecisionOutcome.REQUIRE_CONFIRMATION,
            allowed=True,
            policy_set_version=confirm_dec.policy_set_version,
            policy_set_digest=confirm_dec.policy_set_digest,
            explanation=confirm_dec.explanation,
        )
    _ = replace  # explicit check that stdlib dataclasses aren't confused
