"""Pure, deterministic, fail-closed policy evaluator."""

import re
from typing import Any

from pydantic import ValidationError

from sentinelvoice.domain.models import ScalarMetadataValue, Severity
from sentinelvoice.policy_engine.models import (
    AgentAction,
    ConditionOperator,
    DecisionEvidence,
    EvaluationStatus,
    PolicyCondition,
    PolicyDecision,
    PolicyDecisionOutcome,
    PolicyDefinition,
    PolicyEvaluationContext,
    PolicyExplanation,
    RuleEvaluationRecord,
)
from sentinelvoice.policy_engine.registry import OUTCOME_PRECEDENCE_RANK, PolicyRegistry


def _resolve_allowlisted_field(
    *,
    field_path: str,
    action: AgentAction,
    context: PolicyEvaluationContext,
) -> ScalarMetadataValue | None:
    """Resolve an allowlisted dotted field path without dynamic attribute access."""
    if field_path == "action.action_id":
        return action.action_id
    if field_path == "action.category":
        return action.category.value
    if field_path == "action.target_resource":
        return action.target_resource
    if field_path == "action.amount_cents":
        return action.amount_cents
    if field_path == "action.utterance_summary":
        return action.utterance_summary
    if field_path.startswith("action.parameters."):
        param_key = field_path.removeprefix("action.parameters.")
        return action.parameters.get(param_key)

    if field_path == "context.conversation_id":
        return context.conversation_id
    if field_path == "context.agent_id":
        return context.agent_id
    if field_path == "context.caller_verified":
        return context.caller_verified
    if field_path == "context.disclosure_provided":
        return context.disclosure_provided
    if field_path == "context.explicit_confirmation":
        return context.explicit_confirmation
    if field_path == "context.escalation_requested":
        return context.escalation_requested
    if field_path == "context.policy_version":
        return context.policy_version.value
    if field_path.startswith("context.attributes."):
        attr_key = field_path.removeprefix("context.attributes.")
        return context.attributes.get(attr_key)

    raise ValueError(f"Unsupported policy condition field '{field_path}'.")


def _evaluate_condition(
    *,
    condition: PolicyCondition,
    action: AgentAction,
    context: PolicyEvaluationContext,
) -> bool:
    """Evaluate a single declarative PolicyCondition deterministically."""
    actual = _resolve_allowlisted_field(
        field_path=condition.field,
        action=action,
        context=context,
    )
    op = condition.operator
    expected = condition.expected

    if op == ConditionOperator.IS_TRUE:
        return actual is True
    if op == ConditionOperator.IS_FALSE:
        return actual is False

    if op == ConditionOperator.EQUALS:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return type(actual) is type(expected) and actual == expected
        return actual == expected

    if op == ConditionOperator.NOT_EQUALS:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return not (type(actual) is type(expected) and actual == expected)
        return actual != expected

    if op == ConditionOperator.IN:
        if actual is None or not isinstance(expected, tuple):
            return False
        return any(
            (type(actual) is type(item) and actual == item)
            if (isinstance(actual, bool) or isinstance(item, bool))
            else actual == item
            for item in expected
        )

    if op == ConditionOperator.NOT_IN:
        if actual is None or not isinstance(expected, tuple):
            return False
        return not any(
            (type(actual) is type(item) and actual == item)
            if (isinstance(actual, bool) or isinstance(item, bool))
            else actual == item
            for item in expected
        )

    if op in (
        ConditionOperator.GT,
        ConditionOperator.GTE,
        ConditionOperator.LT,
        ConditionOperator.LTE,
    ):
        if actual is None or isinstance(actual, bool) or not isinstance(actual, int | float):
            return False
        if isinstance(expected, bool) or not isinstance(expected, int | float):
            return False
        if op == ConditionOperator.GT:
            return actual > expected
        if op == ConditionOperator.GTE:
            return actual >= expected
        if op == ConditionOperator.LT:
            return actual < expected
        return actual <= expected

    if op == ConditionOperator.CONTAINS_CASEFOLD:
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return expected.casefold() in actual.casefold()

    if op == ConditionOperator.MATCHES_REGEX:
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return re.search(expected, actual) is not None

    raise ValueError(f"Unsupported condition operator '{op}'.")


class DeterministicSafetyPolicyEvaluator:
    """Pure, stateless evaluator enforcing precedence, default-deny, and fail-closed safety."""

    def __init__(self, registry: PolicyRegistry) -> None:
        self._registry = registry

    @property
    def policy_set_version(self) -> str:
        """Semantic version of the active policy registry."""
        return self._registry.policy_set_version.value

    @property
    def policy_set_digest(self) -> str:
        """Deterministic SHA-256 digest of the active policy set."""
        return self._registry.policy_set_digest

    def _fail_closed_decision(
        self,
        *,
        status: EvaluationStatus,
        code: str,
        reason: str,
        applicable_ids: tuple[str, ...] = (),
        matched_ids: tuple[str, ...] = (),
        rule_outcomes: tuple[RuleEvaluationRecord, ...] = (),
    ) -> PolicyDecision:
        """Construct an explicit fail-closed BLOCK decision with sanitized evidence."""
        evidence = DecisionEvidence(
            policy_id=code,
            severity=Severity.CRITICAL,
            field="evaluation",
            operator="fail_closed",
            summary=reason,
        )
        explanation = PolicyExplanation(
            final_decision=PolicyDecisionOutcome.BLOCK,
            applicable_policy_ids=applicable_ids,
            matched_policy_ids=matched_ids,
            rule_outcomes=rule_outcomes,
            evidences=(evidence,),
            policy_set_version=self.policy_set_version,
            policy_set_digest=self.policy_set_digest,
            evaluation_status=status,
            reason=reason,
        )
        return PolicyDecision(
            outcome=PolicyDecisionOutcome.BLOCK,
            allowed=False,
            policy_set_version=self.policy_set_version,
            policy_set_digest=self.policy_set_digest,
            explanation=explanation,
        )

    def evaluate_action(
        self,
        action: AgentAction | Any,
        context: PolicyEvaluationContext | Any,
    ) -> PolicyDecision:
        """Evaluate an agent action against the immutable PolicyRegistry deterministically."""
        try:
            validated_action = (
                action if isinstance(action, AgentAction) else AgentAction.model_validate(action)
            )
            validated_context = (
                context
                if isinstance(context, PolicyEvaluationContext)
                else PolicyEvaluationContext.model_validate(context)
            )
        except ValidationError:
            return self._fail_closed_decision(
                status=EvaluationStatus.INVALID_INPUT_FAIL_CLOSED,
                code="INVALID_EVALUATION_INPUT",
                reason=(
                    "Action or evaluation context failed strict schema validation; "
                    "failing closed with BLOCK."
                ),
            )

        if validated_context.policy_version.value != self.policy_set_version:
            return self._fail_closed_decision(
                status=EvaluationStatus.INVALID_INPUT_FAIL_CLOSED,
                code="POLICY_VERSION_MISMATCH",
                reason=(
                    f"Context policy_version '{validated_context.policy_version.value}' does not "
                    f"match active registry '{self.policy_set_version}'; failing closed with BLOCK."
                ),
            )

        if not self._registry.policies:
            return self._fail_closed_decision(
                status=EvaluationStatus.EMPTY_REGISTRY_FAIL_CLOSED,
                code="EMPTY_POLICY_REGISTRY",
                reason="Policy registry contains no active policies; failing closed with BLOCK.",
            )

        applicable = self._registry.for_category(validated_action.category)
        applicable_ids = tuple(policy.policy_id for policy in applicable)

        matched_policies: list[PolicyDefinition] = []
        rule_records: list[RuleEvaluationRecord] = []
        evidences: list[DecisionEvidence] = []

        try:
            for policy in applicable:
                matched = True
                matched_conditions: list[PolicyCondition] = []
                for cond in policy.conditions:
                    if not _evaluate_condition(
                        condition=cond,
                        action=validated_action,
                        context=validated_context,
                    ):
                        matched = False
                        break
                    matched_conditions.append(cond)

                rule_records.append(
                    RuleEvaluationRecord(
                        policy_id=policy.policy_id,
                        policy_version=policy.version.value,
                        origin=policy.origin,
                        priority=policy.priority,
                        outcome=policy.outcome,
                        matched=matched,
                        reason=policy.rationale
                        if matched
                        else "Policy conditions were not satisfied.",
                    )
                )

                if matched:
                    matched_policies.append(policy)
                    for cond in matched_conditions:
                        evidences.append(
                            DecisionEvidence(
                                policy_id=policy.policy_id,
                                severity=policy.severity,
                                field=cond.field,
                                operator=cond.operator.value,
                                summary=(
                                    f"Condition on '{cond.field}' ({cond.operator.value}) "
                                    f"triggered '{policy.outcome.value}': {policy.rationale}"
                                ),
                            )
                        )
        except Exception as exc:
            error_code = f"EVAL_ERROR_{type(exc).__name__.upper()}"
            return self._fail_closed_decision(
                status=EvaluationStatus.EVALUATION_ERROR_FAIL_CLOSED,
                code=error_code[:64],
                reason=(
                    f"Policy evaluation failed unexpectedly ({type(exc).__name__}); "
                    "failing closed with BLOCK."
                ),
                applicable_ids=applicable_ids,
                matched_ids=tuple(p.policy_id for p in matched_policies),
                rule_outcomes=tuple(rule_records),
            )

        if not matched_policies:
            default_evidence = DecisionEvidence(
                policy_id="DEFAULT_DENY_NO_MATCHING_POLICY",
                severity=Severity.HIGH,
                field="action.category",
                operator="default_deny",
                summary=(
                    f"No matching policy permitted action category "
                    f"'{validated_action.category.value}'; default-deny BLOCK applied."
                ),
            )
            explanation = PolicyExplanation(
                final_decision=PolicyDecisionOutcome.BLOCK,
                applicable_policy_ids=applicable_ids,
                matched_policy_ids=(),
                rule_outcomes=tuple(rule_records),
                evidences=(default_evidence,),
                policy_set_version=self.policy_set_version,
                policy_set_digest=self.policy_set_digest,
                evaluation_status=EvaluationStatus.DEFAULT_DENY,
                reason="Default-deny: no matching policy explicitly allowed the action.",
            )
            return PolicyDecision(
                outcome=PolicyDecisionOutcome.BLOCK,
                allowed=False,
                policy_set_version=self.policy_set_version,
                policy_set_digest=self.policy_set_digest,
                explanation=explanation,
            )

        # Conflict resolution: strict restrictiveness rank first, then priority, then policy_id.
        winning_policy = min(
            matched_policies,
            key=lambda p: (
                -OUTCOME_PRECEDENCE_RANK[p.outcome],
                -p.priority,
                p.policy_id,
            ),
        )
        final_outcome = winning_policy.outcome
        matched_ids = tuple(p.policy_id for p in matched_policies)

        reason = (
            f"Final decision '{final_outcome.value}' determined by policy "
            f"'{winning_policy.policy_id}' (priority={winning_policy.priority}): "
            f"{winning_policy.rationale}"
        )
        explanation = PolicyExplanation(
            final_decision=final_outcome,
            applicable_policy_ids=applicable_ids,
            matched_policy_ids=matched_ids,
            rule_outcomes=tuple(rule_records),
            evidences=tuple(evidences),
            policy_set_version=self.policy_set_version,
            policy_set_digest=self.policy_set_digest,
            evaluation_status=EvaluationStatus.SUCCEEDED,
            reason=reason,
        )
        return PolicyDecision(
            outcome=final_outcome,
            allowed=(final_outcome == PolicyDecisionOutcome.ALLOW),
            policy_set_version=self.policy_set_version,
            policy_set_digest=self.policy_set_digest,
            explanation=explanation,
        )
