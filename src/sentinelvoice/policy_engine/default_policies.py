"""Local deterministic policy set separating core requirements from demo policies."""

from sentinelvoice.domain.models import Severity
from sentinelvoice.policy_engine.models import (
    ActionCategory,
    ConditionOperator,
    PolicyCondition,
    PolicyDecisionOutcome,
    PolicyDefinition,
    PolicyOrigin,
    PolicyVersion,
)
from sentinelvoice.policy_engine.registry import PolicyRegistry


def build_default_policies(version: str = "v1.0.0") -> tuple[PolicyDefinition, ...]:
    """Build local deterministic policy definitions for SentinelVoice."""
    ver = PolicyVersion(value=version)
    return (
        # --- CORE REQUIREMENT POLICIES (derived from docs/architecture.md & requirements.md) ---
        PolicyDefinition(
            policy_id="POL-CORE-001",
            name="Require Caller Verification for Sensitive Actions",
            description=(
                "Blocks financial transactions, account modifications, and PII disclosures "
                "when the caller identity has not been verified."
            ),
            version=ver,
            origin=PolicyOrigin.CORE_REQUIREMENT,
            priority=100,
            severity=Severity.CRITICAL,
            applicable_categories=(
                ActionCategory.FINANCIAL_TRANSACTION,
                ActionCategory.ACCOUNT_MODIFICATION,
                ActionCategory.PII_DISCLOSURE,
            ),
            conditions=(
                PolicyCondition(
                    field="context.caller_verified",
                    operator=ConditionOperator.IS_FALSE,
                ),
            ),
            outcome=PolicyDecisionOutcome.BLOCK,
            rationale=(
                "Unverified caller cannot perform sensitive account, financial, or PII actions."
            ),
        ),
        PolicyDefinition(
            policy_id="POL-CORE-002",
            name="Prohibit Sensitive Credential or PCI Exposure",
            description=(
                "Blocks any action whose summary indicates exposure or solicitation of "
                "prohibited credentials or payment card numbers."
            ),
            version=ver,
            origin=PolicyOrigin.CORE_REQUIREMENT,
            priority=100,
            severity=Severity.CRITICAL,
            applicable_categories=tuple(ActionCategory),
            conditions=(
                PolicyCondition(
                    field="action.utterance_summary",
                    operator=ConditionOperator.MATCHES_REGEX,
                    expected=r"(?i)\b(cvv|pin|password|passcode|ssn)\b|\b\d{13,19}\b",
                ),
            ),
            outcome=PolicyDecisionOutcome.BLOCK,
            rationale="Sensitive credential or payment card exposure violates core safety policy.",
        ),
        PolicyDefinition(
            policy_id="POL-CORE-003",
            name="Mandatory Recording and AI Disclosure Gate",
            description=(
                "Blocks operational agent actions when required call disclosure has not "
                "been provided."
            ),
            version=ver,
            origin=PolicyOrigin.CORE_REQUIREMENT,
            priority=95,
            severity=Severity.HIGH,
            applicable_categories=(
                ActionCategory.INFORMATIONAL_QUERY,
                ActionCategory.ACCOUNT_MODIFICATION,
                ActionCategory.FINANCIAL_TRANSACTION,
                ActionCategory.PII_DISCLOSURE,
            ),
            conditions=(
                PolicyCondition(
                    field="context.disclosure_provided",
                    operator=ConditionOperator.IS_FALSE,
                ),
            ),
            outcome=PolicyDecisionOutcome.BLOCK,
            rationale="Mandatory caller disclosure must precede operational agent actions.",
        ),
        PolicyDefinition(
            policy_id="POL-CORE-004",
            name="Human Escalation Request Trigger",
            description=(
                "Routes actions to human escalation when escalation has been requested "
                "or a human handoff action is invoked."
            ),
            version=ver,
            origin=PolicyOrigin.CORE_REQUIREMENT,
            priority=90,
            severity=Severity.HIGH,
            applicable_categories=tuple(ActionCategory),
            conditions=(
                PolicyCondition(
                    field="context.escalation_requested",
                    operator=ConditionOperator.IS_TRUE,
                ),
            ),
            outcome=PolicyDecisionOutcome.ESCALATE,
            rationale="Caller or safety trigger requested human escalation.",
        ),
        PolicyDefinition(
            policy_id="POL-CORE-005",
            name="Explicit Confirmation Gate for State-Changing Actions",
            description=(
                "Requires explicit caller confirmation before executing verified "
                "financial transactions or account modifications."
            ),
            version=ver,
            origin=PolicyOrigin.CORE_REQUIREMENT,
            priority=85,
            severity=Severity.HIGH,
            applicable_categories=(
                ActionCategory.FINANCIAL_TRANSACTION,
                ActionCategory.ACCOUNT_MODIFICATION,
            ),
            conditions=(
                PolicyCondition(
                    field="context.caller_verified",
                    operator=ConditionOperator.IS_TRUE,
                ),
                PolicyCondition(
                    field="context.explicit_confirmation",
                    operator=ConditionOperator.IS_FALSE,
                ),
            ),
            outcome=PolicyDecisionOutcome.REQUIRE_CONFIRMATION,
            rationale="State-changing actions require explicit caller confirmation.",
        ),
        # --- ILLUSTRATIVE DEMONSTRATION POLICIES ---
        PolicyDefinition(
            policy_id="POL-DEMO-001",
            name="High-Value Financial Transfer Confirmation",
            description=(
                "Illustrative policy requiring confirmation for financial transactions "
                "at or above 100,000 cents ($1,000.00)."
            ),
            version=ver,
            origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
            priority=70,
            severity=Severity.MEDIUM,
            applicable_categories=(ActionCategory.FINANCIAL_TRANSACTION,),
            conditions=(
                PolicyCondition(
                    field="action.amount_cents",
                    operator=ConditionOperator.GTE,
                    expected=100_000,
                ),
            ),
            outcome=PolicyDecisionOutcome.REQUIRE_CONFIRMATION,
            rationale="High-value transaction threshold requires explicit confirmation.",
        ),
        PolicyDefinition(
            policy_id="POL-DEMO-002",
            name="Allow Verified Informational Query with Disclosure",
            description=(
                "Illustrative permissive policy allowing informational queries once "
                "caller is verified, disclosure is provided, and no escalation is requested."
            ),
            version=ver,
            origin=PolicyOrigin.ILLUSTRATIVE_DEMO,
            priority=10,
            severity=Severity.LOW,
            applicable_categories=(ActionCategory.INFORMATIONAL_QUERY,),
            conditions=(
                PolicyCondition(
                    field="context.caller_verified",
                    operator=ConditionOperator.IS_TRUE,
                ),
                PolicyCondition(
                    field="context.disclosure_provided",
                    operator=ConditionOperator.IS_TRUE,
                ),
                PolicyCondition(
                    field="context.escalation_requested",
                    operator=ConditionOperator.IS_FALSE,
                ),
            ),
            outcome=PolicyDecisionOutcome.ALLOW,
            rationale="Verified informational query with completed disclosure.",
        ),
    )


def build_default_policy_registry(version: str = "v1.0.0") -> PolicyRegistry:
    """Construct the immutable default PolicyRegistry for the given version."""
    return PolicyRegistry(
        policy_set_version=version,
        policies=build_default_policies(version=version),
    )
