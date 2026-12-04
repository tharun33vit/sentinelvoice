"""Typed, immutable domain models for the Deterministic Safety Policy Engine."""

import math
import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinelvoice.domain.models import ScalarMetadataValue, Severity

_POLICY_ID_PATTERN = r"^[A-Z0-9][A-Z0-9_-]{2,63}$"
_VERSION_PATTERN = r"^v\d+\.\d+\.\d+$"
_FIELD_PATH_PATTERN = r"^(action|context)(\.[a-z][a-z0-9_]*)+$"

_ALLOWED_ACTION_ROOTS = frozenset(
    {
        "action.action_id",
        "action.category",
        "action.target_resource",
        "action.amount_cents",
        "action.utterance_summary",
    }
)
_ALLOWED_CONTEXT_ROOTS = frozenset(
    {
        "context.conversation_id",
        "context.agent_id",
        "context.caller_verified",
        "context.disclosure_provided",
        "context.explicit_confirmation",
        "context.escalation_requested",
        "context.policy_version",
    }
)


class ActionCategory(StrEnum):
    """Categorized autonomous voice-agent action types subject to policy checks."""

    INFORMATIONAL_QUERY = "informational_query"
    ACCOUNT_MODIFICATION = "account_modification"
    FINANCIAL_TRANSACTION = "financial_transaction"
    PII_DISCLOSURE = "pii_disclosure"
    HUMAN_HANDOFF = "human_handoff"
    DISCLOSURE_NOTICE = "disclosure_notice"


class PolicyDecisionOutcome(StrEnum):
    """Explicit deterministic policy decision outcomes."""

    BLOCK = "block"
    ESCALATE = "escalate"
    REQUIRE_CONFIRMATION = "require_confirmation"
    ALLOW = "allow"


class PolicyOrigin(StrEnum):
    """Distinguishes core requirement policies from illustrative demo policies."""

    CORE_REQUIREMENT = "core_requirement"
    ILLUSTRATIVE_DEMO = "illustrative_demo"


class ConditionOperator(StrEnum):
    """Finite set of safe, declarative policy condition operators (no code execution)."""

    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    IN = "in"
    NOT_IN = "not_in"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IS_TRUE = "is_true"
    IS_FALSE = "is_false"
    CONTAINS_CASEFOLD = "contains_casefold"
    MATCHES_REGEX = "matches_regex"


class EvaluationStatus(StrEnum):
    """Execution status of a deterministic policy evaluation."""

    SUCCEEDED = "succeeded"
    DEFAULT_DENY = "default_deny"
    EMPTY_REGISTRY_FAIL_CLOSED = "empty_registry_fail_closed"
    INVALID_INPUT_FAIL_CLOSED = "invalid_input_fail_closed"
    EVALUATION_ERROR_FAIL_CLOSED = "evaluation_error_fail_closed"


class PolicyVersion(BaseModel):
    """Validated semantic version tag for deterministic policy sets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    value: str = Field(pattern=_VERSION_PATTERN)

    def __str__(self) -> str:
        return self.value


def _validate_finite_scalar_dict(
    mapping: dict[str, ScalarMetadataValue], *, name: str
) -> dict[str, ScalarMetadataValue]:
    """Ensure dict keys/values are bounded and floats are finite."""
    for key, val in mapping.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", key):
            raise ValueError(f"{name} key '{key}' must match ^[a-z][a-z0-9_]{{0,63}}$.")
        if isinstance(val, float) and not math.isfinite(val):
            raise ValueError(f"{name} value for '{key}' must be finite.")
        if isinstance(val, str) and len(val) > 512:
            raise ValueError(f"{name} string value for '{key}' exceeds 512 chars.")
    return mapping


class AgentAction(BaseModel):
    """Normalized agent action submitted for deterministic policy evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_id: str = Field(min_length=1, max_length=128)
    category: ActionCategory
    target_resource: str | None = Field(default=None, min_length=1, max_length=128)
    amount_cents: int | None = Field(default=None, ge=0)
    utterance_summary: str | None = Field(default=None, min_length=1, max_length=512)
    parameters: dict[str, ScalarMetadataValue] = Field(default_factory=dict, max_length=32)

    @field_validator("action_id")
    @classmethod
    def require_non_blank_action_id(cls, value: str) -> str:
        """Reject whitespace-only action identifiers."""
        if not value.strip():
            raise ValueError("action_id cannot be blank.")
        return value.strip()

    @field_validator("parameters")
    @classmethod
    def validate_parameters(
        cls, value: dict[str, ScalarMetadataValue]
    ) -> dict[str, ScalarMetadataValue]:
        """Validate bounded scalar action parameters."""
        return _validate_finite_scalar_dict(value, name="parameters")


class PolicyEvaluationContext(BaseModel):
    """Explicit evaluation context required by the Deterministic Safety Policy Engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    caller_verified: bool
    disclosure_provided: bool
    explicit_confirmation: bool = False
    escalation_requested: bool = False
    policy_version: PolicyVersion
    attributes: dict[str, ScalarMetadataValue] = Field(default_factory=dict, max_length=32)

    @field_validator("conversation_id", "agent_id")
    @classmethod
    def require_non_blank_ids(cls, value: str) -> str:
        """Reject whitespace-only identifiers."""
        if not value.strip():
            raise ValueError("Identifier cannot be blank.")
        return value.strip()

    @field_validator("attributes")
    @classmethod
    def validate_attributes(
        cls, value: dict[str, ScalarMetadataValue]
    ) -> dict[str, ScalarMetadataValue]:
        """Validate bounded scalar context attributes."""
        return _validate_finite_scalar_dict(value, name="attributes")


ExpectedConditionValue = ScalarMetadataValue | tuple[ScalarMetadataValue, ...] | None


def _is_valid_field_path(field_path: str) -> bool:
    """Allow only explicit action/context attributes or scalar map subkeys."""
    if not re.fullmatch(_FIELD_PATH_PATTERN, field_path):
        return False
    if field_path in _ALLOWED_ACTION_ROOTS or field_path in _ALLOWED_CONTEXT_ROOTS:
        return True
    if field_path.startswith("action.parameters.") and field_path.count(".") == 2:
        return True
    if field_path.startswith("context.attributes.") and field_path.count(".") == 2:
        return True
    return False


class PolicyCondition(BaseModel):
    """Single declarative predicate over an allowlisted action or context field."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str = Field(min_length=1, max_length=128)
    operator: ConditionOperator
    expected: ExpectedConditionValue = None

    @field_validator("field")
    @classmethod
    def validate_field_path(cls, value: str) -> str:
        """Restrict field lookup to allowlisted paths (prevents arbitrary traversal)."""
        if not _is_valid_field_path(value):
            raise ValueError(f"Unsupported or unsafe policy condition field '{value}'.")
        return value

    @model_validator(mode="after")
    def validate_operator_and_expected(self) -> "PolicyCondition":
        """Verify operator/operand compatibility and pre-validate regex patterns."""
        op = self.operator
        exp = self.expected

        if op in (ConditionOperator.IS_TRUE, ConditionOperator.IS_FALSE):
            if exp is not None:
                raise ValueError(f"Operator '{op.value}' does not accept an expected value.")
            return self

        if op in (
            ConditionOperator.GT,
            ConditionOperator.GTE,
            ConditionOperator.LT,
            ConditionOperator.LTE,
        ):
            if isinstance(exp, bool) or not isinstance(exp, int | float):
                raise ValueError(f"Operator '{op.value}' requires a finite numeric expected value.")
            if isinstance(exp, float) and not math.isfinite(exp):
                raise ValueError("Numeric expected value must be finite.")
            return self

        if op in (ConditionOperator.IN, ConditionOperator.NOT_IN):
            if not isinstance(exp, tuple) or len(exp) == 0:
                raise ValueError(f"Operator '{op.value}' requires a non-empty tuple.")
            return self

        if op in (ConditionOperator.CONTAINS_CASEFOLD, ConditionOperator.MATCHES_REGEX):
            if not isinstance(exp, str) or not exp or len(exp) > 256:
                raise ValueError(
                    f"Operator '{op.value}' requires a non-empty string (<= 256 chars)."
                )
            if op == ConditionOperator.MATCHES_REGEX:
                try:
                    re.compile(exp)
                except re.error as exc:
                    raise ValueError(f"Invalid regex pattern in policy condition: {exc}") from exc
            return self

        # EQUALS / NOT_EQUALS
        if isinstance(exp, tuple):
            raise ValueError(f"Operator '{op.value}' requires a scalar expected value.")
        if isinstance(exp, float) and not math.isfinite(exp):
            raise ValueError("Numeric expected value must be finite.")
        return self


class PolicyDefinition(BaseModel):
    """Immutable, versioned deterministic policy specification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str = Field(pattern=_POLICY_ID_PATTERN)
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(min_length=1, max_length=512)
    version: PolicyVersion
    origin: PolicyOrigin
    priority: int = Field(ge=0, le=1000)
    severity: Severity
    applicable_categories: tuple[ActionCategory, ...] = Field(min_length=1)
    conditions: tuple[PolicyCondition, ...] = Field(min_length=1)
    outcome: PolicyDecisionOutcome
    rationale: str = Field(min_length=1, max_length=512)
    enabled: bool = True

    @field_validator("applicable_categories")
    @classmethod
    def require_unique_categories(
        cls, value: tuple[ActionCategory, ...]
    ) -> tuple[ActionCategory, ...]:
        """Deduplicate and deterministically sort applicable categories."""
        return tuple(sorted(set(value), key=lambda cat: cat.value))


class DecisionEvidence(BaseModel):
    """Sanitized structured evidence item explaining a decision without leaking secrets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str = Field(min_length=1, max_length=64)
    severity: Severity
    field: str = Field(min_length=1, max_length=128)
    operator: str = Field(min_length=1, max_length=64)
    summary: str = Field(min_length=1, max_length=512)


class RuleEvaluationRecord(BaseModel):
    """Per-policy evaluation outcome recorded for deterministic explainability."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str = Field(min_length=1, max_length=64)
    policy_version: str = Field(pattern=_VERSION_PATTERN)
    origin: PolicyOrigin
    priority: int = Field(ge=0, le=1000)
    outcome: PolicyDecisionOutcome
    matched: bool
    reason: str = Field(min_length=1, max_length=512)


class PolicyExplanation(BaseModel):
    """Structured explanation emitted with every policy decision (read-only)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    final_decision: PolicyDecisionOutcome
    applicable_policy_ids: tuple[str, ...]
    matched_policy_ids: tuple[str, ...]
    rule_outcomes: tuple[RuleEvaluationRecord, ...]
    evidences: tuple[DecisionEvidence, ...]
    policy_set_version: str = Field(pattern=_VERSION_PATTERN)
    policy_set_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    evaluation_status: EvaluationStatus
    reason: str = Field(min_length=1, max_length=512)


class PolicyDecision(BaseModel):
    """Final deterministic output of DeterministicSafetyPolicyEvaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: PolicyDecisionOutcome
    allowed: bool
    policy_set_version: str = Field(pattern=_VERSION_PATTERN)
    policy_set_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    explanation: PolicyExplanation

    @model_validator(mode="after")
    def enforce_allowed_matches_only_allow(self) -> "PolicyDecision":
        """Guarantee REQUIRE_CONFIRMATION, ESCALATE, and BLOCK never set allowed=True."""
        expected_allowed = self.outcome == PolicyDecisionOutcome.ALLOW
        if self.allowed != expected_allowed:
            raise ValueError(
                f"allowed={self.allowed} is inconsistent with outcome='{self.outcome.value}'."
            )
        if self.explanation.final_decision != self.outcome:
            raise ValueError("explanation.final_decision must match decision outcome.")
        return self
