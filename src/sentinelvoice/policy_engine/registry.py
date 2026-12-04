"""Immutable, versioned deterministic PolicyRegistry."""

import hashlib
import json
from collections.abc import Sequence

from sentinelvoice.domain.errors import PermanentValidationError
from sentinelvoice.policy_engine.models import (
    ActionCategory,
    PolicyDecisionOutcome,
    PolicyDefinition,
    PolicyVersion,
)

# Restrictiveness tier: BLOCK > ESCALATE > REQUIRE_CONFIRMATION > ALLOW
OUTCOME_PRECEDENCE_RANK: dict[PolicyDecisionOutcome, int] = {
    PolicyDecisionOutcome.BLOCK: 4,
    PolicyDecisionOutcome.ESCALATE: 3,
    PolicyDecisionOutcome.REQUIRE_CONFIRMATION: 2,
    PolicyDecisionOutcome.ALLOW: 1,
}


def policy_sort_key(policy: PolicyDefinition) -> tuple[int, int, str]:
    """Deterministic ordering: most restrictive outcome, highest priority, then policy_id."""
    return (
        -OUTCOME_PRECEDENCE_RANK[policy.outcome],
        -policy.priority,
        policy.policy_id,
    )


class PolicyRegistry:
    """Validated, immutable, deterministically ordered policy registry."""

    def __init__(
        self,
        *,
        policy_set_version: PolicyVersion | str,
        policies: Sequence[PolicyDefinition],
    ) -> None:
        resolved_version = (
            policy_set_version
            if isinstance(policy_set_version, PolicyVersion)
            else PolicyVersion(value=policy_set_version)
        )

        seen_ids: set[str] = set()
        validated_policies: list[PolicyDefinition] = []
        for item in policies:
            if not isinstance(item, PolicyDefinition):
                raise PermanentValidationError(
                    "All registry entries must be PolicyDefinition instances.",
                    error_code="INVALID_POLICY_DEFINITION",
                )
            if item.policy_id in seen_ids:
                raise PermanentValidationError(
                    f"Duplicate policy_id '{item.policy_id}' in policy registry.",
                    error_code="DUPLICATE_POLICY_ID",
                )
            seen_ids.add(item.policy_id)
            if item.enabled:
                validated_policies.append(item)

        validated_policies.sort(key=policy_sort_key)
        self._policy_set_version = resolved_version
        self._policies: tuple[PolicyDefinition, ...] = tuple(validated_policies)
        self._policy_set_digest = self._compute_digest(
            version=self._policy_set_version,
            policies=self._policies,
        )

    @staticmethod
    def _compute_digest(
        *,
        version: PolicyVersion,
        policies: tuple[PolicyDefinition, ...],
    ) -> str:
        """Compute canonical SHA-256 digest over version and sorted active policies."""
        canonical = {
            "policy_set_version": version.value,
            "policies": [policy.model_dump(mode="json") for policy in policies],
        }
        encoded = json.dumps(
            canonical,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @property
    def policy_set_version(self) -> PolicyVersion:
        """Return semantic version of this immutable policy set."""
        return self._policy_set_version

    @property
    def policy_set_digest(self) -> str:
        """Return deterministic SHA-256 hex digest of this policy set."""
        return self._policy_set_digest

    @property
    def policies(self) -> tuple[PolicyDefinition, ...]:
        """Return deterministically ordered immutable tuple of active policies."""
        return self._policies

    def for_category(self, category: ActionCategory) -> tuple[PolicyDefinition, ...]:
        """Return ordered policies applicable to `category`."""
        return tuple(p for p in self._policies if category in p.applicable_categories)
