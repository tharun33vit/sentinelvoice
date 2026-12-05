"""Deterministic canonical JSON serialization and SHA-256 hash-chain verification."""

import hashlib
import hmac
import json
import math
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import ValidationError

from sentinelvoice.audit.models import (
    AuditChainFailureReason,
    AuditChainInvalidEntry,
    AuditChainVerificationReport,
    AuditEventCategory,
    DurableAuditRecord,
)
from sentinelvoice.domain.errors import AuditSanitizationError

# Clear, documented 256-bit zero anchor for sequence 1 in the global audit chain.
GENESIS_HASH = "0" * 64


def format_utc_canonical(dt: datetime, *, field_name: str) -> str:
    """Format timezone-aware datetime as canonical UTC ISO-8601 with microseconds."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise AuditSanitizationError(
            f"Timestamp '{field_name}' must be timezone-aware UTC.",
            error_code="AUDIT_NAIVE_TIMESTAMP",
        )
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def _validate_finite_json_numbers(obj: Any, *, path: str) -> None:
    """Recursively reject non-finite floats (NaN/Infinity/-Infinity) and non-JSON types."""
    if obj is None or isinstance(obj, bool | str | int):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise AuditSanitizationError(
                f"Non-finite numeric value at '{path}' cannot be hashed.",
                error_code="AUDIT_NON_FINITE_NUMBER",
            )
        return
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise AuditSanitizationError(
                    f"Non-string JSON key at '{path}'.",
                    error_code="AUDIT_UNSUPPORTED_KEY_TYPE",
                )
            _validate_finite_json_numbers(value, path=f"{path}.{key}")
        return
    if isinstance(obj, list | tuple):
        for idx, item in enumerate(obj):
            _validate_finite_json_numbers(item, path=f"{path}[{idx}]")
        return
    raise AuditSanitizationError(
        f"Unsupported canonical JSON value type '{type(obj).__name__}' at '{path}'.",
        error_code="AUDIT_UNSUPPORTED_VALUE_TYPE",
    )


def canonical_json_dumps(data: Mapping[str, Any]) -> str:
    """Serialize mapping deterministically with sorted keys and strict RFC 8259 numbers."""
    _validate_finite_json_numbers(data, path="payload")
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def build_canonical_content_payload(
    *,
    event_id: UUID,
    conversation_id: str | None,
    ingestion_event_id: UUID | None,
    outbox_event_id: UUID | None,
    event_type: AuditEventCategory | str,
    actor_type: str,
    actor_reference: str,
    action_category: str | None,
    decision_outcome: str | None,
    policy_version: str | None,
    policy_set_digest: str | None,
    reason_code: str,
    structured_evidence: Mapping[str, Any],
    occurred_at: datetime,
    correlation_id: str,
    idempotency_key: str,
) -> dict[str, Any]:
    """Construct canonical audit content dict invariant across idempotent retries."""
    event_type_val = event_type.value if isinstance(event_type, AuditEventCategory) else event_type
    return {
        "schema": "audit-content-v1",
        "event_id": str(event_id),
        "conversation_id": conversation_id,
        "ingestion_event_id": str(ingestion_event_id) if ingestion_event_id else None,
        "outbox_event_id": str(outbox_event_id) if outbox_event_id else None,
        "event_type": event_type_val,
        "actor_type": actor_type,
        "actor_reference": actor_reference,
        "action_category": action_category,
        "decision_outcome": decision_outcome,
        "policy_version": policy_version,
        "policy_set_digest": policy_set_digest,
        "reason_code": reason_code,
        "structured_evidence": structured_evidence,
        "occurred_at": format_utc_canonical(occurred_at, field_name="occurred_at"),
        "correlation_id": correlation_id,
        "idempotency_key": idempotency_key,
    }


def compute_canonical_payload_digest(content_payload: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest over deterministic canonical audit content."""
    encoded = canonical_json_dumps(content_payload).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_audit_record_hash(
    *,
    audit_id: UUID,
    chain_sequence: int,
    recorded_at: datetime,
    canonical_payload_digest: str,
    previous_hash: str,
) -> str:
    """Compute cryptographic SHA-256 chain hash binding identity, sequence, content, and link."""
    if chain_sequence < 1:
        raise ValueError("chain_sequence must be >= 1.")
    envelope = {
        "schema": "audit-chain-v1",
        "audit_id": str(audit_id),
        "chain_sequence": chain_sequence,
        "recorded_at": format_utc_canonical(recorded_at, field_name="recorded_at"),
        "canonical_payload_digest": canonical_payload_digest,
        "previous_hash": previous_hash,
    }
    encoded = canonical_json_dumps(envelope).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_audit_chain(
    records: Iterable[DurableAuditRecord],
    *,
    expected_anchor_hash: str = GENESIS_HASH,
    expected_start_sequence: int = 1,
    verified_at: datetime | None = None,
) -> AuditChainVerificationReport:
    """Verify full or checkpointed audit hash chain and report first integrity failure."""
    now_utc = (verified_at or datetime.now(UTC)).astimezone(UTC)
    checked = 0
    expected_seq = expected_start_sequence
    expected_prev_hash = expected_anchor_hash
    start_seq: int | None = None
    end_seq: int | None = None
    latest_hash = expected_anchor_hash

    def _fail(
        record: DurableAuditRecord | None,
        reason: AuditChainFailureReason,
        detail: str,
    ) -> AuditChainVerificationReport:
        return AuditChainVerificationReport(
            valid=False,
            checked_records=checked,
            start_sequence=start_seq,
            end_sequence=end_seq,
            expected_anchor_hash=expected_anchor_hash,
            latest_hash=latest_hash,
            first_invalid=AuditChainInvalidEntry(
                audit_id=record.audit_id if record else None,
                chain_sequence=record.chain_sequence if record else None,
                reason_code=reason,
                detail=detail[:256],
            ),
            verified_at=now_utc,
        )

    for record in records:
        try:
            validated = DurableAuditRecord.model_validate(record)
        except ValidationError as exc:
            return _fail(
                None,
                AuditChainFailureReason.INVALID_RECORD_DATA,
                f"Record failed schema validation: {exc.error_count()} errors.",
            )

        checked += 1
        if start_seq is None:
            start_seq = validated.chain_sequence

        # Check strict gapless ascending sequence numbering
        if validated.chain_sequence < expected_seq:
            reason = (
                AuditChainFailureReason.DUPLICATE_SEQUENCE
                if checked > 1 and validated.chain_sequence == expected_seq - 1
                else AuditChainFailureReason.SEQUENCE_OUT_OF_ORDER
            )
            return _fail(
                validated,
                reason,
                f"Expected chain_sequence {expected_seq}, observed {validated.chain_sequence}.",
            )
        if validated.chain_sequence > expected_seq:
            return _fail(
                validated,
                AuditChainFailureReason.SEQUENCE_GAP,
                f"Missing chain_sequence {expected_seq}; observed {validated.chain_sequence}.",
            )

        # Check link to previous hash (or genesis/checkpoint anchor)
        if not hmac.compare_digest(validated.previous_hash, expected_prev_hash):
            reason = (
                AuditChainFailureReason.ANCHOR_HASH_MISMATCH
                if checked == 1
                else AuditChainFailureReason.PREVIOUS_HASH_MISMATCH
            )
            return _fail(
                validated,
                reason,
                f"previous_hash mismatch at chain_sequence {validated.chain_sequence}.",
            )

        # Recompute content digest from persisted fields
        try:
            content_payload = build_canonical_content_payload(
                event_id=validated.event_id,
                conversation_id=validated.conversation_id,
                ingestion_event_id=validated.ingestion_event_id,
                outbox_event_id=validated.outbox_event_id,
                event_type=validated.event_type,
                actor_type=validated.actor_type.value,
                actor_reference=validated.actor_reference,
                action_category=validated.action_category,
                decision_outcome=validated.decision_outcome,
                policy_version=validated.policy_version,
                policy_set_digest=validated.policy_set_digest,
                reason_code=validated.reason_code,
                structured_evidence=validated.structured_evidence,
                occurred_at=validated.occurred_at,
                correlation_id=validated.correlation_id,
                idempotency_key=validated.idempotency_key,
            )
            recomputed_payload_digest = compute_canonical_payload_digest(content_payload)
        except AuditSanitizationError as exc:
            return _fail(
                validated,
                AuditChainFailureReason.INVALID_RECORD_DATA,
                str(exc),
            )

        if not hmac.compare_digest(validated.canonical_payload_digest, recomputed_payload_digest):
            return _fail(
                validated,
                AuditChainFailureReason.PAYLOAD_DIGEST_MISMATCH,
                f"canonical_payload_digest mismatch at chain_sequence {validated.chain_sequence}.",
            )

        recomputed_record_hash = compute_audit_record_hash(
            audit_id=validated.audit_id,
            chain_sequence=validated.chain_sequence,
            recorded_at=validated.recorded_at,
            canonical_payload_digest=recomputed_payload_digest,
            previous_hash=validated.previous_hash,
        )
        if not hmac.compare_digest(validated.record_hash, recomputed_record_hash):
            return _fail(
                validated,
                AuditChainFailureReason.RECORD_HASH_MISMATCH,
                f"record_hash mismatch at chain_sequence {validated.chain_sequence}.",
            )

        end_seq = validated.chain_sequence
        latest_hash = validated.record_hash
        expected_prev_hash = validated.record_hash
        expected_seq += 1

    return AuditChainVerificationReport(
        valid=True,
        checked_records=checked,
        start_sequence=start_seq,
        end_sequence=end_seq,
        expected_anchor_hash=expected_anchor_hash,
        latest_hash=latest_hash,
        first_invalid=None,
        verified_at=now_utc,
    )
