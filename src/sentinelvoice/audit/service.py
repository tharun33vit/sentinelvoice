"""Authoritative application service for sanitized, tamper-evident audit persistence."""

from __future__ import annotations

import hmac
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import uuid4

from sentinelvoice.audit.hash_chain import (
    GENESIS_HASH,
    build_canonical_content_payload,
    compute_canonical_payload_digest,
    verify_audit_chain,
)
from sentinelvoice.audit.models import (
    AuditChainFailureReason,
    AuditChainHeadState,
    AuditChainInvalidEntry,
    AuditChainVerificationReport,
    AuditEntryInput,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.audit.sanitizer import (
    DEFAULT_MAX_EVIDENCE_BYTES,
    sanitize_identifier,
    sanitize_reason_code,
    sanitize_structured_evidence,
)
from sentinelvoice.observability.logging import redact_sensitive_fields

_VERIFY_PAGE_SIZE = 500

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from sentinelvoice.persistence.interfaces import AuditRepositoryProtocol

_logger = logging.getLogger("sentinelvoice.audit")


def _default_utc_clock() -> datetime:
    return datetime.now(UTC)


class AuditTrailService:
    """Enforces audit data minimization, deterministic digests, and chain verification."""

    def __init__(
        self,
        *,
        repository: AuditRepositoryProtocol,
        max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._repo = repository
        self._max_evidence_bytes = max_evidence_bytes
        self._clock: Callable[[], datetime] = clock if clock is not None else _default_utc_clock

    async def record_event(
        self,
        entry: AuditEntryInput,
        *,
        session: AsyncSession | None = None,
    ) -> AuditWriteResult:
        """Validate, sanitize, compute canonical digest, and append to hash chain atomically."""
        clean_actor_ref = sanitize_identifier(
            entry.actor_reference,
            field_name="actor_reference",
            max_length=128,
        )
        clean_correlation_id = sanitize_identifier(
            entry.correlation_id,
            field_name="correlation_id",
            max_length=128,
        )
        clean_idempotency_key = sanitize_identifier(
            entry.idempotency_key,
            field_name="idempotency_key",
            max_length=256,
        )
        clean_conversation_id = (
            sanitize_identifier(
                entry.conversation_id,
                field_name="conversation_id",
                max_length=128,
            )
            if entry.conversation_id is not None
            else None
        )
        clean_action_category = (
            sanitize_reason_code(entry.action_category, max_length=64).lower()
            if entry.action_category is not None
            else None
        )
        clean_decision_outcome = (
            sanitize_reason_code(entry.decision_outcome, max_length=64).lower()
            if entry.decision_outcome is not None
            else None
        )
        clean_reason_code = sanitize_reason_code(entry.reason_code, max_length=64)
        sanitized_evidence = sanitize_structured_evidence(
            entry.structured_evidence,
            max_evidence_bytes=self._max_evidence_bytes,
        )

        occurred_at = entry.occurred_at.astimezone(UTC)
        recorded_at = (
            entry.recorded_at.astimezone(UTC)
            if entry.recorded_at is not None
            else self._clock().astimezone(UTC)
        )
        audit_id = entry.audit_id if entry.audit_id is not None else uuid4()

        content_payload = build_canonical_content_payload(
            event_id=entry.event_id,
            conversation_id=clean_conversation_id,
            ingestion_event_id=entry.ingestion_event_id,
            outbox_event_id=entry.outbox_event_id,
            event_type=entry.event_type,
            actor_type=entry.actor_type.value,
            actor_reference=clean_actor_ref,
            action_category=clean_action_category,
            decision_outcome=clean_decision_outcome,
            policy_version=entry.policy_version,
            policy_set_digest=entry.policy_set_digest,
            reason_code=clean_reason_code,
            structured_evidence=sanitized_evidence,
            occurred_at=occurred_at,
            correlation_id=clean_correlation_id,
            idempotency_key=clean_idempotency_key,
        )
        payload_digest = compute_canonical_payload_digest(content_payload)

        result = await self._repo.append_audit_record(
            audit_id=audit_id,
            event_id=entry.event_id,
            conversation_id=clean_conversation_id,
            ingestion_event_id=entry.ingestion_event_id,
            outbox_event_id=entry.outbox_event_id,
            event_type=entry.event_type,
            actor_type=entry.actor_type,
            actor_reference=clean_actor_ref,
            action_category=clean_action_category,
            decision_outcome=clean_decision_outcome,
            policy_version=entry.policy_version,
            policy_set_digest=entry.policy_set_digest,
            reason_code=clean_reason_code,
            structured_evidence=sanitized_evidence,
            occurred_at=occurred_at,
            recorded_at=recorded_at,
            correlation_id=clean_correlation_id,
            idempotency_key=clean_idempotency_key,
            canonical_payload_digest=payload_digest,
            session=session,
        )

        safe_log = redact_sensitive_fields(
            {
                "audit_id": str(result.record.audit_id),
                "chain_sequence": result.record.chain_sequence,
                "event_type": result.record.event_type.value,
                "reason_code": result.record.reason_code,
                "deduplicated": result.deduplicated,
            }
        )
        _logger.info("audit_record_persisted %s", safe_log)
        return result

    async def get_conversation_audit_trail(
        self, conversation_id: str
    ) -> tuple[DurableAuditRecord, ...]:
        """Return ordered audit records for conversation_id."""
        clean_id = sanitize_identifier(
            conversation_id,
            field_name="conversation_id",
            max_length=128,
        )
        return await self._repo.list_by_conversation_id(clean_id)

    async def get_correlation_audit_trail(
        self, correlation_id: str
    ) -> tuple[DurableAuditRecord, ...]:
        """Return ordered audit records matching correlation_id."""
        clean_id = sanitize_identifier(
            correlation_id,
            field_name="correlation_id",
            max_length=128,
        )
        return await self._repo.list_by_correlation_id(clean_id)

    async def verify_chain(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> AuditChainVerificationReport:
        """Verify full chain or checkpoint slice cleanly and return sanitized report."""
        now_utc = self._clock().astimezone(UTC)
        start_seq = 1 if from_sequence is None else from_sequence
        if start_seq < 1:
            raise ValueError("from_sequence must be >= 1.")

        if start_seq == 1:
            anchor_hash = GENESIS_HASH
        else:
            prev_hash = await self._repo.get_record_hash_by_sequence(start_seq - 1)
            if prev_hash is None:
                return AuditChainVerificationReport(
                    valid=False,
                    checked_records=0,
                    start_sequence=start_seq,
                    end_sequence=None,
                    expected_anchor_hash=GENESIS_HASH,
                    latest_hash=GENESIS_HASH,
                    first_invalid=AuditChainInvalidEntry(
                        audit_id=None,
                        chain_sequence=start_seq - 1,
                        reason_code=AuditChainFailureReason.SEQUENCE_GAP,
                        detail=(
                            f"Missing checkpoint anchor record at chain_sequence {start_seq - 1}."
                        ),
                    ),
                    verified_at=now_utc,
                )
            anchor_hash = prev_hash

        total_checked = 0
        expected_seq = start_seq
        expected_anchor = anchor_hash
        overall_start_seq: int | None = None
        overall_end_seq: int | None = None
        latest_hash = anchor_hash
        exhausted_records = False

        while True:
            if limit is not None:
                remaining = limit - total_checked
                if remaining <= 0:
                    break
                batch_limit = min(_VERIFY_PAGE_SIZE, remaining)
            else:
                batch_limit = _VERIFY_PAGE_SIZE

            page = await self._repo.list_chain_records(
                from_sequence=expected_seq,
                limit=batch_limit,
            )
            if not page:
                exhausted_records = True
                break

            page_report = verify_audit_chain(
                page,
                expected_anchor_hash=expected_anchor,
                expected_start_sequence=expected_seq,
                verified_at=now_utc,
            )
            if not page_report.valid:
                first_invalid = page_report.first_invalid
                if first_invalid is not None and total_checked > 0:
                    if first_invalid.reason_code == AuditChainFailureReason.ANCHOR_HASH_MISMATCH:
                        first_invalid = AuditChainInvalidEntry(
                            audit_id=first_invalid.audit_id,
                            chain_sequence=first_invalid.chain_sequence,
                            reason_code=AuditChainFailureReason.PREVIOUS_HASH_MISMATCH,
                            detail=first_invalid.detail,
                        )
                    elif (
                        first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_OUT_OF_ORDER
                        and page[0].chain_sequence == expected_seq - 1
                    ):
                        first_invalid = AuditChainInvalidEntry(
                            audit_id=first_invalid.audit_id,
                            chain_sequence=first_invalid.chain_sequence,
                            reason_code=AuditChainFailureReason.DUPLICATE_SEQUENCE,
                            detail=first_invalid.detail,
                        )
                return AuditChainVerificationReport(
                    valid=False,
                    checked_records=total_checked + page_report.checked_records,
                    start_sequence=(
                        overall_start_seq
                        if overall_start_seq is not None
                        else page_report.start_sequence
                    ),
                    end_sequence=(
                        page_report.end_sequence
                        if page_report.end_sequence is not None
                        else overall_end_seq
                    ),
                    expected_anchor_hash=anchor_hash,
                    latest_hash=(
                        page_report.latest_hash if page_report.checked_records > 0 else latest_hash
                    ),
                    first_invalid=first_invalid,
                    verified_at=now_utc,
                )

            total_checked += page_report.checked_records
            if overall_start_seq is None:
                overall_start_seq = page_report.start_sequence
            overall_end_seq = page_report.end_sequence
            latest_hash = page_report.latest_hash
            if page_report.end_sequence is not None:
                expected_seq = page_report.end_sequence + 1
            expected_anchor = latest_hash

            if len(page) < batch_limit:
                exhausted_records = True
                break

        report = AuditChainVerificationReport(
            valid=True,
            checked_records=total_checked,
            start_sequence=(overall_start_seq if overall_start_seq is not None else start_seq),
            end_sequence=overall_end_seq,
            expected_anchor_hash=anchor_hash,
            latest_hash=latest_hash,
            first_invalid=None,
            verified_at=now_utc,
        )

        head_state: AuditChainHeadState | None = await self._repo.get_chain_head()
        if head_state is None:
            return AuditChainVerificationReport(
                valid=False,
                checked_records=report.checked_records,
                start_sequence=report.start_sequence,
                end_sequence=report.end_sequence,
                expected_anchor_hash=report.expected_anchor_hash,
                latest_hash=report.latest_hash,
                first_invalid=AuditChainInvalidEntry(
                    audit_id=None,
                    chain_sequence=None,
                    reason_code=AuditChainFailureReason.CHAIN_HEAD_MISMATCH,
                    detail="Persisted global audit_chain_head record is missing.",
                ),
                verified_at=now_utc,
            )

        observed_end_seq = report.end_sequence if report.end_sequence is not None else 0
        is_unbounded_to_end = limit is None
        is_full_chain = start_seq == 1 and is_unbounded_to_end
        verified_to_tail = is_unbounded_to_end or exhausted_records

        if verified_to_tail:
            if report.checked_records == 0 and head_state.head_sequence >= start_seq:
                return AuditChainVerificationReport(
                    valid=False,
                    checked_records=0,
                    start_sequence=start_seq,
                    end_sequence=None,
                    expected_anchor_hash=anchor_hash,
                    latest_hash=report.latest_hash,
                    first_invalid=AuditChainInvalidEntry(
                        audit_id=None,
                        chain_sequence=start_seq,
                        reason_code=AuditChainFailureReason.TRAILING_RECORDS_MISSING,
                        detail=(
                            f"Chain head reports head_sequence={head_state.head_sequence}, "
                            f"but no records exist at or after sequence={start_seq}."
                        ),
                    ),
                    verified_at=now_utc,
                )
            if head_state.head_sequence > observed_end_seq:
                return AuditChainVerificationReport(
                    valid=False,
                    checked_records=report.checked_records,
                    start_sequence=report.start_sequence,
                    end_sequence=report.end_sequence,
                    expected_anchor_hash=report.expected_anchor_hash,
                    latest_hash=report.latest_hash,
                    first_invalid=AuditChainInvalidEntry(
                        audit_id=None,
                        chain_sequence=observed_end_seq + 1,
                        reason_code=AuditChainFailureReason.TRAILING_RECORDS_MISSING,
                        detail=(
                            f"Chain head reports head_sequence={head_state.head_sequence}, "
                            f"but persisted audit records end at sequence={observed_end_seq}."
                        ),
                    ),
                    verified_at=now_utc,
                )

        if is_full_chain:
            if head_state.head_sequence != observed_end_seq:
                return AuditChainVerificationReport(
                    valid=False,
                    checked_records=report.checked_records,
                    start_sequence=report.start_sequence,
                    end_sequence=report.end_sequence,
                    expected_anchor_hash=report.expected_anchor_hash,
                    latest_hash=report.latest_hash,
                    first_invalid=AuditChainInvalidEntry(
                        audit_id=None,
                        chain_sequence=observed_end_seq,
                        reason_code=AuditChainFailureReason.CHAIN_HEAD_MISMATCH,
                        detail=(
                            f"Chain head sequence {head_state.head_sequence} does not match "
                            f"observed end sequence {observed_end_seq}."
                        ),
                    ),
                    verified_at=now_utc,
                )
            if not hmac.compare_digest(head_state.head_hash, report.latest_hash):
                return AuditChainVerificationReport(
                    valid=False,
                    checked_records=report.checked_records,
                    start_sequence=report.start_sequence,
                    end_sequence=report.end_sequence,
                    expected_anchor_hash=report.expected_anchor_hash,
                    latest_hash=report.latest_hash,
                    first_invalid=AuditChainInvalidEntry(
                        audit_id=None,
                        chain_sequence=observed_end_seq if observed_end_seq > 0 else None,
                        reason_code=AuditChainFailureReason.CHAIN_HEAD_MISMATCH,
                        detail=(
                            "Persisted audit_chain_head.head_hash does not match "
                            "the verified tail record hash."
                        ),
                    ),
                    verified_at=now_utc,
                )
            return report

        if (
            report.checked_records > 0
            and head_state.head_sequence == observed_end_seq
            and not hmac.compare_digest(head_state.head_hash, report.latest_hash)
        ):
            return AuditChainVerificationReport(
                valid=False,
                checked_records=report.checked_records,
                start_sequence=report.start_sequence,
                end_sequence=report.end_sequence,
                expected_anchor_hash=report.expected_anchor_hash,
                latest_hash=report.latest_hash,
                first_invalid=AuditChainInvalidEntry(
                    audit_id=None,
                    chain_sequence=observed_end_seq,
                    reason_code=AuditChainFailureReason.CHAIN_HEAD_MISMATCH,
                    detail=(
                        "Persisted audit_chain_head.head_hash does not match "
                        "the verified tail record hash."
                    ),
                ),
                verified_at=now_utc,
            )

        return report
