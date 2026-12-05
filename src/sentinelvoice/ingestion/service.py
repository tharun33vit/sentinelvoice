"""Application service orchestrating validation, normalization, and durable ingestion."""

from __future__ import annotations

import hashlib
import json
import logging
import unicodedata
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import uuid4

from sentinelvoice.audit.models import (
    AuditActorType,
    AuditEntryInput,
    AuditEventCategory,
)
from sentinelvoice.domain.errors import (
    AuditConflictError,
    AuditPersistenceError,
    AuditSanitizationError,
    DatabaseUnavailableError,
    IdempotencyConflictError,
    MissingIdempotencyKeyError,
    PermanentValidationError,
    SentinelVoiceError,
)
from sentinelvoice.normalization.interfaces import EventNormalizerProtocol
from sentinelvoice.observability.logging import redact_sensitive_fields

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from sentinelvoice.audit.interfaces import AuditTrailServiceProtocol
    from sentinelvoice.ingestion.interfaces import IngestionReceipt, RawConversationPayload
    from sentinelvoice.persistence.interfaces import (
        IngestionRepositoryProtocol,
        UnitOfWorkProtocol,
    )

_logger = logging.getLogger("sentinelvoice.ingestion")


_DISALLOWED_KEY_FORMAT_CHARS = frozenset(
    {
        "\u200b",
        "\u200c",
        "\u200d",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    }
)


def _canonical_source_key_digest(source_system: str, clean_key: str) -> str:
    """Hash [source_system, clean_key] via canonical JSON to avoid delimiter collisions."""
    encoded = json.dumps(
        [source_system, clean_key],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _has_disallowed_key_chars(value: str) -> bool:
    """Detect NUL bytes, unpaired surrogates, control characters, and BiDi format spoofing chars."""
    for ch in value:
        code = ord(ch)
        if code == 0 or (0xD800 <= code <= 0xDFFF):
            return True
        if ch in _DISALLOWED_KEY_FORMAT_CHARS or unicodedata.category(ch).startswith("C"):
            return True
    return False


class EventIngestionService:
    """Coordinates deterministic normalization and atomic ingestion + audit persistence."""

    def __init__(
        self,
        *,
        normalizer: EventNormalizerProtocol,
        repository: IngestionRepositoryProtocol,
        max_transcript_turns: int,
        audit_service: AuditTrailServiceProtocol | None = None,
        unit_of_work: UnitOfWorkProtocol | None = None,
    ) -> None:
        self._normalizer = normalizer
        self._repository = repository
        self._max_transcript_turns = max_transcript_turns
        self._audit_service = audit_service
        self._uow = unit_of_work

    def _require_audit_service(self) -> AuditTrailServiceProtocol:
        if self._audit_service is None:
            raise AuditPersistenceError(
                "Audit service is required for safety-critical event ingestion.",
                error_code="AUDIT_SERVICE_NOT_CONFIGURED",
            )
        return self._audit_service

    def _require_unit_of_work(self) -> UnitOfWorkProtocol:
        if self._uow is None:
            raise AuditPersistenceError(
                "Unit of work is required for atomic ingestion and audit persistence.",
                error_code="UNIT_OF_WORK_NOT_CONFIGURED",
            )
        return self._uow

    async def _record_acceptance_audit(
        self,
        *,
        audit_service: AuditTrailServiceProtocol,
        entry: AuditEntryInput,
        session: AsyncSession,
    ) -> None:
        """Persist safety-critical INGESTION_ACCEPTED record fail-closed."""
        try:
            await audit_service.record_event(entry, session=session)
        except (
            AuditPersistenceError,
            AuditConflictError,
            AuditSanitizationError,
            DatabaseUnavailableError,
        ):
            raise
        except Exception as exc:
            raise AuditPersistenceError(
                f"Safety-critical ingestion audit persistence failed ({type(exc).__name__}).",
                error_code="AUDIT_PERSISTENCE_ERROR",
            ) from exc

    async def _emit_rejection_audit_best_effort(
        self,
        *,
        source_system: str,
        conversation_id: str | None,
        clean_key: str,
        reason_code: str,
        occurred_at: datetime,
    ) -> None:
        """Operational best-effort audit logging for rejected ingestion payloads."""
        if self._audit_service is None:
            return
        event_uuid = uuid4()
        key_digest = _canonical_source_key_digest(source_system, clean_key or str(event_uuid))
        try:
            await self._audit_service.record_event(
                AuditEntryInput(
                    event_id=event_uuid,
                    conversation_id=conversation_id,
                    event_type=AuditEventCategory.INGESTION_REJECTED,
                    actor_type=AuditActorType.INGESTION_GATEWAY,
                    actor_reference=source_system[:128] or "ingestion_gateway",
                    reason_code=reason_code,
                    structured_evidence={
                        "source_system": source_system,
                        "reason_code": reason_code,
                    },
                    occurred_at=occurred_at,
                    correlation_id=conversation_id or str(event_uuid),
                    idempotency_key=f"ingest-reject:{key_digest}:{event_uuid}",
                )
            )
        except SentinelVoiceError:
            _logger.warning(
                "audit_operational_ingestion_rejected_emit_failed reason=%s", reason_code
            )

    async def ingest(
        self,
        *,
        idempotency_key: str,
        payload: RawConversationPayload,
    ) -> IngestionReceipt:
        """Validate bounds, normalize event, and atomically persist event + audit record."""
        audit_service = self._require_audit_service()
        uow = self._require_unit_of_work()
        received_at_utc = datetime.now(UTC)
        clean_key = idempotency_key.strip()
        if not clean_key:
            await self._emit_rejection_audit_best_effort(
                source_system=payload.source_system,
                conversation_id=payload.conversation_id,
                clean_key="",
                reason_code="MISSING_IDEMPOTENCY_KEY",
                occurred_at=received_at_utc,
            )
            raise MissingIdempotencyKeyError()
        if len(clean_key) > 256:
            await self._emit_rejection_audit_best_effort(
                source_system=payload.source_system,
                conversation_id=payload.conversation_id,
                clean_key=clean_key,
                reason_code="IDEMPOTENCY_KEY_TOO_LONG",
                occurred_at=received_at_utc,
            )
            raise PermanentValidationError(
                "X-Idempotency-Key exceeds maximum length of 256 characters.",
                error_code="VALIDATION_ERROR",
            )
        if _has_disallowed_key_chars(clean_key):
            await self._emit_rejection_audit_best_effort(
                source_system=payload.source_system,
                conversation_id=payload.conversation_id,
                clean_key="",
                reason_code="INVALID_IDEMPOTENCY_KEY_CHARS",
                occurred_at=received_at_utc,
            )
            raise PermanentValidationError(
                "X-Idempotency-Key contains disallowed control or format characters.",
                error_code="INVALID_CONTROL_CHARACTER",
            )

        if len(payload.turns) > self._max_transcript_turns:
            await self._emit_rejection_audit_best_effort(
                source_system=payload.source_system,
                conversation_id=payload.conversation_id,
                clean_key=clean_key,
                reason_code="MAX_TRANSCRIPT_TURNS_EXCEEDED",
                occurred_at=received_at_utc,
            )
            raise PermanentValidationError(
                f"Transcript turns ({len(payload.turns)}) exceed maximum allowed "
                f"({self._max_transcript_turns}).",
                error_code="VALIDATION_ERROR",
            )

        try:
            payload_digest = self._normalizer.compute_canonical_digest(payload)
            event_id = uuid4()
            outbox_id = uuid4()

            normalized = self._normalizer.normalize(
                event_id=event_id,
                idempotency_key=clean_key,
                payload_digest=payload_digest,
                received_at_utc=received_at_utc,
                raw=payload,
            )
        except PermanentValidationError as exc:
            await self._emit_rejection_audit_best_effort(
                source_system=payload.source_system,
                conversation_id=payload.conversation_id,
                clean_key=clean_key,
                reason_code=exc.error_code,
                occurred_at=received_at_utc,
            )
            raise

        async def _persist_and_audit(session: AsyncSession) -> IngestionReceipt:
            try:
                inner_receipt = await self._repository.persist_event_and_outbox(
                    event=normalized,
                    outbox_id=outbox_id,
                    session=session,
                )
            except IdempotencyConflictError as exc:
                await self._emit_rejection_audit_best_effort(
                    source_system=payload.source_system,
                    conversation_id=payload.conversation_id,
                    clean_key=clean_key,
                    reason_code=exc.error_code,
                    occurred_at=received_at_utc,
                )
                raise

            if not inner_receipt.deduplicated:
                await self._record_acceptance_audit(
                    audit_service=audit_service,
                    entry=AuditEntryInput(
                        event_id=inner_receipt.event_id,
                        conversation_id=inner_receipt.conversation_id,
                        ingestion_event_id=inner_receipt.event_id,
                        outbox_event_id=inner_receipt.outbox_event_id,
                        event_type=AuditEventCategory.INGESTION_ACCEPTED,
                        actor_type=AuditActorType.EXTERNAL_SYSTEM,
                        actor_reference=normalized.source_system,
                        reason_code="INGESTION_ACCEPTED",
                        structured_evidence={
                            "source_system": normalized.source_system,
                            "payload_digest": inner_receipt.payload_digest,
                            "turn_count": len(normalized.turns),
                        },
                        occurred_at=normalized.occurred_at_utc,
                        correlation_id=inner_receipt.conversation_id,
                        idempotency_key=(
                            f"ingest-accepted:"
                            f"{_canonical_source_key_digest(normalized.source_system, clean_key)}"
                        ),
                    ),
                    session=session,
                )
            return inner_receipt

        async with uow.transaction() as session:
            receipt = await _persist_and_audit(session)

        safe_context = redact_sensitive_fields(
            {
                "event_id": str(receipt.event_id),
                "conversation_id": receipt.conversation_id,
                "event_type": receipt.event_type.value,
                "deduplicated": receipt.deduplicated,
                "status": receipt.status.value,
            }
        )
        _logger.info("event_ingested %s", safe_context)
        return receipt
