"""Application service orchestrating validation, normalization, and durable ingestion."""

import logging
from datetime import UTC, datetime
from uuid import uuid4

from sentinelvoice.domain.errors import MissingIdempotencyKeyError, PermanentValidationError
from sentinelvoice.ingestion.interfaces import IngestionReceipt, RawConversationPayload
from sentinelvoice.normalization.interfaces import EventNormalizerProtocol
from sentinelvoice.observability.logging import redact_sensitive_fields
from sentinelvoice.persistence.interfaces import IngestionRepositoryProtocol

_logger = logging.getLogger("sentinelvoice.ingestion")


class EventIngestionService:
    """Coordinates deterministic normalization and atomic PostgreSQL persistence."""

    def __init__(
        self,
        *,
        normalizer: EventNormalizerProtocol,
        repository: IngestionRepositoryProtocol,
        max_transcript_turns: int,
    ) -> None:
        self._normalizer = normalizer
        self._repository = repository
        self._max_transcript_turns = max_transcript_turns

    async def ingest(
        self,
        *,
        idempotency_key: str,
        payload: RawConversationPayload,
    ) -> IngestionReceipt:
        """Validate bounds, normalize event, compute digest, and persist atomically."""
        clean_key = idempotency_key.strip()
        if not clean_key:
            raise MissingIdempotencyKeyError()
        if len(clean_key) > 256:
            raise PermanentValidationError(
                "X-Idempotency-Key exceeds maximum length of 256 characters.",
                error_code="VALIDATION_ERROR",
            )

        if len(payload.turns) > self._max_transcript_turns:
            raise PermanentValidationError(
                f"Transcript turns ({len(payload.turns)}) exceed maximum allowed "
                f"({self._max_transcript_turns}).",
                error_code="VALIDATION_ERROR",
            )

        payload_digest = self._normalizer.compute_canonical_digest(payload)
        event_id = uuid4()
        outbox_id = uuid4()
        received_at_utc = datetime.now(UTC)

        normalized = self._normalizer.normalize(
            event_id=event_id,
            idempotency_key=clean_key,
            payload_digest=payload_digest,
            received_at_utc=received_at_utc,
            raw=payload,
        )

        receipt = await self._repository.persist_event_and_outbox(
            event=normalized,
            outbox_id=outbox_id,
        )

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
