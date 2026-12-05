"""OutboxEventHandlerProtocol adapter routing ingested events into conversation state."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import NAMESPACE_DNS, uuid5

from pydantic import ValidationError

from sentinelvoice.domain.errors import (
    AuditConflictError,
    AuditPersistenceError,
    AuditSanitizationError,
    ConversationNotFoundError,
    DatabaseUnavailableError,
    InvalidConversationTransitionError,
    InvariantViolationError,
    PermanentHandlerError,
    RetryableHandlerError,
    StateVersionConflictError,
    TurnOrderingError,
)
from sentinelvoice.domain.models import EventType, NormalizedConversationEvent, OutboxRecord
from sentinelvoice.invariant_engine.interfaces import ConversationStateServiceProtocol
from sentinelvoice.invariant_engine.models import (
    ConversationState,
    ConversationTransitionRequest,
    TrustedSignalSource,
    TrustedStateSignals,
)

if TYPE_CHECKING:
    from sentinelvoice.persistence.interfaces import (
        ProcessingReceiptRepositoryProtocol,
        UnitOfWorkProtocol,
    )

# Deterministic UUIDv5 namespace for synthesizing idempotent CREATED bootstrap event IDs
_CREATED_BOOTSTRAP_NS = uuid5(
    namespace=NAMESPACE_DNS,
    name="sentinelvoice.conversation.bootstrap",
)


def _default_utc_clock() -> datetime:
    return datetime.now(UTC)


class ConversationOutboxHandler:
    """At-least-once outbox handler enforcing conversation state, invariants, and receipts.

    Untrusted ingestion metadata never grants caller_verified, disclosure_provided,
    or explicit_confirmation flags.
    """

    def __init__(
        self,
        state_service: ConversationStateServiceProtocol,
        *,
        receipt_repository: ProcessingReceiptRepositoryProtocol | None = None,
        unit_of_work: UnitOfWorkProtocol | None = None,
        handler_name: str = "conversation_outbox_handler",
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._state_service = state_service
        self._receipt_repository = receipt_repository
        self._uow = unit_of_work
        self._handler_name = handler_name
        self._clock: Callable[[], datetime] = clock if clock is not None else _default_utc_clock

    def _require_receipt_repository(self) -> ProcessingReceiptRepositoryProtocol:
        if self._receipt_repository is None:
            raise AuditPersistenceError(
                "Processing receipt repository is required for durable outbox handling.",
                error_code="RECEIPT_REPOSITORY_NOT_CONFIGURED",
            )
        return self._receipt_repository

    def _require_unit_of_work(self) -> UnitOfWorkProtocol:
        if self._uow is None:
            raise AuditPersistenceError(
                "Unit of work is required for atomic conversation and receipt persistence.",
                error_code="UNIT_OF_WORK_NOT_CONFIGURED",
            )
        return self._uow

    async def handle(self, event: OutboxRecord) -> None:
        """Translate a claimed outbox event into atomic state, audit, and receipt writes."""
        try:
            normalized = NormalizedConversationEvent.model_validate(event.payload)
            turn_indices = tuple(turn.turn_index for turn in normalized.turns)
            receipt_repo = self._require_receipt_repository()
            uow = self._require_unit_of_work()

            async with uow.transaction() as session:
                existing = await self._state_service.get_conversation(
                    normalized.conversation_id,
                    session=session,
                )
                if existing is None and normalized.event_type == EventType.CONVERSATION_STARTED:
                    bootstrap_id = uuid5(_CREATED_BOOTSTRAP_NS, normalized.conversation_id)
                    await self._state_service.process_transition(
                        ConversationTransitionRequest(
                            conversation_id=normalized.conversation_id,
                            agent_id=normalized.agent_id,
                            triggering_event_id=bootstrap_id,
                            target_state=ConversationState.CREATED,
                            transition_reason_code="CONVERSATION_STARTED",
                            occurred_at_utc=normalized.occurred_at_utc,
                            kind="create",
                        ),
                        session=session,
                    )

                target_state, reason_code, signals = _map_event_to_transition(normalized.event_type)
                await self._state_service.process_transition(
                    ConversationTransitionRequest(
                        conversation_id=normalized.conversation_id,
                        agent_id=normalized.agent_id,
                        triggering_event_id=normalized.event_id,
                        target_state=target_state,
                        transition_reason_code=reason_code,
                        turn_indices=turn_indices,
                        trusted_signals=signals,
                        occurred_at_utc=normalized.occurred_at_utc,
                        kind="advance",
                    ),
                    session=session,
                )

                await receipt_repo.record_receipt_idempotent(
                    ingestion_event_id=event.ingestion_event_id,
                    outbox_event_id=event.id,
                    handler_name=self._handler_name,
                    processed_at=self._clock(),
                    session=session,
                )
        except ValidationError as exc:
            # Never pass Pydantic str(exc), which may echo raw input values from event.payload.
            raise PermanentHandlerError(
                "Outbox event payload failed domain schema validation.",
                error_code="INVALID_OUTBOX_PAYLOAD",
            ) from exc
        except (StateVersionConflictError, DatabaseUnavailableError, AuditPersistenceError) as exc:
            raise RetryableHandlerError(
                f"Retryable state/audit/receipt failure: {exc.error_code}.",
                error_code=exc.error_code,
            ) from exc
        except (
            ConversationNotFoundError,
            InvalidConversationTransitionError,
            TurnOrderingError,
            InvariantViolationError,
            AuditConflictError,
            AuditSanitizationError,
        ) as exc:
            raise PermanentHandlerError(str(exc), error_code=exc.error_code) from exc


def _map_event_to_transition(
    event_type: EventType,
) -> tuple[ConversationState, str, TrustedStateSignals | None]:
    """Map EventType to target lifecycle state without granting verification/consent."""
    if event_type == EventType.CONVERSATION_STARTED:
        return ConversationState.ACTIVE, "CONVERSATION_ACTIVATED", None
    if event_type == EventType.CONVERSATION_TURN:
        return ConversationState.ACTIVE, "CONVERSATION_TURN_PROCESSED", None
    if event_type == EventType.CONVERSATION_ESCALATED:
        return (
            ConversationState.ESCALATION_PENDING,
            "CONVERSATION_ESCALATED",
            TrustedStateSignals(
                signal_source=TrustedSignalSource.TRUSTED_PLATFORM_EVENT,
                escalation_requested=True,
            ),
        )
    return ConversationState.COMPLETED, "CONVERSATION_COMPLETED", None
