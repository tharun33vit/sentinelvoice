"""OutboxEventHandlerProtocol adapter routing ingested events into conversation state."""

from uuid import NAMESPACE_DNS, uuid5

from sentinelvoice.domain.errors import (
    ConversationNotFoundError,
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

# Deterministic UUIDv5 namespace for synthesizing idempotent CREATED bootstrap event IDs
_CREATED_BOOTSTRAP_NS = uuid5(
    namespace=NAMESPACE_DNS,
    name="sentinelvoice.conversation.bootstrap",
)


class ConversationOutboxHandler:
    """At-least-once outbox handler enforcing conversation state & invariants.

    Untrusted ingestion metadata never grants caller_verified, disclosure_provided,
    or explicit_confirmation flags.
    """

    def __init__(self, state_service: ConversationStateServiceProtocol) -> None:
        self._state_service = state_service

    async def handle(self, event: OutboxRecord) -> None:
        """Translate a claimed outbox event into deterministic conversation transitions."""
        normalized = NormalizedConversationEvent.model_validate(event.payload)
        turn_indices = tuple(turn.turn_index for turn in normalized.turns)

        try:
            existing = await self._state_service.get_conversation(normalized.conversation_id)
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
                    )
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
                )
            )
        except StateVersionConflictError as exc:
            raise RetryableHandlerError(
                "Concurrent conversation state_version conflict.",
                error_code=exc.error_code,
            ) from exc
        except (
            ConversationNotFoundError,
            InvalidConversationTransitionError,
            TurnOrderingError,
            InvariantViolationError,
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
