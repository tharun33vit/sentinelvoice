"""Unit tests for event schema validation, Unicode NFC normalization, and digesting."""

from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from sentinelvoice.api.routes import _parse_and_validate_payload
from sentinelvoice.domain.errors import (
    IdempotencyConflictError,
    MissingIdempotencyKeyError,
    PayloadTooLargeError,
    PermanentValidationError,
    UnsupportedEventTypeError,
)
from sentinelvoice.domain.models import EventStatus, EventType, NormalizedConversationEvent
from sentinelvoice.ingestion.interfaces import IngestionReceipt, RawConversationPayload
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer


def _sample_raw_dict() -> dict[str, object]:
    return {
        "source_system": "voice-gateway-us",
        "conversation_id": "conv-9001",
        "agent_id": "agent-finance-01",
        "event_type": "conversation.completed",
        "occurred_at": "2026-12-04T05:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "What is my balance?",
                "timestamp_utc": "2026-12-04T04:59:50Z",
            },
            {
                "turn_index": 1,
                "speaker": "agent",
                "text": "Your due amount is $1,250.50 (100%).",
                "timestamp_utc": "2026-12-04T04:59:58Z",
            },
        ],
        "metadata": {"region": "us-east", "sample_rate": 16000},
    }


@pytest.mark.unit
def test_valid_raw_event_schema() -> None:
    """Valid payload parses cleanly into RawConversationPayload."""
    payload = RawConversationPayload.model_validate(_sample_raw_dict())
    assert payload.event_type == EventType.CONVERSATION_COMPLETED
    assert len(payload.turns) == 2


@pytest.mark.unit
def test_invalid_schema_missing_fields_and_extra_fields() -> None:
    """Missing required fields or unexpected extra fields must fail validation."""
    missing = _sample_raw_dict()
    del missing["conversation_id"]
    with pytest.raises(ValidationError):
        RawConversationPayload.model_validate(missing)

    extra = _sample_raw_dict()
    extra["unexpected_field"] = "forbidden"
    with pytest.raises(ValidationError):
        RawConversationPayload.model_validate(extra)


@pytest.mark.unit
def test_naive_timestamps_are_rejected() -> None:
    """Timestamps without timezone offsets must be rejected as ambiguous."""
    raw = _sample_raw_dict()
    raw["occurred_at"] = "2026-12-04T05:00:00"
    with pytest.raises(ValidationError, match="timezone-aware"):
        RawConversationPayload.model_validate(raw)

    raw2 = _sample_raw_dict()
    turns = list(raw2["turns"])  # type: ignore[arg-type]
    turns[0] = {
        "turn_index": 0,
        "speaker": "caller",
        "text": "Hello",
        "timestamp_utc": "2026-12-04T05:00:00",
    }
    raw2["turns"] = turns
    with pytest.raises(ValidationError, match="timezone-aware"):
        RawConversationPayload.model_validate(raw2)


@pytest.mark.unit
def test_unicode_nfc_preserves_financial_amounts_and_evidence() -> None:
    """NFC normalizes decomposed accents without NFKC-mangling symbols or amounts."""
    normalizer = DeterministicEventNormalizer()
    raw_dict = _sample_raw_dict()
    raw_dict["turns"] = [
        {
            "turn_index": 0,
            "speaker": "agent",
            # Decomposed 'Cafe\u0301' + financial amount + superscript (must NOT become '2')
            "text": "Cafe\u0301 charge is $1,250.50\u00b2 and \u20b9500.",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    payload = RawConversationPayload.model_validate(raw_dict)
    digest = normalizer.compute_canonical_digest(payload)
    normalized = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="idem-nfc-1",
        payload_digest=digest,
        received_at_utc=datetime.now(UTC),
        raw=payload,
    )
    turn = normalized.turns[0]
    assert turn.text == "Café charge is $1,250.50² and ₹500."
    assert "$1,250.50²" in turn.text
    assert turn.original_text == "Cafe\u0301 charge is $1,250.50\u00b2 and \u20b9500."


@pytest.mark.unit
def test_control_character_handling_and_null_rejection() -> None:
    """Disallowed BiDi/zero-width chars are stripped while NUL bytes are rejected."""
    normalizer = DeterministicEventNormalizer()
    raw_dict = _sample_raw_dict()
    raw_dict["turns"] = [
        {
            "turn_index": 0,
            "speaker": "caller",
            "text": "Approve\u202e \u200btransfer now",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    payload = RawConversationPayload.model_validate(raw_dict)
    digest = normalizer.compute_canonical_digest(payload)
    normalized = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="idem-ctrl-1",
        payload_digest=digest,
        received_at_utc=datetime.now(UTC),
        raw=payload,
    )
    assert normalized.turns[0].text == "Approve transfer now"
    assert normalized.turns[0].control_chars_stripped == 2
    assert "\u202e" in normalized.turns[0].original_text

    # NUL byte must be rejected outright
    raw_null = _sample_raw_dict()
    raw_null["turns"] = [
        {
            "turn_index": 0,
            "speaker": "caller",
            "text": "bad\x00input",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    payload_null = RawConversationPayload.model_validate(raw_null)
    with pytest.raises(PermanentValidationError) as exc_info:
        normalizer.compute_canonical_digest(payload_null)
    assert exc_info.value.error_code == "INVALID_CONTROL_CHARACTER"


@pytest.mark.unit
def test_digest_determinism_across_equivalent_representations() -> None:
    """Equivalent timezone offsets and reordered turns/metadata yield identical digests."""
    normalizer = DeterministicEventNormalizer()
    ist = timezone(timedelta(hours=5, minutes=30))

    raw_a = RawConversationPayload.model_validate(_sample_raw_dict())

    raw_b_dict = _sample_raw_dict()
    raw_b_dict["occurred_at"] = datetime(2026, 12, 4, 10, 30, 0, tzinfo=ist).isoformat()
    raw_b_dict["turns"] = list(reversed(raw_b_dict["turns"]))  # type: ignore[arg-type]
    raw_b_dict["metadata"] = {"sample_rate": 16000, "region": "us-east"}
    raw_b = RawConversationPayload.model_validate(raw_b_dict)

    assert normalizer.compute_canonical_digest(raw_a) == normalizer.compute_canonical_digest(raw_b)

    # Changing a single digit in financial amount must alter digest
    raw_c_dict = _sample_raw_dict()
    turns_c = list(raw_c_dict["turns"])  # type: ignore[arg-type]
    turns_c[1] = {
        "turn_index": 1,
        "speaker": "agent",
        "text": "Your due amount is $1,250.51 (100%).",
        "timestamp_utc": "2026-12-04T04:59:58Z",
    }
    raw_c_dict["turns"] = turns_c
    raw_c = RawConversationPayload.model_validate(raw_c_dict)
    assert normalizer.compute_canonical_digest(raw_a) != normalizer.compute_canonical_digest(raw_c)


@pytest.mark.unit
def test_digest_rejects_nonfinite_floats_and_accepts_finite_floats() -> None:
    """Canonical digester rejects NaN/Inf floats while keeping finite float determinism."""
    normalizer = DeterministicEventNormalizer()

    finite_a = _sample_raw_dict()
    finite_a["metadata"] = {"confidence": 0.95, "sample_rate": 16000}
    finite_b = _sample_raw_dict()
    finite_b["metadata"] = {"sample_rate": 16000, "confidence": 0.95}
    assert normalizer.compute_canonical_digest(
        RawConversationPayload.model_validate(finite_a)
    ) == normalizer.compute_canonical_digest(RawConversationPayload.model_validate(finite_b))

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        bad_dict = _sample_raw_dict()
        bad_dict["metadata"] = {"confidence": bad_float}
        payload = RawConversationPayload.model_validate(bad_dict)
        with pytest.raises(PermanentValidationError, match="finite"):
            normalizer.compute_canonical_digest(payload)


@pytest.mark.unit
def test_payload_size_and_unsupported_event_type_validation() -> None:
    """Oversized payloads and unsupported event types raise structured errors."""
    with pytest.raises(PayloadTooLargeError):
        _parse_and_validate_payload(raw_bytes=b"{}" * 600, max_payload_bytes=1024)

    bad_event = _sample_raw_dict()
    bad_event["event_type"] = "conversation.hacked"
    import json

    with pytest.raises(UnsupportedEventTypeError):
        _parse_and_validate_payload(
            raw_bytes=json.dumps(bad_event).encode("utf-8"),
            max_payload_bytes=10_000,
        )


class _InMemoryIngestionRepo:
    """Unit-test-only repository double (NOT a substitute for PostgreSQL integration)."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str], tuple[NormalizedConversationEvent, UUID]] = {}

    async def ping(self) -> bool:
        return True

    async def persist_event_and_outbox(
        self,
        *,
        event: NormalizedConversationEvent,
        outbox_id: UUID,
        session: object | None = None,
    ) -> IngestionReceipt:
        _ = session
        key = (event.source_system, event.idempotency_key)
        if key in self._store:
            existing, existing_outbox_id = self._store[key]
            if existing.payload_digest != event.payload_digest:
                raise IdempotencyConflictError()
            return IngestionReceipt(
                event_id=existing.event_id,
                outbox_event_id=existing_outbox_id,
                conversation_id=existing.conversation_id,
                event_type=existing.event_type,
                payload_digest=existing.payload_digest,
                status=EventStatus.PENDING,
                received_at=existing.received_at_utc,
                deduplicated=True,
            )
        self._store[key] = (event, outbox_id)
        return IngestionReceipt(
            event_id=event.event_id,
            outbox_event_id=outbox_id,
            conversation_id=event.conversation_id,
            event_type=event.event_type,
            payload_digest=event.payload_digest,
            status=EventStatus.PENDING,
            received_at=event.received_at_utc,
            deduplicated=False,
        )


@pytest.mark.unit
async def test_ingestion_service_unit_idempotency_and_bounds() -> None:
    """Service enforces missing key, turn limit, idempotent replay, and 409 conflict."""
    from datetime import UTC, datetime

    from sentinelvoice.audit import (
        GENESIS_HASH,
        AuditActorType,
        AuditEntryInput,
        AuditWriteResult,
        DurableAuditRecord,
    )

    class _NoOpAuditService:
        async def record_event(
            self, entry: AuditEntryInput, *, session: object | None = None
        ) -> AuditWriteResult:
            _ = session
            now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
            rec = DurableAuditRecord(
                audit_id=entry.event_id,
                chain_sequence=1,
                event_id=entry.event_id,
                conversation_id=entry.conversation_id,
                event_type=entry.event_type,
                actor_type=AuditActorType.EXTERNAL_SYSTEM,
                actor_reference="stub",
                reason_code=entry.reason_code,
                structured_evidence={},
                occurred_at=now,
                recorded_at=now,
                correlation_id="corr",
                idempotency_key=entry.idempotency_key,
                canonical_payload_digest="a" * 64,
                previous_hash=GENESIS_HASH,
                record_hash="b" * 64,
            )
            return AuditWriteResult(record=rec, deduplicated=False)

        async def get_conversation_audit_trail(self, conversation_id: str) -> tuple[object, ...]:
            _ = conversation_id
            return ()

        async def get_correlation_audit_trail(self, correlation_id: str) -> tuple[object, ...]:
            _ = correlation_id
            return ()

        async def verify_chain(
            self, *, from_sequence: int | None = None, limit: int | None = None
        ) -> object:
            raise NotImplementedError

    from contextlib import asynccontextmanager

    class _TestInMemoryUoW:
        @asynccontextmanager
        async def transaction(self) -> object:
            yield None

    service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=_InMemoryIngestionRepo(),
        max_transcript_turns=2,
        audit_service=_NoOpAuditService(),  # type: ignore[arg-type]
        unit_of_work=_TestInMemoryUoW(),  # type: ignore[arg-type]
    )
    payload = RawConversationPayload.model_validate(_sample_raw_dict())

    with pytest.raises(MissingIdempotencyKeyError):
        await service.ingest(idempotency_key="   ", payload=payload)

    first = await service.ingest(idempotency_key="key-1", payload=payload)
    assert first.deduplicated is False

    replay = await service.ingest(idempotency_key="key-1", payload=payload)
    assert replay.deduplicated is True
    assert replay.event_id == first.event_id

    altered = _sample_raw_dict()
    altered["agent_id"] = "agent-other"
    with pytest.raises(IdempotencyConflictError):
        await service.ingest(
            idempotency_key="key-1",
            payload=RawConversationPayload.model_validate(altered),
        )

    over_turns = _sample_raw_dict()
    turns_list = list(over_turns["turns"])  # type: ignore[arg-type]
    turns_list.append(
        {
            "turn_index": 2,
            "speaker": "caller",
            "text": "One turn too many.",
            "timestamp_utc": "2026-12-04T05:00:05Z",
        }
    )
    over_turns["turns"] = turns_list
    with pytest.raises(PermanentValidationError, match="exceed maximum allowed"):
        await service.ingest(
            idempotency_key="key-over-turns",
            payload=RawConversationPayload.model_validate(over_turns),
        )


@pytest.mark.unit
def test_normalizer_rejects_duplicate_turn_index_and_sorts_turns() -> None:
    """Duplicate turn_index raises AMBIGUOUS_TURN_ORDER; out-of-order turns sort ascending."""
    normalizer = DeterministicEventNormalizer()

    unordered = _sample_raw_dict()
    unordered["turns"] = [
        {
            "turn_index": 2,
            "speaker": "caller",
            "text": "Third",
            "timestamp_utc": "2026-12-04T05:00:02Z",
        },
        {
            "turn_index": 0,
            "speaker": "caller",
            "text": "First",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        },
        {
            "turn_index": 1,
            "speaker": "agent",
            "text": "Second",
            "timestamp_utc": "2026-12-04T05:00:01Z",
        },
    ]
    payload_unordered = RawConversationPayload.model_validate(unordered)
    normalized = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="sort-1",
        payload_digest=normalizer.compute_canonical_digest(payload_unordered),
        received_at_utc=datetime.now(UTC),
        raw=payload_unordered,
    )
    assert [t.turn_index for t in normalized.turns] == [0, 1, 2]
    assert [t.text for t in normalized.turns] == ["First", "Second", "Third"]

    dup = _sample_raw_dict()
    dup["turns"] = [
        {
            "turn_index": 1,
            "speaker": "caller",
            "text": "A",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        },
        {
            "turn_index": 1,
            "speaker": "agent",
            "text": "B",
            "timestamp_utc": "2026-12-04T05:00:01Z",
        },
    ]
    with pytest.raises(PermanentValidationError) as exc_info:
        normalizer.compute_canonical_digest(RawConversationPayload.model_validate(dup))
    assert exc_info.value.error_code == "AMBIGUOUS_TURN_ORDER"


@pytest.mark.unit
def test_normalizer_rejects_unicode_surrogates_and_empty_after_scrub() -> None:
    """Lone surrogates and invisible-only turn strings fail with explicit error codes."""
    normalizer = DeterministicEventNormalizer()

    from sentinelvoice.ingestion.interfaces import RawTurnInput

    surrogate_dict = _sample_raw_dict()
    surrogate_dict["turns"] = [
        {
            "turn_index": 0,
            "speaker": "caller",
            "text": "bad\ud800surrogate",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    with pytest.raises(ValidationError, match="unicode"):
        RawConversationPayload.model_validate(surrogate_dict)

    constructed_surrogate = RawConversationPayload.model_construct(
        source_system="voice-gateway-us",
        conversation_id="conv-surr",
        agent_id="agent-1",
        event_type=EventType.CONVERSATION_TURN,
        occurred_at=datetime.now(UTC),
        turns=(
            RawTurnInput.model_construct(
                turn_index=0,
                speaker="caller",
                text="bad\ud800surrogate",
                timestamp_utc=datetime.now(UTC),
            ),
        ),
        metadata={},
    )
    with pytest.raises(PermanentValidationError) as exc_surrogate:
        normalizer.compute_canonical_digest(constructed_surrogate)
    assert exc_surrogate.value.error_code == "INVALID_UNICODE_ENCODING"

    invisible_dict = _sample_raw_dict()
    invisible_dict["turns"] = [
        {
            "turn_index": 0,
            "speaker": "caller",
            "text": "\u202e\u200b\ufeff  ",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    with pytest.raises(PermanentValidationError) as exc_empty:
        normalizer.compute_canonical_digest(RawConversationPayload.model_validate(invisible_dict))
    assert exc_empty.value.error_code == "EMPTY_NORMALIZED_TEXT"


@pytest.mark.unit
def test_normalizer_unicode_edge_cases_and_identifier_checks() -> None:
    """Line endings normalize, NFC preserves symbols/fractions, and blank IDs fail."""
    normalizer = DeterministicEventNormalizer()
    edge_dict = _sample_raw_dict()
    edge_dict["turns"] = [
        {
            "turn_index": 0,
            "speaker": "agent",
            "text": "Line1\r\nLine2\r\t€100 ½ fee",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    payload = RawConversationPayload.model_validate(edge_dict)
    normalized = normalizer.normalize(
        event_id=uuid4(),
        idempotency_key="edge-1",
        payload_digest=normalizer.compute_canonical_digest(payload),
        received_at_utc=datetime.now(UTC),
        raw=payload,
    )
    assert normalized.turns[0].text == "Line1\nLine2\n\t€100 ½ fee"
    assert normalized.turns[0].control_chars_stripped == 0

    blank_id = _sample_raw_dict()
    blank_id["source_system"] = "   "
    with pytest.raises(PermanentValidationError) as exc_blank:
        normalizer.compute_canonical_digest(RawConversationPayload.model_validate(blank_id))
    assert exc_blank.value.error_code == "VALIDATION_ERROR"


@pytest.mark.unit
def test_metadata_key_value_and_count_boundaries() -> None:
    """Metadata enforces exact boundaries of 32 keys, 64-char keys, and 512-char strings."""
    valid_meta = _sample_raw_dict()
    valid_meta["metadata"] = {f"k{i}": "x" * 512 if i == 0 else i for i in range(32)}
    valid_meta["metadata"]["a" * 64] = valid_meta["metadata"].pop("k31")  # type: ignore[index]
    parsed = RawConversationPayload.model_validate(valid_meta)
    assert len(parsed.metadata) == 32

    too_many_keys = _sample_raw_dict()
    too_many_keys["metadata"] = {f"k{i}": i for i in range(33)}
    with pytest.raises(ValidationError):
        RawConversationPayload.model_validate(too_many_keys)

    key_too_long = _sample_raw_dict()
    key_too_long["metadata"] = {"k" * 65: "ok"}
    with pytest.raises(ValidationError):
        RawConversationPayload.model_validate(key_too_long)

    val_too_long = _sample_raw_dict()
    val_too_long["metadata"] = {"k": "v" * 513}
    with pytest.raises(ValidationError):
        RawConversationPayload.model_validate(val_too_long)
