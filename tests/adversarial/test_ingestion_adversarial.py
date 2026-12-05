"""Adversarial HTTP boundary tests for POST /v1/events."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import UUID

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditEntryInput,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import DatabaseUnavailableError, IdempotencyConflictError
from sentinelvoice.domain.models import EventStatus, NormalizedConversationEvent
from sentinelvoice.ingestion.interfaces import IngestionReceipt
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.main import create_app
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer


class _AdversarialAuditStub:
    async def record_event(
        self, entry: AuditEntryInput, *, session: object | None = None
    ) -> AuditWriteResult:
        _ = session
        ts = datetime(2026, 12, 4, 5, 0, 0, tzinfo=UTC)
        return AuditWriteResult(
            record=DurableAuditRecord(
                audit_id=entry.event_id,
                chain_sequence=1,
                event_id=entry.event_id,
                conversation_id=entry.conversation_id,
                event_type=entry.event_type,
                actor_type=AuditActorType.EXTERNAL_SYSTEM,
                actor_reference="adv-stub",
                reason_code=entry.reason_code,
                structured_evidence={},
                occurred_at=ts,
                recorded_at=ts,
                correlation_id="corr",
                idempotency_key=entry.idempotency_key,
                canonical_payload_digest="a" * 64,
                previous_hash=GENESIS_HASH,
                record_hash="b" * 64,
            ),
            deduplicated=False,
        )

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


class _AdversarialRepoStub:
    """In-memory stub simulating persistence behavior and DB outages for API tests."""

    def __init__(self, *, fail_db: bool = False) -> None:
        self._fail_db = fail_db
        self._events: dict[tuple[str, str], tuple[NormalizedConversationEvent, UUID]] = {}

    async def ping(self) -> bool:
        return not self._fail_db

    async def persist_event_and_outbox(
        self,
        *,
        event: NormalizedConversationEvent,
        outbox_id: UUID,
        session: object | None = None,
    ) -> IngestionReceipt:
        _ = session
        if self._fail_db:
            raise DatabaseUnavailableError()
        key = (event.source_system, event.idempotency_key)
        if key in self._events:
            existing, existing_outbox = self._events[key]
            if existing.payload_digest != event.payload_digest:
                raise IdempotencyConflictError()
            return IngestionReceipt(
                event_id=existing.event_id,
                outbox_event_id=existing_outbox,
                conversation_id=existing.conversation_id,
                event_type=existing.event_type,
                payload_digest=existing.payload_digest,
                status=EventStatus.PENDING,
                received_at=existing.received_at_utc,
                deduplicated=True,
            )
        self._events[key] = (event, outbox_id)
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


def _valid_payload() -> dict[str, object]:
    return {
        "source_system": "voice-gateway",
        "conversation_id": "conv-adv-1",
        "agent_id": "agent-1",
        "event_type": "conversation.turn",
        "occurred_at": "2026-12-04T05:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "Hello, please check my account.",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ],
    }


class _TestInMemoryUoW:
    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[object]:
        yield None


@asynccontextmanager
async def _asgi_client(settings: Settings, *, fail_db: bool = False) -> AsyncIterator[AsyncClient]:
    """Create AsyncClient wired to real FastAPI lifespan and ASGITransport."""
    repo = _AdversarialRepoStub(fail_db=fail_db)
    app = create_app(
        settings=settings,
        ingestion_repository=repo,
        ingestion_service=EventIngestionService(
            normalizer=DeterministicEventNormalizer(),
            repository=repo,
            max_transcript_turns=settings.max_transcript_turns,
            audit_service=_AdversarialAuditStub(),  # type: ignore[arg-type]
            unit_of_work=_TestInMemoryUoW(),  # type: ignore[arg-type]
        ),
    )
    async with app.router.lifespan_context(app):
        token = settings.api_bearer_token.get_secret_value() if settings.api_bearer_token else ""
        default_headers = {"Authorization": f"Bearer {token}"} if token else {}
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers=default_headers,
        ) as client:
            yield client


@pytest.mark.adversarial
async def test_missing_and_blank_idempotency_header(test_settings: Settings) -> None:
    """Missing or whitespace-only X-Idempotency-Key returns 400."""
    async with _asgi_client(test_settings) as client:
        resp_missing = await client.post("/v1/events", json=_valid_payload())
        assert resp_missing.status_code == 400
        assert resp_missing.json()["error_code"] == "MISSING_IDEMPOTENCY_KEY"

        resp_blank = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "   "},
            json=_valid_payload(),
        )
        assert resp_blank.status_code == 400
        assert resp_blank.json()["error_code"] == "MISSING_IDEMPOTENCY_KEY"


@pytest.mark.adversarial
async def test_oversized_payload_rejected_with_413(test_settings: Settings) -> None:
    """Payloads exceeding max_payload_bytes return 413 Content Too Large."""
    small_settings = test_settings.model_copy(update={"max_payload_bytes": 1024})
    payload = _valid_payload()
    payload["turns"] = [
        {
            "turn_index": 0,
            "speaker": "caller",
            "text": "A" * 2000,
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }
    ]
    async with _asgi_client(small_settings) as client:
        resp = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "oversized-1"},
            json=payload,
        )
        assert resp.status_code == 413
        assert resp.json()["error_code"] == "PAYLOAD_TOO_LARGE"


@pytest.mark.adversarial
async def test_malformed_json_and_non_object_root(test_settings: Settings) -> None:
    """Malformed JSON bytes and array roots return 400 MALFORMED_JSON."""
    async with _asgi_client(test_settings) as client:
        resp_bad = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "bad-json", "Content-Type": "application/json"},
            content=b'{"source_system": ',
        )
        assert resp_bad.status_code == 400
        assert resp_bad.json()["error_code"] == "MALFORMED_JSON"

        resp_array = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "arr-json", "Content-Type": "application/json"},
            content=b"[1, 2, 3]",
        )
        assert resp_array.status_code == 400
        assert resp_array.json()["error_code"] == "MALFORMED_JSON"


@pytest.mark.adversarial
async def test_nested_metadata_and_extremely_long_identifiers(test_settings: Settings) -> None:
    """Nested metadata objects and over-long identifiers are rejected with 422."""
    async with _asgi_client(test_settings) as client:
        nested = _valid_payload()
        nested["metadata"] = {"nested": {"evil": "object"}}
        resp_nested = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "nested-1"},
            json=nested,
        )
        assert resp_nested.status_code == 422
        assert resp_nested.json()["error_code"] == "VALIDATION_ERROR"

        long_id = _valid_payload()
        long_id["conversation_id"] = "c" * 300
        resp_long = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "long-1"},
            json=long_id,
        )
        assert resp_long.status_code == 422

        resp_long_key = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "k" * 300},
            json=_valid_payload(),
        )
        assert resp_long_key.status_code == 422


@pytest.mark.adversarial
async def test_unicode_edge_cases_and_invalid_timestamps(test_settings: Settings) -> None:
    """NUL-byte Unicode attacks and naive/invalid timestamps fail with 422."""
    async with _asgi_client(test_settings) as client:
        null_payload = _valid_payload()
        null_payload["turns"] = [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "hello\x00world",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ]
        resp_null = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "null-1"},
            json=null_payload,
        )
        assert resp_null.status_code == 422
        assert resp_null.json()["error_code"] == "INVALID_CONTROL_CHARACTER"

        naive_ts = _valid_payload()
        naive_ts["occurred_at"] = "2026-12-04T05:00:00"
        resp_ts = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "naive-ts-1"},
            json=naive_ts,
        )
        assert resp_ts.status_code == 422


@pytest.mark.adversarial
async def test_duplicate_replay_and_conflict_flow(test_settings: Settings) -> None:
    """Identical replay returns 200 deduplicated=True; altered payload returns 409."""
    async with _asgi_client(test_settings) as client:
        first = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "replay-1"},
            json=_valid_payload(),
        )
        assert first.status_code == 202
        first_body = first.json()
        assert first_body["deduplicated"] is False

        replay = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "replay-1"},
            json=_valid_payload(),
        )
        assert replay.status_code == 200
        replay_body = replay.json()
        assert replay_body["deduplicated"] is True
        assert replay_body["event_id"] == first_body["event_id"]

        altered = _valid_payload()
        altered["agent_id"] = "agent-tampered"
        conflict = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "replay-1"},
            json=altered,
        )
        assert conflict.status_code == 409
        assert conflict.json()["error_code"] == "IDEMPOTENCY_CONFLICT"


@pytest.mark.adversarial
async def test_database_outage_returns_503_without_leaking_secrets(
    test_settings: Settings,
) -> None:
    """Database failure returns 503 with opaque error, never leaking DSN or SQL."""
    secret_settings = test_settings.model_copy(
        update={
            "database_url": ("postgresql+asyncpg://admin:super_secret_pw@db.internal:5432/sentinel")
        }
    )
    async with _asgi_client(secret_settings, fail_db=True) as client:
        resp = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "db-down-1"},
            json=_valid_payload(),
        )
        assert resp.status_code == 503
        raw_text = json.dumps(resp.json())
        assert "super_secret_pw" not in raw_text
        assert "SELECT" not in raw_text
        assert resp.json()["error_code"] == "DATABASE_UNAVAILABLE"


@pytest.mark.adversarial
async def test_payload_size_exact_boundary_and_content_length_early_reject(
    test_settings: Settings,
) -> None:
    """Below and exact limits pass; +1 byte and oversized Content-Length return 413."""
    base_bytes = json.dumps(_valid_payload()).encode("utf-8")
    exact_limit = len(base_bytes) + 128
    pad_needed = exact_limit - len(base_bytes)

    boundary_payload = _valid_payload()
    turns = list(boundary_payload["turns"])  # type: ignore[arg-type]
    first_turn = dict(turns[0])
    first_turn["text"] = str(first_turn["text"]) + ("x" * pad_needed)
    boundary_payload["turns"] = [first_turn]
    exact_bytes = json.dumps(boundary_payload).encode("utf-8")
    assert len(exact_bytes) == exact_limit

    bounded_settings = test_settings.model_copy(update={"max_payload_bytes": exact_limit})
    async with _asgi_client(bounded_settings) as client:
        ok_below = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "bound-below", "Content-Type": "application/json"},
            content=base_bytes,
        )
        assert ok_below.status_code == 202

        ok_exact = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "bound-exact", "Content-Type": "application/json"},
            content=exact_bytes,
        )
        assert ok_exact.status_code == 202

        over_turn = dict(first_turn)
        over_turn["text"] = str(over_turn["text"]) + "y"
        over_payload = _valid_payload()
        over_payload["turns"] = [over_turn]
        over_bytes = json.dumps(over_payload).encode("utf-8")
        assert len(over_bytes) == exact_limit + 1

        fail_over = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "bound-over", "Content-Type": "application/json"},
            content=over_bytes,
        )
        assert fail_over.status_code == 413
        assert fail_over.json()["error_code"] == "PAYLOAD_TOO_LARGE"

        fail_cl = await client.post(
            "/v1/events",
            headers={
                "X-Idempotency-Key": "bound-cl",
                "Content-Type": "application/json",
                "Content-Length": str(exact_limit + 50),
            },
            content=base_bytes,
        )
        assert fail_cl.status_code == 413
        assert fail_cl.json()["error_code"] == "PAYLOAD_TOO_LARGE"


@pytest.mark.adversarial
async def test_chunked_streaming_payload_aborts_before_full_buffering(
    test_settings: Settings,
) -> None:
    """Chunked request without Content-Length aborts immediately upon exceeding byte cap."""
    limit = 1024
    small_settings = test_settings.model_copy(update={"max_payload_bytes": limit})
    app = create_app(
        settings=small_settings,
        ingestion_repository=_AdversarialRepoStub(),
    )

    chunks_yielded = 0
    total_chunks = 50  # 50 * 256 = 12,800 bytes >> 1,024 bytes

    async def _chunked_stream() -> AsyncIterator[bytes]:
        nonlocal chunks_yielded
        for idx in range(total_chunks):
            chunks_yielded += 1
            if idx == 0:
                yield b'{"source_system":"voice-gateway","text":"' + (b"a" * 214)
            else:
                yield b"a" * 256

    token = (
        small_settings.api_bearer_token.get_secret_value()
        if small_settings.api_bearer_token
        else ""
    )
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.post(
                "/v1/events",
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Idempotency-Key": "chunked-over-1",
                    "Content-Type": "application/json",
                },
                content=_chunked_stream(),
            )

    assert resp.status_code == 413
    assert resp.json()["error_code"] == "PAYLOAD_TOO_LARGE"
    assert chunks_yielded < total_chunks


@pytest.mark.adversarial
@pytest.mark.parametrize("constant_token", ["NaN", "Infinity", "-Infinity"])
async def test_nonfinite_json_constants_rejected_with_400(
    test_settings: Settings,
    constant_token: str,
) -> None:
    """Non-standard JSON NaN/Infinity/-Infinity constants are rejected with 400."""
    raw_json = (
        '{"source_system":"voice-gateway","conversation_id":"conv-nan-1",'
        '"agent_id":"agent-1","event_type":"conversation.turn",'
        '"occurred_at":"2026-12-04T05:00:00Z",'
        '"turns":[{"turn_index":0,"speaker":"caller","text":"Hi",'
        '"timestamp_utc":"2026-12-04T05:00:00Z"}],'
        f'"metadata":{{"score":{constant_token}}}}}'
    ).encode()

    async with _asgi_client(test_settings) as client:
        resp = await client.post(
            "/v1/events",
            headers={
                "X-Idempotency-Key": f"nan-{constant_token}",
                "Content-Type": "application/json",
            },
            content=raw_json,
        )
        assert resp.status_code == 400
        assert resp.json()["error_code"] == "MALFORMED_JSON"


@pytest.mark.adversarial
async def test_valid_finite_float_metadata_accepted(test_settings: Settings) -> None:
    """Valid finite floats in metadata continue to pass validation and ingest."""
    payload = _valid_payload()
    payload["metadata"] = {"confidence": 0.985, "turn_count": 1}
    async with _asgi_client(test_settings) as client:
        resp = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "finite-float-1"},
            json=payload,
        )
        assert resp.status_code == 202
        assert resp.json()["deduplicated"] is False


@pytest.mark.adversarial
async def test_max_transcript_turns_boundary_over_http(test_settings: Settings) -> None:
    """Exact max_transcript_turns passes; max_transcript_turns + 1 returns 422."""
    bounded = test_settings.model_copy(update={"max_transcript_turns": 2})

    def _turn(idx: int) -> dict[str, object]:
        return {
            "turn_index": idx,
            "speaker": "caller",
            "text": f"Turn {idx}",
            "timestamp_utc": "2026-12-04T05:00:00Z",
        }

    ok_payload = _valid_payload()
    ok_payload["turns"] = [_turn(0), _turn(1)]

    over_payload = _valid_payload()
    over_payload["turns"] = [_turn(0), _turn(1), _turn(2)]

    async with _asgi_client(bounded) as client:
        ok_resp = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "turns-exact"},
            json=ok_payload,
        )
        assert ok_resp.status_code == 202

        over_resp = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "turns-over"},
            json=over_payload,
        )
        assert over_resp.status_code == 422
        assert over_resp.json()["error_code"] == "VALIDATION_ERROR"


@pytest.mark.adversarial
async def test_invalid_utf8_content_length_and_unsupported_event_type_http(
    test_settings: Settings,
) -> None:
    """Invalid UTF-8 bytes, invalid Content-Length headers, and unknown event_type fail cleanly."""
    async with _asgi_client(test_settings) as client:
        bad_utf8 = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "bad-utf8", "Content-Type": "application/json"},
            content=b"\xff\xfe\xfd",
        )
        assert bad_utf8.status_code == 400
        assert bad_utf8.json()["error_code"] == "MALFORMED_JSON"

        bad_cl_alpha = await client.post(
            "/v1/events",
            headers={
                "X-Idempotency-Key": "bad-cl-1",
                "Content-Type": "application/json",
                "Content-Length": "abc",
            },
            content=json.dumps(_valid_payload()).encode(),
        )
        assert bad_cl_alpha.status_code == 400
        assert bad_cl_alpha.json()["error_code"] == "MALFORMED_JSON"

        bad_cl_neg = await client.post(
            "/v1/events",
            headers={
                "X-Idempotency-Key": "bad-cl-2",
                "Content-Type": "application/json",
                "Content-Length": "-5",
            },
            content=json.dumps(_valid_payload()).encode(),
        )
        assert bad_cl_neg.status_code == 400
        assert bad_cl_neg.json()["error_code"] == "MALFORMED_JSON"

        unsupported = _valid_payload()
        unsupported["event_type"] = "conversation.unknown"
        bad_type = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "bad-type-1"},
            json=unsupported,
        )
        assert bad_type.status_code == 422
        assert bad_type.json()["error_code"] == "UNSUPPORTED_EVENT_TYPE"


@pytest.mark.adversarial
async def test_empty_turns_and_whitespace_or_control_char_inputs_http(
    test_settings: Settings,
) -> None:
    """Empty turns, empty/whitespace text, blank IDs, and control-char headers return 422."""
    async with _asgi_client(test_settings) as client:
        empty_turns = _valid_payload()
        empty_turns["turns"] = []
        resp_empty_turns = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "empty-turns-1"},
            json=empty_turns,
        )
        assert resp_empty_turns.status_code == 422

        blank_turn = _valid_payload()
        blank_turn["turns"] = [
            {
                "turn_index": 0,
                "speaker": "caller",
                "text": "   \t\n  ",
                "timestamp_utc": "2026-12-04T05:00:00Z",
            }
        ]
        resp_blank_turn = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "blank-turn-1"},
            json=blank_turn,
        )
        assert resp_blank_turn.status_code == 422
        assert resp_blank_turn.json()["error_code"] == "EMPTY_NORMALIZED_TEXT"

        blank_source = _valid_payload()
        blank_source["source_system"] = "   "
        resp_blank_src = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "blank-src-1"},
            json=blank_source,
        )
        assert resp_blank_src.status_code == 422

        ctrl_header = await client.post(
            "/v1/events",
            headers={"X-Idempotency-Key": "idem\x0bkey"},
            json=_valid_payload(),
        )
        assert ctrl_header.status_code == 422
        assert ctrl_header.json()["error_code"] == "INVALID_CONTROL_CHARACTER"
