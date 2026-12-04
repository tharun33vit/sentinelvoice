"""Phase 1 API Gateway routes for liveness, readiness, and event ingestion."""

import json
from datetime import datetime
from typing import Any, NoReturn
from uuid import UUID

from fastapi import APIRouter, Header, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.requests import ClientDisconnect

from sentinelvoice import __version__
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import (
    MalformedJsonError,
    MissingIdempotencyKeyError,
    PayloadTooLargeError,
    PermanentValidationError,
    UnsupportedEventTypeError,
)
from sentinelvoice.domain.models import EventStatus, EventType
from sentinelvoice.ingestion.interfaces import EventIngestionProtocol, RawConversationPayload
from sentinelvoice.persistence.interfaces import IngestionRepositoryProtocol

router = APIRouter(tags=["system"])

_SUPPORTED_EVENT_TYPES = frozenset(member.value for member in EventType)


class HealthResponse(BaseModel):
    """Liveness response payload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: str
    service: str
    version: str
    env: str
    policy_version: str
    phase: str


class ReadinessResponse(BaseModel):
    """Readiness response payload reporting live database probe status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ready: bool
    database_configured: bool
    database_probe: str


class EventIngestResponse(BaseModel):
    """Stable HTTP response returned upon durable acceptance or idempotent replay."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    outbox_event_id: UUID | None = None
    conversation_id: str
    event_type: EventType
    payload_digest: str
    status: EventStatus
    received_at: datetime
    deduplicated: bool


def _reject_nonfinite_json(token: str) -> NoReturn:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise MalformedJsonError(f"Non-standard JSON constant '{token}' is not permitted.")


async def _read_bounded_body(request: Request, *, max_payload_bytes: int) -> bytes:
    """Read request stream incrementally and abort immediately if byte cap is exceeded."""
    chunks: list[bytes] = []
    total_bytes = 0
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            total_bytes += len(chunk)
            if total_bytes > max_payload_bytes:
                chunks.clear()
                raise PayloadTooLargeError(max_payload_bytes)
            chunks.append(chunk)
    except ClientDisconnect as exc:
        chunks.clear()
        raise MalformedJsonError("Request stream interrupted before completion.") from exc
    return b"".join(chunks)


def _parse_and_validate_payload(
    *,
    raw_bytes: bytes,
    max_payload_bytes: int,
) -> RawConversationPayload:
    """Enforce payload size, strict UTF-8 JSON, event_type, and Pydantic v2 schema."""
    if len(raw_bytes) > max_payload_bytes:
        raise PayloadTooLargeError(max_payload_bytes)

    try:
        decoded = raw_bytes.decode("utf-8")
        parsed: Any = json.loads(decoded, parse_constant=_reject_nonfinite_json)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedJsonError() from exc

    if not isinstance(parsed, dict):
        raise MalformedJsonError("JSON root must be an object.")

    raw_event_type = parsed.get("event_type")
    if isinstance(raw_event_type, str) and raw_event_type not in _SUPPORTED_EVENT_TYPES:
        raise UnsupportedEventTypeError(raw_event_type)

    try:
        return RawConversationPayload.model_validate(parsed)
    except ValidationError as exc:
        # Expose field locations and validation message without leaking raw payload values.
        sanitized_errors = [
            {
                "loc": ".".join(str(part) for part in err["loc"]),
                "msg": err["msg"],
                "type": err["type"],
            }
            for err in exc.errors()
        ]
        raise PermanentValidationError(
            json.dumps(sanitized_errors),
            error_code="VALIDATION_ERROR",
        ) from exc


@router.get("/healthz", response_model=HealthResponse)
async def healthz(request: Request) -> HealthResponse:
    """Return process liveness and validated configuration metadata."""
    settings: Settings = request.app.state.settings
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=__version__,
        env=settings.env,
        policy_version=settings.active_policy_version,
        phase="phase-1-ingestion",
    )


@router.get("/readyz", response_model=ReadinessResponse)
async def readyz(request: Request) -> JSONResponse:
    """Check PostgreSQL readiness via lightweight SELECT 1 probe."""
    settings: Settings = request.app.state.settings
    repo: IngestionRepositoryProtocol | None = getattr(
        request.app.state, "ingestion_repository", None
    )
    if repo is None:
        payload = ReadinessResponse(
            ready=False,
            database_configured=bool(settings.database_url),
            database_probe="repository_not_configured",
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(mode="json"),
        )

    is_healthy = await repo.ping()
    payload = ReadinessResponse(
        ready=is_healthy,
        database_configured=bool(settings.database_url),
        database_probe="ok" if is_healthy else "unreachable",
    )
    http_status = status.HTTP_200_OK if is_healthy else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_status, content=payload.model_dump(mode="json"))


@router.post(
    "/v1/events",
    response_model=EventIngestResponse,
    responses={
        200: {"description": "Idempotent replay of an identical previously accepted event"},
        202: {"description": "New event accepted and durably queued in transactional outbox"},
        400: {"description": "Missing idempotency key or malformed JSON"},
        409: {"description": "Idempotency key reused with conflicting payload digest"},
        413: {"description": "Payload exceeds configured maximum byte size"},
        422: {"description": "Schema validation or unsupported event_type failure"},
        503: {"description": "Database unavailable"},
    },
)
async def ingest_event(
    request: Request,
    x_idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> JSONResponse:
    """Validate, normalize, and durably persist a voice-agent conversation event."""
    if x_idempotency_key is None or not x_idempotency_key.strip():
        raise MissingIdempotencyKeyError()

    settings: Settings = request.app.state.settings
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError as exc:
            raise MalformedJsonError("Invalid Content-Length header.") from exc
        if declared_length < 0:
            raise MalformedJsonError("Invalid Content-Length header.")
        if declared_length > settings.max_payload_bytes:
            raise PayloadTooLargeError(settings.max_payload_bytes)

    raw_bytes = await _read_bounded_body(
        request,
        max_payload_bytes=settings.max_payload_bytes,
    )
    payload = _parse_and_validate_payload(
        raw_bytes=raw_bytes,
        max_payload_bytes=settings.max_payload_bytes,
    )

    service: EventIngestionProtocol = request.app.state.ingestion_service
    receipt = await service.ingest(
        idempotency_key=x_idempotency_key,
        payload=payload,
    )

    response_model = EventIngestResponse(
        event_id=receipt.event_id,
        outbox_event_id=receipt.outbox_event_id,
        conversation_id=receipt.conversation_id,
        event_type=receipt.event_type,
        payload_digest=receipt.payload_digest,
        status=receipt.status,
        received_at=receipt.received_at,
        deduplicated=receipt.deduplicated,
    )
    http_status = status.HTTP_200_OK if receipt.deduplicated else status.HTTP_202_ACCEPTED
    return JSONResponse(
        status_code=http_status,
        content=response_model.model_dump(mode="json"),
    )
