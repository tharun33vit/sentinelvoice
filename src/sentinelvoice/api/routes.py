"""Phase 1 API Gateway routes for liveness, readiness, and event ingestion."""

import hmac
import json
from datetime import datetime
from typing import Any, NoReturn
from uuid import UUID

from fastapi import APIRouter, Header, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.requests import ClientDisconnect

from sentinelvoice import __phase__, __version__
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import (
    AuditPersistenceError,
    AuthenticationError,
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
    """Readiness response payload reporting live database and worker status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ready: bool
    database_configured: bool
    database_probe: str
    worker_status: str = "not_configured"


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
        phase=__phase__,
    )


def _authenticate_ingress_request(*, settings: Settings, authorization: str | None) -> None:
    """Enforce constant-time service-to-service Bearer auth when required."""
    expected_token = (
        settings.api_bearer_token.get_secret_value().strip()
        if settings.api_bearer_token is not None
        else ""
    )
    if settings.env in ("production", "staging") and (
        not settings.api_auth_enabled or len(expected_token) < 16
    ):
        raise AuditPersistenceError(
            "Service-to-service ingress authentication is misconfigured.",
            error_code="AUTH_CONFIGURATION_ERROR",
        )
    if not settings.api_auth_enabled:
        return
    if not expected_token:
        raise AuditPersistenceError(
            "Service-to-service ingress authentication token is not configured.",
            error_code="AUTH_CONFIGURATION_ERROR",
        )
    if authorization is None:
        raise AuthenticationError()
    scheme, sep, presented = authorization.strip().partition(" ")
    if sep != " " or scheme.lower() != "bearer":
        raise AuthenticationError()
    presented_token = presented.strip()
    if not presented_token or not hmac.compare_digest(
        presented_token.encode("utf-8"),
        expected_token.encode("utf-8"),
    ):
        raise AuthenticationError()


@router.get("/readyz", response_model=ReadinessResponse)
async def readyz(request: Request) -> JSONResponse:
    """Check PostgreSQL and background outbox worker readiness."""
    settings: Settings = request.app.state.settings
    repo: IngestionRepositoryProtocol | None = getattr(
        request.app.state, "ingestion_repository", None
    )
    runtime_managed: bool = bool(getattr(request.app.state, "runtime_managed", False))
    worker = getattr(request.app.state, "outbox_worker", None)

    if not settings.outbox_worker_enabled:
        worker_healthy = True
        worker_status = "disabled"
    elif worker is None:
        worker_healthy = not runtime_managed
        worker_status = "not_started" if runtime_managed else "external"
    elif getattr(worker, "fatal_error", None) is not None:
        worker_healthy = False
        worker_status = "failed"
    elif not getattr(worker, "is_running", False):
        worker_healthy = False
        worker_status = "stopped"
    else:
        worker_healthy = True
        worker_status = "running"

    if repo is None:
        payload = ReadinessResponse(
            ready=False,
            database_configured=bool(settings.database_url),
            database_probe="repository_not_configured",
            worker_status=worker_status,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(mode="json"),
        )

    is_db_healthy = await repo.ping()
    is_ready = is_db_healthy and worker_healthy
    payload = ReadinessResponse(
        ready=is_ready,
        database_configured=bool(settings.database_url),
        database_probe="ok" if is_db_healthy else "unreachable",
        worker_status=worker_status,
    )
    http_status = status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_status, content=payload.model_dump(mode="json"))


@router.post(
    "/v1/events",
    response_model=EventIngestResponse,
    responses={
        200: {"description": "Idempotent replay of an identical previously accepted event"},
        202: {"description": "New event accepted and durably queued in transactional outbox"},
        400: {"description": "Missing idempotency key or malformed JSON"},
        401: {"description": "Missing or invalid service-to-service Bearer credential"},
        409: {"description": "Idempotency key reused with conflicting payload digest"},
        413: {"description": "Payload exceeds configured maximum byte size"},
        422: {"description": "Schema validation or unsupported event_type failure"},
        503: {"description": "Database unavailable"},
    },
)
async def ingest_event(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
) -> JSONResponse:
    """Authenticate caller, validate/normalize payload, and durably persist conversation event."""
    settings: Settings = request.app.state.settings
    _authenticate_ingress_request(settings=settings, authorization=authorization)

    if x_idempotency_key is None or not x_idempotency_key.strip():
        raise MissingIdempotencyKeyError()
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

    service: EventIngestionProtocol | None = getattr(request.app.state, "ingestion_service", None)
    if service is None:
        raise AuditPersistenceError(
            "Runtime dependencies are not initialized.",
            error_code="RUNTIME_NOT_INITIALIZED",
        )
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
