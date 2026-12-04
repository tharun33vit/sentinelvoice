"""FastAPI application entry point and Phase 1 dependency wiring."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncEngine

from sentinelvoice import __version__
from sentinelvoice.api.routes import router as system_router
from sentinelvoice.config.settings import Settings, get_settings
from sentinelvoice.domain.errors import (
    IdempotencyConflictError,
    MalformedJsonError,
    MissingIdempotencyKeyError,
    PayloadTooLargeError,
    PermanentValidationError,
    SentinelVoiceError,
    TransientProcessingError,
)
from sentinelvoice.ingestion.interfaces import EventIngestionProtocol
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.observability.logging import configure_logging
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.interfaces import IngestionRepositoryProtocol
from sentinelvoice.persistence.repositories import PostgresIngestionRepository


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage startup and shutdown lifecycle boundaries."""
    settings: Settings = app.state.settings
    logger = configure_logging(settings.log_level)
    logger.info(
        "sentinelvoice_starting env=%s policy_version=%s",
        settings.env,
        settings.active_policy_version,
    )
    yield
    engine: AsyncEngine | None = getattr(app.state, "db_engine", None)
    if engine is not None:
        await engine.dispose()
    logger.info("sentinelvoice_stopped env=%s", settings.env)


def create_app(
    settings: Settings | None = None,
    *,
    ingestion_repository: IngestionRepositoryProtocol | None = None,
    ingestion_service: EventIngestionProtocol | None = None,
) -> FastAPI:
    """Construct and wire the modular SentinelVoice FastAPI application."""
    resolved_settings = settings if settings is not None else get_settings()

    application = FastAPI(
        title="SentinelVoice API",
        version=__version__,
        description="Deterministic-first AI Voice Agent Safety & Invariant Verification platform",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings

    if ingestion_repository is None:
        engine = build_async_engine(resolved_settings)
        session_factory = build_session_factory(engine)
        resolved_repository: IngestionRepositoryProtocol = PostgresIngestionRepository(
            session_factory=session_factory
        )
        application.state.db_engine = engine
    else:
        resolved_repository = ingestion_repository
        application.state.db_engine = None

    resolved_service: EventIngestionProtocol = (
        ingestion_service
        if ingestion_service is not None
        else EventIngestionService(
            normalizer=DeterministicEventNormalizer(),
            repository=resolved_repository,
            max_transcript_turns=resolved_settings.max_transcript_turns,
        )
    )

    application.state.ingestion_repository = resolved_repository
    application.state.ingestion_service = resolved_service
    application.include_router(system_router)

    @application.exception_handler(MissingIdempotencyKeyError)
    async def handle_missing_idempotency_key(
        _request: Request, exc: MissingIdempotencyKeyError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

    @application.exception_handler(MalformedJsonError)
    async def handle_malformed_json(_request: Request, exc: MalformedJsonError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

    @application.exception_handler(PayloadTooLargeError)
    async def handle_payload_too_large(
        _request: Request, exc: PayloadTooLargeError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

    @application.exception_handler(PermanentValidationError)
    async def handle_validation_error(
        _request: Request, exc: PermanentValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

    @application.exception_handler(IdempotencyConflictError)
    async def handle_conflict_error(
        _request: Request, exc: IdempotencyConflictError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

    @application.exception_handler(TransientProcessingError)
    async def handle_transient_error(
        _request: Request, exc: TransientProcessingError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

    @application.exception_handler(SentinelVoiceError)
    async def handle_domain_error(_request: Request, exc: SentinelVoiceError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error_code": exc.error_code, "detail": "Internal safety engine error."},
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logging.getLogger("sentinelvoice.api").error(
            "unhandled_exception type=%s", type(exc).__name__
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error_code": "INTERNAL_ERROR",
                "detail": "An unexpected internal error occurred.",
            },
        )

    return application


app = create_app()
