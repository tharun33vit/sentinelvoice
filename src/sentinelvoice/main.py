"""FastAPI application entry point and production runtime dependency wiring."""

from __future__ import annotations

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
    AuthenticationError,
    IdempotencyConflictError,
    MalformedJsonError,
    MissingIdempotencyKeyError,
    PayloadTooLargeError,
    PermanentValidationError,
    SentinelVoiceError,
    TransientProcessingError,
)
from sentinelvoice.ingestion.interfaces import EventIngestionProtocol
from sentinelvoice.observability.logging import configure_logging
from sentinelvoice.persistence.interfaces import IngestionRepositoryProtocol
from sentinelvoice.runtime import (
    RuntimeBuilder,
    RuntimeContainer,
    build_and_start_runtime_container,
    shutdown_runtime_container,
)


def _bind_runtime_container(app: FastAPI, container: RuntimeContainer) -> None:
    """Expose composed runtime container services cleanly on app.state."""
    app.state.runtime_container = container
    app.state.db_engine = container.db_engine
    app.state.session_factory = container.session_factory
    app.state.unit_of_work = container.unit_of_work
    app.state.ingestion_repository = container.ingestion_repository
    app.state.outbox_repository = container.outbox_repository
    app.state.receipt_repository = container.receipt_repository
    app.state.conversation_repository = container.conversation_repository
    app.state.audit_repository = container.audit_repository
    app.state.audit_service = container.audit_service
    app.state.policy_registry = container.policy_registry
    app.state.policy_evaluator = container.policy_evaluator
    app.state.ingestion_service = container.ingestion_service
    app.state.conversation_service = container.conversation_service
    app.state.outbox_handler = container.outbox_handler
    app.state.outbox_worker = container.outbox_worker
    app.state.metrics = container.metrics


def _clear_runtime_bindings(app: FastAPI, *, clear_ingestion: bool) -> None:
    """Clear runtime container references during shutdown."""
    app.state.runtime_container = None
    app.state.db_engine = None
    app.state.session_factory = None
    app.state.unit_of_work = None
    app.state.outbox_repository = None
    app.state.receipt_repository = None
    app.state.conversation_repository = None
    app.state.audit_repository = None
    app.state.audit_service = None
    app.state.policy_registry = None
    app.state.policy_evaluator = None
    app.state.conversation_service = None
    app.state.outbox_handler = None
    app.state.outbox_worker = None
    app.state.metrics = None
    if clear_ingestion:
        app.state.ingestion_repository = None
        app.state.ingestion_service = None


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

    runtime_managed: bool = bool(getattr(app.state, "runtime_managed", False))
    if runtime_managed:
        custom_builder: RuntimeBuilder | None = getattr(app.state, "runtime_builder", None)
        container = await build_and_start_runtime_container(
            settings,
            custom_builder=custom_builder,
        )
        _bind_runtime_container(app, container)
        logger.info(
            "sentinelvoice_runtime_ready env=%s worker_enabled=%s worker_running=%s",
            settings.env,
            settings.outbox_worker_enabled,
            container.outbox_worker.is_running,
        )

    try:
        yield
    finally:
        active_container: RuntimeContainer | None = getattr(app.state, "runtime_container", None)
        if active_container is not None:
            try:
                await shutdown_runtime_container(active_container, logger=logger)
            finally:
                _clear_runtime_bindings(app, clear_ingestion=runtime_managed)
        else:
            engine: AsyncEngine | None = getattr(app.state, "db_engine", None)
            if engine is not None:
                await engine.dispose()
                app.state.db_engine = None
        logger.info("sentinelvoice_stopped env=%s", settings.env)


def create_app(
    settings: Settings | None = None,
    *,
    ingestion_repository: IngestionRepositoryProtocol | None = None,
    ingestion_service: EventIngestionProtocol | None = None,
    runtime_builder: RuntimeBuilder | None = None,
) -> FastAPI:
    """Construct and wire the SentinelVoice FastAPI application."""
    resolved_settings = settings if settings is not None else get_settings()

    application = FastAPI(
        title="SentinelVoice API",
        version=__version__,
        description="Deterministic-first AI Voice Agent Safety & Invariant Verification platform",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.runtime_builder = runtime_builder

    has_test_overrides = ingestion_repository is not None or ingestion_service is not None
    application.state.runtime_managed = not has_test_overrides
    _clear_runtime_bindings(application, clear_ingestion=True)

    if has_test_overrides:
        application.state.ingestion_repository = ingestion_repository
        application.state.ingestion_service = ingestion_service

    application.include_router(system_router)

    @application.exception_handler(AuthenticationError)
    async def handle_authentication_error(
        _request: Request, exc: AuthenticationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
            content={"error_code": exc.error_code, "detail": str(exc)},
        )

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
