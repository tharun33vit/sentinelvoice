"""Production runtime dependency composition and lifecycle management for SentinelVoice."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from sentinelvoice.audit.service import AuditTrailService
from sentinelvoice.config.settings import Settings
from sentinelvoice.domain.errors import AuditPersistenceError
from sentinelvoice.ingestion.service import EventIngestionService
from sentinelvoice.invariant_engine.handler import ConversationOutboxHandler
from sentinelvoice.invariant_engine.service import ConversationStateService
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer
from sentinelvoice.observability.interfaces import MetricsRecorderProtocol
from sentinelvoice.observability.metrics import InMemoryMetricsRecorder
from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.repositories import (
    PostgresAuditRepository,
    PostgresConversationRepository,
    PostgresIngestionRepository,
    PostgresOutboxRepository,
    PostgresProcessingReceiptRepository,
)
from sentinelvoice.persistence.uow import PostgresUnitOfWork
from sentinelvoice.policy_engine.default_policies import build_default_policy_registry
from sentinelvoice.policy_engine.evaluator import DeterministicSafetyPolicyEvaluator
from sentinelvoice.policy_engine.registry import PolicyRegistry
from sentinelvoice.processing.worker import OutboxWorker, OutboxWorkerConfig


@dataclass(slots=True)
class RuntimeContainer:
    """Strongly typed composition root holding all production runtime dependencies."""

    settings: Settings
    db_engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    unit_of_work: PostgresUnitOfWork
    ingestion_repository: PostgresIngestionRepository
    outbox_repository: PostgresOutboxRepository
    receipt_repository: PostgresProcessingReceiptRepository
    conversation_repository: PostgresConversationRepository
    audit_repository: PostgresAuditRepository
    audit_service: AuditTrailService
    policy_registry: PolicyRegistry
    policy_evaluator: DeterministicSafetyPolicyEvaluator
    ingestion_service: EventIngestionService
    conversation_service: ConversationStateService
    outbox_handler: ConversationOutboxHandler
    outbox_worker: OutboxWorker
    metrics: MetricsRecorderProtocol


EngineBuilder = Callable[[Settings], AsyncEngine]
SessionFactoryBuilder = Callable[[AsyncEngine], async_sessionmaker[AsyncSession]]
PolicyRegistryBuilder = Callable[[str], PolicyRegistry]
RuntimeBuilder = Callable[[Settings], RuntimeContainer]


def validate_runtime_settings(settings: Settings) -> None:
    """Verify mandatory runtime configuration before starting production services."""
    db_url = settings.database_url.strip()
    if not db_url:
        raise AuditPersistenceError(
            "Database URL must be configured for production runtime.",
            error_code="RUNTIME_CONFIGURATION_ERROR",
        )
    if not db_url.startswith("postgresql+asyncpg://"):
        raise AuditPersistenceError(
            "Database URL must use the postgresql+asyncpg:// async driver scheme.",
            error_code="RUNTIME_CONFIGURATION_ERROR",
        )
    if not settings.active_policy_version.strip():
        raise AuditPersistenceError(
            "Active policy version must be non-empty.",
            error_code="RUNTIME_CONFIGURATION_ERROR",
        )
    token = (
        settings.api_bearer_token.get_secret_value().strip()
        if settings.api_bearer_token is not None
        else ""
    )
    if settings.env in ("production", "staging"):
        if not settings.api_auth_enabled or len(token) < 16:
            raise AuditPersistenceError(
                "Service-to-service bearer authentication is mandatory in production and staging.",
                error_code="RUNTIME_CONFIGURATION_ERROR",
            )
    elif settings.api_auth_enabled and not token:
        raise AuditPersistenceError(
            "api_bearer_token must be configured when api_auth_enabled is True.",
            error_code="RUNTIME_CONFIGURATION_ERROR",
        )


def validate_runtime_container(container: RuntimeContainer) -> None:
    """Enforce fail-closed safety invariants across composed runtime services."""
    validate_runtime_settings(container.settings)

    if len(container.policy_registry.policies) == 0:
        raise AuditPersistenceError(
            "Policy registry must contain at least one safety policy rule.",
            error_code="RUNTIME_CONFIGURATION_ERROR",
        )

    if getattr(container.ingestion_service, "_audit_service", None) is not container.audit_service:
        raise AuditPersistenceError(
            "EventIngestionService must be wired with the runtime AuditTrailService.",
            error_code="AUDIT_SERVICE_NOT_CONFIGURED",
        )
    if getattr(container.ingestion_service, "_uow", None) is not container.unit_of_work:
        raise AuditPersistenceError(
            "EventIngestionService must be wired with the runtime Unit of Work.",
            error_code="UNIT_OF_WORK_NOT_CONFIGURED",
        )
    if (
        getattr(container.conversation_service, "_audit_service", None)
        is not container.audit_service
    ):
        raise AuditPersistenceError(
            "ConversationStateService must be wired with the runtime AuditTrailService.",
            error_code="AUDIT_SERVICE_NOT_CONFIGURED",
        )
    if getattr(container.conversation_service, "_uow", None) is not container.unit_of_work:
        raise AuditPersistenceError(
            "ConversationStateService must be wired with the runtime Unit of Work.",
            error_code="UNIT_OF_WORK_NOT_CONFIGURED",
        )
    if getattr(container.outbox_worker, "_audit_service", None) is not container.audit_service:
        raise AuditPersistenceError(
            "OutboxWorker must be wired with the runtime AuditTrailService.",
            error_code="AUDIT_SERVICE_NOT_CONFIGURED",
        )
    if (
        getattr(container.outbox_handler, "_receipt_repository", None)
        is not container.receipt_repository
    ):
        raise AuditPersistenceError(
            "ConversationOutboxHandler must be wired with the runtime ProcessingReceiptRepository.",
            error_code="RECEIPT_REPOSITORY_NOT_CONFIGURED",
        )
    if getattr(container.outbox_handler, "_uow", None) is not container.unit_of_work:
        raise AuditPersistenceError(
            "ConversationOutboxHandler must be wired with the runtime Unit of Work.",
            error_code="UNIT_OF_WORK_NOT_CONFIGURED",
        )


def compose_runtime_container(
    *,
    settings: Settings,
    db_engine: AsyncEngine,
    session_factory_builder: SessionFactoryBuilder = build_session_factory,
    policy_registry_builder: PolicyRegistryBuilder = build_default_policy_registry,
    metrics: MetricsRecorderProtocol | None = None,
) -> RuntimeContainer:
    """Wire all runtime repositories and safety services onto one shared engine."""
    validate_runtime_settings(settings)

    session_factory = session_factory_builder(db_engine)
    unit_of_work = PostgresUnitOfWork(session_factory=session_factory)
    ingestion_repository = PostgresIngestionRepository(session_factory=session_factory)
    outbox_repository = PostgresOutboxRepository(session_factory=session_factory)
    receipt_repository = PostgresProcessingReceiptRepository(session_factory=session_factory)
    conversation_repository = PostgresConversationRepository(session_factory=session_factory)
    audit_repository = PostgresAuditRepository(session_factory=session_factory)

    audit_service = AuditTrailService(
        repository=audit_repository,
        max_evidence_bytes=settings.audit_max_evidence_bytes,
    )
    policy_registry = policy_registry_builder(settings.active_policy_version)
    policy_evaluator = DeterministicSafetyPolicyEvaluator(registry=policy_registry)

    ingestion_service = EventIngestionService(
        normalizer=DeterministicEventNormalizer(),
        repository=ingestion_repository,
        max_transcript_turns=settings.max_transcript_turns,
        audit_service=audit_service,
        unit_of_work=unit_of_work,
    )
    conversation_service = ConversationStateService(
        repository=conversation_repository,
        policy_evaluator=policy_evaluator,
        audit_service=audit_service,
        unit_of_work=unit_of_work,
    )
    outbox_handler = ConversationOutboxHandler(
        state_service=conversation_service,
        receipt_repository=receipt_repository,
        unit_of_work=unit_of_work,
    )
    resolved_metrics: MetricsRecorderProtocol = (
        metrics if metrics is not None else InMemoryMetricsRecorder()
    )
    worker_config = OutboxWorkerConfig.from_settings(settings)
    outbox_worker = OutboxWorker(
        outbox_repository=outbox_repository,
        handler=outbox_handler,
        config=worker_config,
        metrics=resolved_metrics,
        audit_service=audit_service,
    )

    container = RuntimeContainer(
        settings=settings,
        db_engine=db_engine,
        session_factory=session_factory,
        unit_of_work=unit_of_work,
        ingestion_repository=ingestion_repository,
        outbox_repository=outbox_repository,
        receipt_repository=receipt_repository,
        conversation_repository=conversation_repository,
        audit_repository=audit_repository,
        audit_service=audit_service,
        policy_registry=policy_registry,
        policy_evaluator=policy_evaluator,
        ingestion_service=ingestion_service,
        conversation_service=conversation_service,
        outbox_handler=outbox_handler,
        outbox_worker=outbox_worker,
        metrics=resolved_metrics,
    )
    validate_runtime_container(container)
    return container


def build_runtime_container(
    settings: Settings,
    *,
    engine_builder: EngineBuilder = build_async_engine,
    session_factory_builder: SessionFactoryBuilder = build_session_factory,
    policy_registry_builder: PolicyRegistryBuilder = build_default_policy_registry,
    metrics: MetricsRecorderProtocol | None = None,
) -> RuntimeContainer:
    """Create the single AsyncEngine and compose the full runtime dependency graph."""
    validate_runtime_settings(settings)
    db_engine = engine_builder(settings)
    return compose_runtime_container(
        settings=settings,
        db_engine=db_engine,
        session_factory_builder=session_factory_builder,
        policy_registry_builder=policy_registry_builder,
        metrics=metrics,
    )


async def build_and_start_runtime_container(
    settings: Settings,
    *,
    engine_builder: EngineBuilder = build_async_engine,
    session_factory_builder: SessionFactoryBuilder = build_session_factory,
    policy_registry_builder: PolicyRegistryBuilder = build_default_policy_registry,
    metrics: MetricsRecorderProtocol | None = None,
    custom_builder: RuntimeBuilder | None = None,
) -> RuntimeContainer:
    """Build runtime dependencies and start OutboxWorker with guaranteed cleanup on failure."""
    container: RuntimeContainer | None = None
    db_engine: AsyncEngine | None = None

    try:
        if custom_builder is not None:
            container = custom_builder(settings)
        else:
            validate_runtime_settings(settings)
            db_engine = engine_builder(settings)
            container = compose_runtime_container(
                settings=settings,
                db_engine=db_engine,
                session_factory_builder=session_factory_builder,
                policy_registry_builder=policy_registry_builder,
                metrics=metrics,
            )

        validate_runtime_container(container)
        await start_runtime_worker(container)
        return container
    except Exception:
        if container is not None:
            await shutdown_runtime_container(container)
        elif db_engine is not None:
            await db_engine.dispose()
        raise


async def start_runtime_worker(container: RuntimeContainer) -> bool:
    """Start the background OutboxWorker once when enabled."""
    if not container.settings.outbox_worker_enabled:
        return False
    if container.outbox_worker.is_running:
        return False
    await container.outbox_worker.start()
    return True


async def shutdown_runtime_container(
    container: RuntimeContainer,
    *,
    logger: logging.Logger | None = None,
) -> None:
    """Gracefully stop OutboxWorker and dispose the SQLAlchemy AsyncEngine."""
    active_logger = logger if logger is not None else logging.getLogger("sentinelvoice.runtime")
    stop_exc: Exception | None = None

    try:
        await container.outbox_worker.stop(
            timeout_seconds=container.settings.outbox_shutdown_timeout_seconds
        )
    except Exception as exc:
        stop_exc = exc
        active_logger.error("outbox_worker_stop_failed type=%s", type(exc).__name__)

    try:
        await container.db_engine.dispose()
    except Exception as exc:
        active_logger.error("db_engine_dispose_failed type=%s", type(exc).__name__)
        if stop_exc is None:
            raise

    if stop_exc is not None:
        raise stop_exc
