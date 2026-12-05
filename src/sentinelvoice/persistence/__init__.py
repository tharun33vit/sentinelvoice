"""Module 10: Persistence Layer — SQLAlchemy 2 async engine, ORM models, and repos."""

from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.interfaces import (
    AuditRepositoryProtocol,
    ConversationRepositoryProtocol,
    IngestionRepositoryProtocol,
    OutboxClaimBatch,
    OutboxRepositoryProtocol,
    ProcessingReceiptRepositoryProtocol,
    UnitOfWorkProtocol,
)
from sentinelvoice.persistence.models import (
    AuditChainHeadORM,
    AuditRecordORM,
    Base,
    ConversationORM,
    ConversationStateTransitionORM,
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)
from sentinelvoice.persistence.repositories import (
    PostgresAuditRepository,
    PostgresConversationRepository,
    PostgresIngestionRepository,
    PostgresOutboxRepository,
    PostgresProcessingReceiptRepository,
)
from sentinelvoice.persistence.uow import PostgresUnitOfWork

__all__ = [
    "AuditChainHeadORM",
    "AuditRecordORM",
    "AuditRepositoryProtocol",
    "Base",
    "ConversationORM",
    "ConversationRepositoryProtocol",
    "ConversationStateTransitionORM",
    "IngestionEventORM",
    "IngestionRepositoryProtocol",
    "OutboxClaimBatch",
    "OutboxEventORM",
    "OutboxProcessingReceiptORM",
    "OutboxRepositoryProtocol",
    "PostgresAuditRepository",
    "PostgresConversationRepository",
    "PostgresIngestionRepository",
    "PostgresOutboxRepository",
    "PostgresProcessingReceiptRepository",
    "PostgresUnitOfWork",
    "ProcessingReceiptRepositoryProtocol",
    "UnitOfWorkProtocol",
    "build_async_engine",
    "build_session_factory",
]
