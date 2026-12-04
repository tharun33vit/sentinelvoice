"""Module 10: Persistence Layer — SQLAlchemy 2 async engine, ORM models, and repos."""

from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.interfaces import (
    AuditRepositoryProtocol,
    ConversationRepositoryProtocol,
    IngestionRepositoryProtocol,
    OutboxClaimBatch,
    OutboxRepositoryProtocol,
    ProcessingReceiptRepositoryProtocol,
)
from sentinelvoice.persistence.models import (
    Base,
    ConversationORM,
    ConversationStateTransitionORM,
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)
from sentinelvoice.persistence.repositories import (
    PostgresConversationRepository,
    PostgresIngestionRepository,
    PostgresOutboxRepository,
    PostgresProcessingReceiptRepository,
)

__all__ = [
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
    "PostgresConversationRepository",
    "PostgresIngestionRepository",
    "PostgresOutboxRepository",
    "PostgresProcessingReceiptRepository",
    "ProcessingReceiptRepositoryProtocol",
    "build_async_engine",
    "build_session_factory",
]
