"""Module 10: Persistence Layer — SQLAlchemy 2 async engine, ORM models, and repos."""

from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.interfaces import (
    AuditRepositoryProtocol,
    IngestionRepositoryProtocol,
    OutboxClaimBatch,
    OutboxRepositoryProtocol,
    ProcessingReceiptRepositoryProtocol,
)
from sentinelvoice.persistence.models import (
    Base,
    IngestionEventORM,
    OutboxEventORM,
    OutboxProcessingReceiptORM,
)
from sentinelvoice.persistence.repositories import (
    PostgresIngestionRepository,
    PostgresOutboxRepository,
    PostgresProcessingReceiptRepository,
)

__all__ = [
    "AuditRepositoryProtocol",
    "Base",
    "IngestionEventORM",
    "IngestionRepositoryProtocol",
    "OutboxClaimBatch",
    "OutboxEventORM",
    "OutboxProcessingReceiptORM",
    "OutboxRepositoryProtocol",
    "PostgresIngestionRepository",
    "PostgresOutboxRepository",
    "PostgresProcessingReceiptRepository",
    "ProcessingReceiptRepositoryProtocol",
    "build_async_engine",
    "build_session_factory",
]
