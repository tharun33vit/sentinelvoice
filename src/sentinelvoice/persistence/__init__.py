"""Module 10: Persistence Layer — SQLAlchemy 2 async engine, ORM models, and repos."""

from sentinelvoice.persistence.engine import build_async_engine, build_session_factory
from sentinelvoice.persistence.interfaces import (
    AuditRepositoryProtocol,
    IngestionRepositoryProtocol,
    OutboxRepositoryProtocol,
)
from sentinelvoice.persistence.models import Base, IngestionEventORM, OutboxEventORM
from sentinelvoice.persistence.repositories import (
    PostgresIngestionRepository,
    PostgresOutboxRepository,
)

__all__ = [
    "AuditRepositoryProtocol",
    "Base",
    "IngestionEventORM",
    "IngestionRepositoryProtocol",
    "OutboxEventORM",
    "OutboxRepositoryProtocol",
    "PostgresIngestionRepository",
    "PostgresOutboxRepository",
    "build_async_engine",
    "build_session_factory",
]
