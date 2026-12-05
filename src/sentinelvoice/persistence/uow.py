"""PostgreSQL transaction boundary and Unit of Work context manager."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelvoice.domain.errors import DatabaseUnavailableError, SentinelVoiceError


class PostgresUnitOfWork:
    """Explicit outer transaction owner creating and closing a single AsyncSession."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncSession]:
        """Open one AsyncSession transaction; commit on success or roll back on any failure."""
        try:
            async with self._session_factory() as session:
                async with session.begin():
                    yield session
        except SentinelVoiceError:
            raise
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc
