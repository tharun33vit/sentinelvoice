"""Shared Pytest fixtures for SentinelVoice tests."""

import pytest
from pydantic import SecretStr

from sentinelvoice.config.settings import Settings


@pytest.fixture
def test_settings() -> Settings:
    """Return an isolated Settings instance for test execution."""
    return Settings(
        env="test",
        log_level="WARNING",
        database_url="postgresql+asyncpg://sentinelvoice:test@localhost:5432/sentinelvoice_test",
        api_bearer_token=SecretStr("test-ingress-bearer-token-123456"),
    )
