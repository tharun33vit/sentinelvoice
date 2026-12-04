"""Unit tests for configuration validation and safe logging utilities."""

import pytest
from pydantic import ValidationError

from sentinelvoice.config.settings import Settings
from sentinelvoice.observability.logging import redact_sensitive_fields


@pytest.mark.unit
def test_settings_defaults_are_valid() -> None:
    """Default Settings load cleanly and enforce fail-closed safety defaults."""
    settings = Settings(_env_file=None)
    assert settings.env == "development"
    assert settings.active_policy_version == "v1.0.0"
    assert settings.fail_closed_on_critical_error is True
    assert settings.llm_evaluator_enabled is False
    assert settings.database_url.startswith("postgresql+asyncpg://")


@pytest.mark.unit
def test_settings_rejects_non_asyncpg_database_url() -> None:
    """Non-asyncpg PostgreSQL schemes must fail fast at configuration time."""
    with pytest.raises(ValidationError, match="postgresql\\+asyncpg://"):
        Settings(_env_file=None, database_url="sqlite:///./local.db")


@pytest.mark.unit
def test_settings_rejects_invalid_policy_version() -> None:
    """Policy version must follow strict semantic version pattern vX.Y.Z."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, active_policy_version="latest")


@pytest.mark.unit
def test_settings_rejects_excessive_payload_limit() -> None:
    """Payload limit above hard 10 MiB ceiling must fail validation."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, max_payload_bytes=50 * 1024 * 1024)


@pytest.mark.unit
def test_settings_validates_outbox_lease_seconds_bounds() -> None:
    """Outbox lease duration must be strictly positive and bounded."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, outbox_lease_seconds=0.0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, outbox_lease_seconds=7200.0)


@pytest.mark.unit
def test_settings_validates_heartbeat_and_reclaim_bounds() -> None:
    """Heartbeat interval must be strictly smaller than lease duration and reclaims >= 1."""
    with pytest.raises(ValidationError, match="outbox_heartbeat_interval_seconds"):
        Settings(
            _env_file=None,
            outbox_lease_seconds=10.0,
            outbox_heartbeat_interval_seconds=10.0,
        )
    with pytest.raises(ValidationError):
        Settings(_env_file=None, outbox_max_lease_reclaims=0)


@pytest.mark.unit
def test_redact_sensitive_fields_masks_secrets_and_transcripts() -> None:
    """Sensitive fields are masked recursively before structured logging."""
    raw = {
        "call_id": "call-123",
        "api_key": "secret-value",
        "nested": {"transcript": "sensitive caller text", "turn_count": 4},
    }
    sanitized = redact_sensitive_fields(raw)
    assert sanitized["call_id"] == "call-123"
    assert sanitized["api_key"] == "[REDACTED]"
    assert sanitized["nested"]["transcript"] == "[REDACTED]"
    assert sanitized["nested"]["turn_count"] == 4


@pytest.mark.unit
def test_redact_sensitive_fields_recurses_lists_and_tuples() -> None:
    """Sensitive fields inside nested lists, tuples, and strings/bytes are handled safely."""
    raw = {
        "turns": [
            {"speaker": "caller", "text": "sensitive"},
            {"metadata": {"token": "secret"}},
        ],
        "tuple_payload": (
            {"password": "pw1", "safe": "plain-string"},
            [{"secret": "s1", "raw_bytes": b"abc"}],
        ),
    }
    sanitized = redact_sensitive_fields(raw)
    assert sanitized["turns"] == [
        {"speaker": "caller", "text": "[REDACTED]"},
        {"metadata": {"token": "[REDACTED]"}},
    ]
    assert sanitized["tuple_payload"] == (
        {"password": "[REDACTED]", "safe": "plain-string"},
        [{"secret": "[REDACTED]", "raw_bytes": b"abc"}],
    )
