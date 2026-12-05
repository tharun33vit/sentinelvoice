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


@pytest.mark.unit
def test_settings_enforces_outbox_shutdown_timeout_bounds() -> None:
    """Outbox shutdown timeout enforces > 0.0 and <= 120.0 bounds."""
    assert (
        Settings(
            _env_file=None, outbox_shutdown_timeout_seconds=120.0
        ).outbox_shutdown_timeout_seconds
        == 120.0
    )
    assert (
        Settings(
            _env_file=None, outbox_shutdown_timeout_seconds=0.1
        ).outbox_shutdown_timeout_seconds
        == 0.1
    )

    with pytest.raises(ValidationError):
        Settings(_env_file=None, outbox_shutdown_timeout_seconds=0.0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, outbox_shutdown_timeout_seconds=-1.0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, outbox_shutdown_timeout_seconds=120.1)


@pytest.mark.unit
def test_settings_enforces_audit_max_evidence_bytes_bounds() -> None:
    """Audit evidence size limit enforces >= 64 and <= 1_048_576 bounds."""
    assert Settings(_env_file=None, audit_max_evidence_bytes=64).audit_max_evidence_bytes == 64
    assert (
        Settings(_env_file=None, audit_max_evidence_bytes=1_048_576).audit_max_evidence_bytes
        == 1_048_576
    )

    with pytest.raises(ValidationError):
        Settings(_env_file=None, audit_max_evidence_bytes=63)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, audit_max_evidence_bytes=1_048_577)


@pytest.mark.unit
def test_redact_sensitive_fields_masks_compound_and_pii_keys() -> None:
    """Compound key suffixes/prefixes and structured PII/PCI keys are consistently masked."""
    raw = {
        "db_password": "pg-secret-value",
        "auth_token": "bearer-xyz",
        "raw_transcript": "caller stated DOB",
        "utterance_summary": "summary of speech",
        "cvv": "123",
        "ssn": "000-00-0000",
        "nested": {
            "client_secret": "s-1",
            "correlation_id": "corr-99",
        },
    }
    sanitized = redact_sensitive_fields(raw)
    assert sanitized["db_password"] == "[REDACTED]"
    assert sanitized["auth_token"] == "[REDACTED]"
    assert sanitized["raw_transcript"] == "[REDACTED]"
    assert sanitized["utterance_summary"] == "[REDACTED]"
    assert sanitized["cvv"] == "[REDACTED]"
    assert sanitized["ssn"] == "[REDACTED]"
    assert sanitized["nested"]["client_secret"] == "[REDACTED]"
    assert sanitized["nested"]["correlation_id"] == "corr-99"
