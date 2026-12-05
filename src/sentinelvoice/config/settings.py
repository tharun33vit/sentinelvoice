"""Validated runtime configuration for SentinelVoice using Pydantic v2."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_MAX_ALLOWED_PAYLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB hard ceiling


class Settings(BaseSettings):
    """Typed, fail-fast application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINELVOICE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    # Application metadata
    app_name: str = Field(default="sentinelvoice", min_length=1, max_length=64)
    env: Literal["development", "test", "staging", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    api_host: str = Field(default="0.0.0.0", min_length=1)  # noqa: S104
    api_port: int = Field(default=8000, ge=1, le=65535)
    api_auth_enabled: bool = Field(default=True)
    api_bearer_token: SecretStr | None = Field(default=None)

    # Safety & policy governance
    active_policy_version: str = Field(
        default="v1.0.0",
        pattern=r"^v\d+\.\d+\.\d+$",
        description="Semantic version tag of the active deterministic policy ruleset.",
    )
    fail_closed_on_critical_error: bool = Field(
        default=True,
        description="Emit INDETERMINATE_FAIL_CLOSED instead of PASS on critical failures.",
    )
    max_payload_bytes: int = Field(
        default=1_048_576,
        ge=1024,
        le=_MAX_ALLOWED_PAYLOAD_BYTES,
    )
    max_transcript_turns: int = Field(default=500, ge=1, le=5000)

    # PostgreSQL 16 + SQLAlchemy 2 async settings
    database_url: str = Field(
        default="postgresql+asyncpg://sentinelvoice:sentinelvoice_dev@localhost:5432/sentinelvoice",
        min_length=1,
    )
    db_pool_size: int = Field(default=20, ge=1, le=200)
    db_max_overflow: int = Field(default=10, ge=0, le=200)
    db_connect_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)

    # Asynchronous processing, outbox leases & retry controls
    worker_concurrency: int = Field(default=8, ge=1, le=256)
    queue_max_size: int = Field(default=10_000, ge=10, le=500_000)
    outbox_batch_size: int = Field(default=10, ge=1, le=500)
    outbox_poll_interval_seconds: float = Field(default=0.5, ge=0.01, le=60.0)
    outbox_lease_seconds: float = Field(default=30.0, gt=0.0, le=3600.0)
    outbox_heartbeat_interval_seconds: float = Field(default=10.0, gt=0.0, le=1800.0)
    outbox_max_lease_reclaims: int = Field(default=3, ge=1, le=50)
    outbox_handler_timeout_seconds: float = Field(default=25.0, gt=0.0, le=3600.0)
    max_retry_attempts: int = Field(default=3, ge=1, le=20)
    retry_backoff_base_seconds: float = Field(default=0.5, ge=0.05, le=30.0)
    outbox_worker_enabled: bool = Field(default=True)
    outbox_shutdown_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    audit_max_evidence_bytes: int = Field(default=16_384, ge=64, le=1_048_576)

    # Optional / explicitly fallible semantic evaluator
    llm_evaluator_enabled: bool = Field(default=False)
    llm_evaluator_timeout_seconds: float = Field(default=3.0, gt=0.1, le=30.0)
    llm_evaluator_model: str = Field(default="none", min_length=1, max_length=128)
    llm_api_key: SecretStr | None = Field(default=None)

    @field_validator("database_url")
    @classmethod
    def validate_database_scheme(cls, value: str) -> str:
        """Ensure an explicit PostgreSQL asyncpg driver URL is configured."""
        if not value.startswith("postgresql+asyncpg://"):
            raise ValueError(
                "database_url must use the 'postgresql+asyncpg://' SQLAlchemy async driver scheme."
            )
        return value

    @model_validator(mode="after")
    def validate_runtime_security_settings(self) -> "Settings":
        """Enforce heartbeat timing and fail-closed production authentication rules."""
        if self.outbox_heartbeat_interval_seconds >= self.outbox_lease_seconds:
            raise ValueError(
                "outbox_heartbeat_interval_seconds must be strictly less than outbox_lease_seconds."
            )
        if self.env in ("production", "staging"):
            if not self.api_auth_enabled:
                raise ValueError(
                    "api_auth_enabled cannot be disabled in production or staging environments."
                )
            token = (
                self.api_bearer_token.get_secret_value().strip()
                if self.api_bearer_token is not None
                else ""
            )
            if len(token) < 16:
                raise ValueError(
                    "api_bearer_token (>= 16 chars) must be configured in production and staging."
                )
        elif (
            self.api_bearer_token is not None
            and not self.api_bearer_token.get_secret_value().strip()
        ):
            raise ValueError("api_bearer_token cannot be blank when configured.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings instance."""
    return Settings()
