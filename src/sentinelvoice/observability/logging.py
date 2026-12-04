"""Structured JSON-safe logging with explicit sensitive field redaction."""

import logging
import sys
from collections.abc import Mapping
from typing import Any

_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "authorization",
        "password",
        "secret",
        "token",
        "transcript",
        "text",
        "llm_api_key",
        "database_url",
    }
)


def _redact_value(value: Any) -> Any:
    """Recursively sanitize mappings, lists, and tuples without iterating strings/bytes."""
    if isinstance(value, Mapping):
        return redact_sensitive_fields(value)
    if isinstance(value, tuple):
        return tuple(_redact_value(item) for item in value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def redact_sensitive_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a recursively sanitized copy masking sensitive keys before logging."""
    sanitized: dict[str, Any] = {}
    for key, value in payload.items():
        if key.lower() in _SENSITIVE_KEYS:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = _redact_value(value)
    return sanitized


def configure_logging(level: str) -> logging.Logger:
    """Configure root application logger with consistent structured formatting."""
    logger = logging.getLogger("sentinelvoice")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            fmt="%(asctime)s level=%(levelname)s logger=%(name)s msg=%(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.propagate = False
    return logger
