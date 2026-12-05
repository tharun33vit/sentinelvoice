"""Structured JSON-safe logging with explicit sensitive field redaction."""

import logging
import sys
from collections.abc import Mapping
from typing import Any

_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "authorization",
        "cookie",
        "cvc",
        "cvv",
        "database_url",
        "llm_api_key",
        "original_text",
        "pan",
        "password",
        "pin",
        "raw_body",
        "raw_payload",
        "raw_transcript",
        "secret",
        "set_cookie",
        "ssn",
        "text",
        "token",
        "transcript",
        "utterance",
        "utterance_summary",
    }
)

_SUBSTRING_SENSITIVE_PATTERNS = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "card_number",
    "account_number",
    "routing_number",
    "transcript",
)


def _is_sensitive_log_key(key: str) -> bool:
    """Return True if a key matches exact or compound sensitive field patterns."""
    normalized = key.strip().lower()
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(pattern in normalized for pattern in _SUBSTRING_SENSITIVE_PATTERNS)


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
        if isinstance(key, str) and _is_sensitive_log_key(key):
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
