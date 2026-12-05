"""Dedicated audit data minimization, recursive secret redaction, and bounds enforcement."""

import json
import math
import re
import unicodedata
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sentinelvoice.domain.errors import AuditSanitizationError

REDACTED_PLACEHOLDER = "[REDACTED]"
DEFAULT_MAX_EVIDENCE_BYTES = 16_384
MAX_EVIDENCE_DEPTH = 12

# Exact keys and substrings that must never be persisted unmasked in durable audit records.
_EXACT_REDACTED_KEYS = frozenset(
    {
        "text",
        "original_text",
        "utterance",
        "utterance_summary",
        "transcript",
        "raw_transcript",
        "turns",
        "raw_payload",
        "raw_body",
        "authorization",
        "cookie",
        "set_cookie",
        "database_url",
        "ssn",
        "pan",
        "cvv",
        "cvc",
        "pin",
    }
)

_SUBSTRING_REDACTED_PATTERNS = (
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

_SAFE_CODE_RE = re.compile(r"[^A-Za-z0-9_.\-]")


def _check_text_safety(value: str, *, field_name: str) -> str:
    """Reject NUL bytes, unpaired UTF-16 surrogates, and non-printable control chars."""
    for ch in value:
        code = ord(ch)
        if code == 0:
            raise AuditSanitizationError(
                f"Audit field '{field_name}' contains a NUL byte.",
                error_code="AUDIT_INVALID_CONTROL_CHAR",
            )
        if 0xD800 <= code <= 0xDFFF:
            raise AuditSanitizationError(
                f"Audit field '{field_name}' contains an invalid Unicode surrogate.",
                error_code="AUDIT_INVALID_UNICODE",
            )
        category = unicodedata.category(ch)
        if category == "Cc" and ch not in ("\n", "\t"):
            raise AuditSanitizationError(
                f"Audit field '{field_name}' contains disallowed control characters.",
                error_code="AUDIT_INVALID_CONTROL_CHAR",
            )
        if category == "Cf":
            raise AuditSanitizationError(
                f"Audit field '{field_name}' contains disallowed Unicode format characters.",
                error_code="AUDIT_INVALID_UNICODE",
            )
    return unicodedata.normalize("NFC", value)


def _is_sensitive_key(key: str) -> bool:
    """Return True if key matches known PII/PCI/secret/transcript identifiers."""
    lowered = key.strip().lower()
    if lowered in _EXACT_REDACTED_KEYS:
        return True
    return any(pattern in lowered for pattern in _SUBSTRING_REDACTED_PATTERNS)


def sanitize_identifier(
    value: str,
    *,
    field_name: str,
    max_length: int = 128,
) -> str:
    """Validate and normalize actor/correlation/conversation identifiers safely."""
    normalized = _check_text_safety(value, field_name=field_name).strip()
    if not normalized:
        raise AuditSanitizationError(
            f"Audit identifier '{field_name}' cannot be blank.",
            error_code="AUDIT_BLANK_IDENTIFIER",
        )
    if len(normalized) > max_length:
        raise AuditSanitizationError(
            f"Audit identifier '{field_name}' exceeds {max_length} characters.",
            error_code="AUDIT_IDENTIFIER_TOO_LONG",
        )
    if any(ch in ("\n", "\r", "\t") for ch in normalized):
        raise AuditSanitizationError(
            f"Audit identifier '{field_name}' cannot contain whitespace control characters.",
            error_code="AUDIT_INVALID_CONTROL_CHAR",
        )
    return normalized


def sanitize_reason_code(reason_code: str, *, max_length: int = 64) -> str:
    """Normalize audit reason_code to bounded safe diagnostic identifier characters."""
    normalized = _check_text_safety(reason_code, field_name="reason_code").strip()
    cleaned = _SAFE_CODE_RE.sub("_", normalized).strip("_")
    if not cleaned:
        raise AuditSanitizationError(
            "Audit reason_code cannot be empty after sanitization.",
            error_code="AUDIT_INVALID_REASON_CODE",
        )
    return cleaned[:max_length].upper()


def _sanitize_value(
    value: Any,
    *,
    field_path: str,
    depth: int,
) -> Any:
    """Recursively validate, minimize, and redact evidence structures."""
    if depth > MAX_EVIDENCE_DEPTH:
        raise AuditSanitizationError(
            f"Audit evidence depth at '{field_path}' exceeds maximum of {MAX_EVIDENCE_DEPTH}.",
            error_code="AUDIT_EVIDENCE_TOO_DEEP",
        )

    if value is None or isinstance(value, bool):
        return value

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise AuditSanitizationError(
                f"Audit evidence '{field_path}' contains non-finite float '{value}'.",
                error_code="AUDIT_NON_FINITE_NUMBER",
            )
        return value

    if isinstance(value, str):
        return _check_text_safety(value, field_name=field_path)

    if isinstance(value, UUID):
        return str(value)

    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise AuditSanitizationError(
                f"Audit timestamp '{field_path}' must be timezone-aware.",
                error_code="AUDIT_NAIVE_TIMESTAMP",
            )
        return value.astimezone(UTC).isoformat(timespec="microseconds")

    if isinstance(value, Mapping):
        sanitized_map: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            if not isinstance(raw_key, str):
                raise AuditSanitizationError(
                    f"Audit evidence keys at '{field_path}' must be strings, "
                    f"got {type(raw_key).__name__}.",
                    error_code="AUDIT_UNSUPPORTED_KEY_TYPE",
                )
            clean_key = _check_text_safety(raw_key, field_name=f"{field_path}.{raw_key}").strip()
            if not clean_key:
                raise AuditSanitizationError(
                    f"Audit evidence key at '{field_path}' cannot be blank.",
                    error_code="AUDIT_BLANK_KEY",
                )
            if _is_sensitive_key(clean_key):
                sanitized_map[clean_key] = REDACTED_PLACEHOLDER
            else:
                sanitized_map[clean_key] = _sanitize_value(
                    raw_val,
                    field_path=f"{field_path}.{clean_key}",
                    depth=depth + 1,
                )
        return sanitized_map

    if isinstance(value, list | tuple):
        return [
            _sanitize_value(item, field_path=f"{field_path}[{idx}]", depth=depth + 1)
            for idx, item in enumerate(value)
        ]

    raise AuditSanitizationError(
        f"Unsupported value type '{type(value).__name__}' in audit evidence at '{field_path}'.",
        error_code="AUDIT_UNSUPPORTED_VALUE_TYPE",
    )


def sanitize_structured_evidence(
    evidence: Mapping[str, Any],
    *,
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES,
) -> dict[str, Any]:
    """Recursively sanitize structured audit evidence and enforce byte-size bounds."""
    if not isinstance(evidence, Mapping):
        raise AuditSanitizationError(
            "structured_evidence must be a mapping.",
            error_code="AUDIT_UNSUPPORTED_VALUE_TYPE",
        )
    if max_evidence_bytes < 64:
        raise ValueError("max_evidence_bytes must be >= 64.")

    sanitized = _sanitize_value(evidence, field_path="structured_evidence", depth=0)
    if not isinstance(sanitized, dict):
        raise AuditSanitizationError(
            "Sanitized evidence must be a dictionary.",
            error_code="AUDIT_UNSUPPORTED_VALUE_TYPE",
        )

    encoded = json.dumps(
        sanitized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    if len(encoded) > max_evidence_bytes:
        raise AuditSanitizationError(
            f"Sanitized structured_evidence ({len(encoded)} bytes) exceeds maximum allowed "
            f"{max_evidence_bytes} bytes.",
            error_code="AUDIT_EVIDENCE_TOO_LARGE",
        )

    return sanitized
