"""Deterministic Unicode NFC normalizer and canonical SHA-256 digester."""

import hashlib
import json
import math
import unicodedata
from datetime import UTC, datetime
from uuid import UUID

from sentinelvoice.domain.errors import PermanentValidationError
from sentinelvoice.domain.models import (
    ConversationTurn,
    NormalizedConversationEvent,
    ScalarMetadataValue,
)
from sentinelvoice.ingestion.interfaces import RawConversationPayload

# Invisible BiDi overrides and zero-width spoofing codepoints stripped from normalized text.
_DISALLOWED_FORMAT_CHARS = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\ufeff",  # BYTE ORDER MARK / ZERO WIDTH NO-BREAK SPACE
    }
)


def _reject_null_and_surrogates(value: str, *, field_name: str) -> None:
    """Reject NUL bytes and unpaired UTF-16 surrogates early."""
    for ch in value:
        code = ord(ch)
        if code == 0:
            raise PermanentValidationError(
                f"Field '{field_name}' contains an invalid NUL character.",
                error_code="INVALID_CONTROL_CHARACTER",
            )
        if 0xD800 <= code <= 0xDFFF:
            raise PermanentValidationError(
                f"Field '{field_name}' contains an invalid Unicode surrogate.",
                error_code="INVALID_UNICODE_ENCODING",
            )


def _normalize_identifier(value: str, *, field_name: str) -> str:
    """Apply NFC normalization and reject control characters in identifier fields."""
    _reject_null_and_surrogates(value, field_name=field_name)
    nfc = unicodedata.normalize("NFC", value).strip()
    if not nfc:
        raise PermanentValidationError(
            f"Field '{field_name}' cannot be blank.",
            error_code="VALIDATION_ERROR",
        )
    for ch in nfc:
        if unicodedata.category(ch).startswith("C") or ch in _DISALLOWED_FORMAT_CHARS:
            raise PermanentValidationError(
                f"Field '{field_name}' contains disallowed control characters.",
                error_code="INVALID_CONTROL_CHARACTER",
            )
    return nfc


def _normalize_transcript_text(value: str, *, turn_index: int) -> tuple[str, str, int]:
    """Normalize turn text using Unicode NFC while preserving original evidence."""
    _reject_null_and_surrogates(value, field_name=f"turns[{turn_index}].text")

    original_text = value
    line_normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    nfc_text = unicodedata.normalize("NFC", line_normalized)

    cleaned_chars: list[str] = []
    stripped_count = 0
    for ch in nfc_text:
        if ch in ("\n", "\t"):
            cleaned_chars.append(ch)
            continue
        if ch in _DISALLOWED_FORMAT_CHARS or unicodedata.category(ch) == "Cc":
            stripped_count += 1
            continue
        cleaned_chars.append(ch)

    normalized_text = "".join(cleaned_chars)
    if not normalized_text.strip():
        raise PermanentValidationError(
            f"Turn {turn_index} contains no meaningful content after normalization.",
            error_code="EMPTY_NORMALIZED_TEXT",
        )
    return normalized_text, original_text, stripped_count


def _to_utc(dt: datetime, *, field_name: str) -> datetime:
    """Ensure datetime is timezone-aware and convert deterministically to UTC."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise PermanentValidationError(
            f"Field '{field_name}' must be timezone-aware.",
            error_code="INVALID_TIMESTAMP",
        )
    return dt.astimezone(UTC)


def _normalize_metadata(
    metadata: dict[str, ScalarMetadataValue],
) -> dict[str, ScalarMetadataValue]:
    """Normalize scalar metadata keys and string values deterministically."""
    normalized: dict[str, ScalarMetadataValue] = {}
    for key in sorted(metadata):
        clean_key = _normalize_identifier(key, field_name=f"metadata.{key}")
        val = metadata[key]
        if isinstance(val, str):
            _reject_null_and_surrogates(val, field_name=f"metadata.{clean_key}")
            normalized[clean_key] = unicodedata.normalize("NFC", val)
        elif isinstance(val, float) and not math.isfinite(val):
            raise PermanentValidationError(
                f"Field 'metadata.{clean_key}' must be a finite number.",
                error_code="VALIDATION_ERROR",
            )
        else:
            normalized[clean_key] = val
    return normalized


class DeterministicEventNormalizer:
    """Pure, deterministic event normalizer using Unicode NFC (never NFKC)."""

    def _canonical_turns(self, raw: RawConversationPayload) -> tuple[ConversationTurn, ...]:
        """Validate turn uniqueness, normalize text/timestamps, and sort by turn_index."""
        seen_indices: set[int] = set()
        turns: list[ConversationTurn] = []

        for turn in raw.turns:
            if turn.turn_index in seen_indices:
                raise PermanentValidationError(
                    f"Duplicate turn_index {turn.turn_index} detected.",
                    error_code="AMBIGUOUS_TURN_ORDER",
                )
            seen_indices.add(turn.turn_index)
            normalized_text, original_text, stripped_count = _normalize_transcript_text(
                turn.text, turn_index=turn.turn_index
            )
            turns.append(
                ConversationTurn(
                    turn_index=turn.turn_index,
                    speaker=turn.speaker,
                    text=normalized_text,
                    original_text=original_text,
                    control_chars_stripped=stripped_count,
                    timestamp_utc=_to_utc(
                        turn.timestamp_utc,
                        field_name=f"turns[{turn.turn_index}].timestamp_utc",
                    ),
                )
            )

        turns.sort(key=lambda item: item.turn_index)
        return tuple(turns)

    def compute_canonical_digest(self, raw: RawConversationPayload) -> str:
        """Compute deterministic SHA-256 hex digest of a canonical event representation."""
        canonical_turns = self._canonical_turns(raw)
        canonical_obj = {
            "source_system": _normalize_identifier(raw.source_system, field_name="source_system"),
            "conversation_id": _normalize_identifier(
                raw.conversation_id, field_name="conversation_id"
            ),
            "agent_id": _normalize_identifier(raw.agent_id, field_name="agent_id"),
            "event_type": raw.event_type.value,
            "occurred_at_utc": _to_utc(raw.occurred_at, field_name="occurred_at").isoformat(),
            "turns": [
                {
                    "turn_index": t.turn_index,
                    "speaker": t.speaker.value,
                    "original_text": t.original_text,
                    "text": t.text,
                    "timestamp_utc": t.timestamp_utc.isoformat(),
                }
                for t in canonical_turns
            ],
            "metadata": _normalize_metadata(raw.metadata),
        }
        encoded = json.dumps(
            canonical_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def normalize(
        self,
        *,
        event_id: UUID,
        idempotency_key: str,
        payload_digest: str,
        received_at_utc: datetime,
        raw: RawConversationPayload,
    ) -> NormalizedConversationEvent:
        """Produce immutable NormalizedConversationEvent preserving raw and NFC text."""
        clean_idempotency = _normalize_identifier(idempotency_key, field_name="X-Idempotency-Key")
        return NormalizedConversationEvent(
            event_id=event_id,
            source_system=_normalize_identifier(raw.source_system, field_name="source_system"),
            idempotency_key=clean_idempotency,
            conversation_id=_normalize_identifier(
                raw.conversation_id, field_name="conversation_id"
            ),
            agent_id=_normalize_identifier(raw.agent_id, field_name="agent_id"),
            event_type=raw.event_type,
            occurred_at_utc=_to_utc(raw.occurred_at, field_name="occurred_at"),
            received_at_utc=_to_utc(received_at_utc, field_name="received_at_utc"),
            payload_digest=payload_digest,
            turns=self._canonical_turns(raw),
            metadata=_normalize_metadata(raw.metadata),
        )
