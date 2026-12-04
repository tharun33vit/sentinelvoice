"""Module 2: Event Ingestion — envelope validation and idempotent acceptance."""

from sentinelvoice.ingestion.interfaces import (
    EventIngestionProtocol,
    IngestionReceipt,
    RawConversationPayload,
    RawTurnInput,
)
from sentinelvoice.ingestion.service import EventIngestionService

__all__ = [
    "EventIngestionProtocol",
    "EventIngestionService",
    "IngestionReceipt",
    "RawConversationPayload",
    "RawTurnInput",
]
