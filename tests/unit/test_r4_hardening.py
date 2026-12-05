"""Unit regression tests for R4 Step 1D engineering hardening (F-07, F-08, F-09, config)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest

import sentinelvoice.audit.service as audit_service_module
from sentinelvoice.audit import (
    GENESIS_HASH,
    AuditActorType,
    AuditChainFailureReason,
    AuditChainHeadState,
    AuditEventCategory,
    AuditTrailService,
    AuditWriteResult,
    DurableAuditRecord,
    build_canonical_content_payload,
    compute_audit_record_hash,
    compute_canonical_payload_digest,
    sanitize_identifier,
    sanitize_structured_evidence,
)
from sentinelvoice.domain.errors import AuditSanitizationError, PermanentHandlerError
from sentinelvoice.domain.models import EventType, OutboxRecord, OutboxStatus
from sentinelvoice.invariant_engine.handler import ConversationOutboxHandler


class _PaginatedAuditRepo:
    """In-memory repository double recording pagination calls for verify_chain tests."""

    def __init__(self) -> None:
        self.records: list[DurableAuditRecord] = []
        self.head_sequence: int = 0
        self.head_hash: str = GENESIS_HASH
        self.list_calls: list[tuple[int | None, int | None]] = []

    def append_raw(self, count: int) -> None:
        """Append `count` valid chained audit records sequentially."""
        base_time = datetime(2026, 5, 1, 12, 0, tzinfo=UTC)
        for _ in range(count):
            seq = self.head_sequence + 1
            occurred_at = base_time + timedelta(seconds=seq)
            recorded_at = occurred_at
            audit_id = uuid4()
            event_id = uuid4()
            evidence: dict[str, Any] = {"seq": seq}
            canonical_payload = build_canonical_content_payload(
                event_id=event_id,
                conversation_id="conv-page-test",
                ingestion_event_id=None,
                outbox_event_id=None,
                event_type=AuditEventCategory.ACTION_ALLOWED,
                actor_type=AuditActorType.AUDIT_SYSTEM,
                actor_reference="system",
                action_category="read_only",
                decision_outcome="allowed",
                policy_version="v1.0.0",
                policy_set_digest="a" * 64,
                reason_code="TEST_OK",
                structured_evidence=evidence,
                occurred_at=occurred_at,
                correlation_id="corr-page-test",
                idempotency_key=f"idem-{seq}",
            )
            digest = compute_canonical_payload_digest(canonical_payload)
            previous_hash = self.head_hash
            record_hash = compute_audit_record_hash(
                audit_id=audit_id,
                chain_sequence=seq,
                recorded_at=recorded_at,
                canonical_payload_digest=digest,
                previous_hash=previous_hash,
            )
            self.records.append(
                DurableAuditRecord(
                    audit_id=audit_id,
                    chain_sequence=seq,
                    event_id=event_id,
                    conversation_id="conv-page-test",
                    ingestion_event_id=None,
                    outbox_event_id=None,
                    event_type=AuditEventCategory.ACTION_ALLOWED,
                    actor_type=AuditActorType.AUDIT_SYSTEM,
                    actor_reference="system",
                    action_category="read_only",
                    decision_outcome="allowed",
                    policy_version="v1.0.0",
                    policy_set_digest="a" * 64,
                    reason_code="TEST_OK",
                    structured_evidence=evidence,
                    occurred_at=occurred_at,
                    recorded_at=recorded_at,
                    correlation_id="corr-page-test",
                    idempotency_key=f"idem-{seq}",
                    canonical_payload_digest=digest,
                    previous_hash=previous_hash,
                    record_hash=record_hash,
                )
            )
            self.head_sequence = seq
            self.head_hash = record_hash

    async def append_audit_record(self, **kwargs: Any) -> AuditWriteResult:
        raise NotImplementedError

    async def get_by_idempotency_key(self, idempotency_key: str) -> DurableAuditRecord | None:
        return next((r for r in self.records if r.idempotency_key == idempotency_key), None)

    async def list_by_conversation_id(self, conversation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.conversation_id == conversation_id)

    async def list_by_correlation_id(self, correlation_id: str) -> tuple[DurableAuditRecord, ...]:
        return tuple(r for r in self.records if r.correlation_id == correlation_id)

    async def list_chain_records(
        self,
        *,
        from_sequence: int | None = None,
        limit: int | None = None,
    ) -> tuple[DurableAuditRecord, ...]:
        self.list_calls.append((from_sequence, limit))
        filtered = [
            r for r in self.records if from_sequence is None or r.chain_sequence >= from_sequence
        ]
        if limit is not None:
            filtered = filtered[:limit]
        return tuple(filtered)

    async def get_record_hash_by_sequence(self, chain_sequence: int) -> str | None:
        return next(
            (r.record_hash for r in self.records if r.chain_sequence == chain_sequence),
            None,
        )

    async def get_chain_head(self) -> AuditChainHeadState:
        return AuditChainHeadState(
            chain_id="global",
            head_sequence=self.head_sequence,
            head_hash=self.head_hash,
        )


@pytest.mark.unit
async def test_verify_chain_paginates_large_chain_across_500_record_pages() -> None:
    """Full verify_chain verifies >500 records in bounded chunks preserving continuity."""
    repo = _PaginatedAuditRepo()
    repo.append_raw(1050)
    service = AuditTrailService(repository=repo)  # type: ignore[arg-type]

    report = await service.verify_chain()

    assert report.valid is True
    assert report.checked_records == 1050
    assert report.start_sequence == 1
    assert report.end_sequence == 1050
    assert report.latest_hash == repo.head_hash
    assert repo.list_calls == [(1, 500), (501, 500), (1001, 500)]


@pytest.mark.unit
async def test_verify_chain_paginated_detects_later_page_corruption_and_gaps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Paginated verification detects corruption, page-boundary gaps, and head mismatches."""
    monkeypatch.setattr(audit_service_module, "_VERIFY_PAGE_SIZE", 2)

    # 1. Later-page content corruption
    repo_corrupt = _PaginatedAuditRepo()
    repo_corrupt.append_raw(5)
    repo_corrupt.records[3] = repo_corrupt.records[3].model_copy(
        update={"canonical_payload_digest": "f" * 64}
    )
    corrupt_report = await AuditTrailService(repository=repo_corrupt).verify_chain()  # type: ignore[arg-type]
    assert corrupt_report.valid is False
    assert corrupt_report.start_sequence == 1
    assert corrupt_report.checked_records == 4
    assert corrupt_report.end_sequence == 3
    assert corrupt_report.first_invalid is not None
    assert corrupt_report.first_invalid.chain_sequence == 4
    assert (
        corrupt_report.first_invalid.reason_code == AuditChainFailureReason.PAYLOAD_DIGEST_MISMATCH
    )

    # 2. Page-boundary previous_hash mismatch (seq 3, first item of page 2)
    repo_prev = _PaginatedAuditRepo()
    repo_prev.append_raw(5)
    repo_prev.records[2] = repo_prev.records[2].model_copy(update={"previous_hash": "e" * 64})
    prev_report = await AuditTrailService(repository=repo_prev).verify_chain()  # type: ignore[arg-type]
    assert prev_report.valid is False
    assert prev_report.checked_records == 3
    assert prev_report.first_invalid is not None
    assert prev_report.first_invalid.chain_sequence == 3
    assert prev_report.first_invalid.reason_code == AuditChainFailureReason.PREVIOUS_HASH_MISMATCH

    # 3. Missing record at page boundary (sequence 3 deleted from 5-record chain)
    repo_gap = _PaginatedAuditRepo()
    repo_gap.append_raw(5)
    del repo_gap.records[2]
    gap_report = await AuditTrailService(repository=repo_gap).verify_chain()  # type: ignore[arg-type]
    assert gap_report.valid is False
    assert gap_report.checked_records == 3
    assert gap_report.end_sequence == 2
    assert gap_report.first_invalid is not None
    assert gap_report.first_invalid.chain_sequence == 4
    assert gap_report.first_invalid.reason_code == AuditChainFailureReason.SEQUENCE_GAP
    assert "Missing chain_sequence 3" in gap_report.first_invalid.detail

    # 3. Trailing deletion detected even under oversized bounded limit (F-02 edge case)
    repo_tail = _PaginatedAuditRepo()
    repo_tail.append_raw(5)
    repo_tail.records.pop()
    tail_report = await AuditTrailService(repository=repo_tail).verify_chain(  # type: ignore[arg-type]
        from_sequence=3,
        limit=10,
    )
    assert tail_report.valid is False
    assert tail_report.first_invalid is not None
    assert tail_report.first_invalid.chain_sequence == 5
    assert tail_report.first_invalid.reason_code == AuditChainFailureReason.TRAILING_RECORDS_MISSING

    # 4. Legitimate bounded prefix slice stays valid when more records remain
    repo_valid = _PaginatedAuditRepo()
    repo_valid.append_raw(5)
    slice_report = await AuditTrailService(repository=repo_valid).verify_chain(  # type: ignore[arg-type]
        from_sequence=2,
        limit=2,
    )
    assert slice_report.valid is True
    assert slice_report.checked_records == 2
    assert slice_report.start_sequence == 2
    assert slice_report.end_sequence == 3

    # 5. Persisted chain-head mismatch on multi-page full verification
    repo_valid.head_hash = "0" * 64
    head_mismatch_report = await AuditTrailService(repository=repo_valid).verify_chain()  # type: ignore[arg-type]
    assert head_mismatch_report.valid is False
    assert head_mismatch_report.first_invalid is not None
    assert (
        head_mismatch_report.first_invalid.reason_code
        == AuditChainFailureReason.CHAIN_HEAD_MISMATCH
    )


class _StubStateService:
    """Minimal state service stub for ConversationOutboxHandler error classification test."""

    async def get_conversation(self, conversation_id: str) -> Any:
        raise AssertionError("get_conversation should not be called for invalid payload")

    async def transition_conversation(self, request: Any) -> Any:
        raise AssertionError("transition_conversation should not be called for invalid payload")


class _StubReceiptRepo:
    async def record_receipt_idempotent(self, **kwargs: Any) -> Any:
        raise AssertionError("record_receipt_idempotent should not be called for invalid payload")


class _StubUow:
    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[object]:
        yield object()


@pytest.mark.unit
async def test_handler_classifies_invalid_outbox_payload_without_leaking_input() -> None:
    """Corrupt or schema-invalid outbox payloads raise PermanentHandlerError with opaque message."""
    handler = ConversationOutboxHandler(
        state_service=_StubStateService(),  # type: ignore[arg-type]
        receipt_repository=_StubReceiptRepo(),  # type: ignore[arg-type]
        unit_of_work=_StubUow(),  # type: ignore[arg-type]
    )
    bad_event = OutboxRecord(
        id=uuid4(),
        ingestion_event_id=uuid4(),
        event_type=EventType.CONVERSATION_TURN,
        payload={
            "conversation_id": 123,  # invalid type
            "secret_marker": "DO_NOT_LEAK_THIS_RAW_TEXT",
        },
        status=OutboxStatus.PROCESSING,
        attempt_count=1,
        reclaim_count=0,
        next_attempt_at=datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
        created_at=datetime(2026, 5, 1, 12, 0, tzinfo=UTC),
    )

    with pytest.raises(PermanentHandlerError) as exc_info:
        await handler.handle(bad_event)

    assert exc_info.value.error_code == "INVALID_OUTBOX_PAYLOAD"
    assert "DO_NOT_LEAK_THIS_RAW_TEXT" not in str(exc_info.value)


@pytest.mark.unit
def test_audit_sanitizer_rejects_unicode_format_chars_and_preserves_nfc_text() -> None:
    """AuditSanitizer rejects Cf BiDi/zero-width spoof chars while allowing normal NFC strings."""
    with pytest.raises(AuditSanitizationError) as exc_bidi:
        sanitize_identifier("user\u202eadmin", field_name="actor_reference")
    assert exc_bidi.value.error_code == "AUDIT_INVALID_UNICODE"

    with pytest.raises(AuditSanitizationError) as exc_zw:
        sanitize_structured_evidence(
            {"reason_note": "ok\u200bhidden"},
            max_evidence_bytes=4096,
        )
    assert exc_zw.value.error_code == "AUDIT_INVALID_UNICODE"

    # Normal decomposed accented Latin normalizes cleanly to NFC without rejection.
    clean = sanitize_identifier("Cafe\u0301_User", field_name="actor_reference")
    assert clean == "Caf\u00e9_User"
