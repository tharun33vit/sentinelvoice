"""Module 9: Audit and Evidence Management — sanitized hash-chained durable records."""

from sentinelvoice.audit.hash_chain import (
    GENESIS_HASH,
    build_canonical_content_payload,
    canonical_json_dumps,
    compute_audit_record_hash,
    compute_canonical_payload_digest,
    verify_audit_chain,
)
from sentinelvoice.audit.interfaces import AuditBuilderProtocol, AuditTrailServiceProtocol
from sentinelvoice.audit.models import (
    AuditActorType,
    AuditChainFailureReason,
    AuditChainHeadState,
    AuditChainInvalidEntry,
    AuditChainVerificationReport,
    AuditEntryInput,
    AuditEventCategory,
    AuditWriteResult,
    DurableAuditRecord,
)
from sentinelvoice.audit.sanitizer import (
    DEFAULT_MAX_EVIDENCE_BYTES,
    REDACTED_PLACEHOLDER,
    sanitize_identifier,
    sanitize_reason_code,
    sanitize_structured_evidence,
)
from sentinelvoice.audit.service import AuditTrailService

__all__ = [
    "DEFAULT_MAX_EVIDENCE_BYTES",
    "GENESIS_HASH",
    "REDACTED_PLACEHOLDER",
    "AuditActorType",
    "AuditBuilderProtocol",
    "AuditChainFailureReason",
    "AuditChainHeadState",
    "AuditChainInvalidEntry",
    "AuditChainVerificationReport",
    "AuditEntryInput",
    "AuditEventCategory",
    "AuditTrailService",
    "AuditTrailServiceProtocol",
    "AuditWriteResult",
    "DurableAuditRecord",
    "build_canonical_content_payload",
    "canonical_json_dumps",
    "compute_audit_record_hash",
    "compute_canonical_payload_digest",
    "sanitize_identifier",
    "sanitize_reason_code",
    "sanitize_structured_evidence",
    "verify_audit_chain",
]
