"""Typed domain exception hierarchy for explicit failure classification."""


class SentinelVoiceError(Exception):
    """Base exception for all SentinelVoice domain and infrastructure errors."""

    def __init__(self, message: str, *, error_code: str = "SENTINELVOICE_ERROR") -> None:
        super().__init__(message)
        self.error_code = error_code


class PermanentValidationError(SentinelVoiceError):
    """Raised when input fails structural, encoding, or schema invariants."""

    def __init__(self, message: str, *, error_code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class MissingIdempotencyKeyError(PermanentValidationError):
    """Raised when the X-Idempotency-Key header is missing or blank."""

    def __init__(self, message: str = "Missing required X-Idempotency-Key header.") -> None:
        super().__init__(message, error_code="MISSING_IDEMPOTENCY_KEY")


class MalformedJsonError(PermanentValidationError):
    """Raised when request body is not valid UTF-8 JSON."""

    def __init__(self, message: str = "Malformed JSON request payload.") -> None:
        super().__init__(message, error_code="MALFORMED_JSON")


class PayloadTooLargeError(PermanentValidationError):
    """Raised when raw request body exceeds configured max_payload_bytes."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__(
            f"Request payload exceeds maximum allowed size of {max_bytes} bytes.",
            error_code="PAYLOAD_TOO_LARGE",
        )


class UnsupportedEventTypeError(PermanentValidationError):
    """Raised when event_type is not in the supported EventType registry."""

    def __init__(self, event_type: str) -> None:
        super().__init__(
            f"Unsupported event_type '{event_type}'.",
            error_code="UNSUPPORTED_EVENT_TYPE",
        )


class IdempotencyConflictError(SentinelVoiceError):
    """Raised when an idempotency key is reused with a different payload digest."""

    def __init__(
        self,
        message: str = "Idempotency key already used with a different payload digest.",
    ) -> None:
        super().__init__(message, error_code="IDEMPOTENCY_CONFLICT")


class TransientProcessingError(SentinelVoiceError):
    """Raised for retryable infrastructure failures (DB blip, queue saturation)."""

    def __init__(self, message: str, *, error_code: str = "TRANSIENT_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class DatabaseUnavailableError(TransientProcessingError):
    """Raised when PostgreSQL cannot be reached or fails during a transaction."""

    def __init__(
        self,
        message: str = "Persistence backend is temporarily unavailable.",
    ) -> None:
        super().__init__(message, error_code="DATABASE_UNAVAILABLE")


class CriticalSafetyEvaluationError(SentinelVoiceError):
    """Raised when deterministic evaluation or audit persistence encounters a critical fault."""

    def __init__(self, message: str, *, error_code: str = "CRITICAL_EVALUATION_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class OutboxLeaseLostError(SentinelVoiceError):
    """Raised when a worker attempts to transition an outbox row after losing its lease."""

    def __init__(
        self,
        message: str = "Outbox lease ownership was lost or reclaimed by another worker.",
    ) -> None:
        super().__init__(message, error_code="OUTBOX_LEASE_LOST")


class InvalidOutboxTransitionError(SentinelVoiceError):
    """Raised when an outbox state transition is invalid for the current record state."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="INVALID_OUTBOX_TRANSITION")


class RetryableHandlerError(TransientProcessingError):
    """Raised by an outbox event handler to request bounded retry with backoff."""

    def __init__(
        self,
        message: str = "Transient handler failure.",
        *,
        error_code: str = "HANDLER_RETRYABLE_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)


class PermanentHandlerError(PermanentValidationError):
    """Raised by an outbox event handler when retries cannot succeed."""

    def __init__(
        self,
        message: str = "Permanent handler failure.",
        *,
        error_code: str = "HANDLER_PERMANENT_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)


class ConversationNotFoundError(SentinelVoiceError):
    """Raised when a conversation aggregate does not exist in persistence."""

    def __init__(self, conversation_id: str) -> None:
        super().__init__(
            f"Conversation '{conversation_id}' was not found.",
            error_code="CONVERSATION_NOT_FOUND",
        )


class InvalidConversationTransitionError(PermanentValidationError):
    """Raised when a requested conversation lifecycle state transition is forbidden."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "INVALID_CONVERSATION_TRANSITION",
    ) -> None:
        super().__init__(message, error_code=error_code)


class TurnOrderingError(PermanentValidationError):
    """Raised on duplicate, out-of-order, or non-monotonic conversation turns."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "TURN_ORDERING_VIOLATION",
    ) -> None:
        super().__init__(message, error_code=error_code)


class InvariantViolationError(PermanentValidationError):
    """Raised when one or more conversation safety invariants fail (fail-closed)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "CONVERSATION_INVARIANT_VIOLATION",
    ) -> None:
        super().__init__(message, error_code=error_code)


class StateVersionConflictError(TransientProcessingError):
    """Raised on optimistic concurrency state_version mismatch during state update."""

    def __init__(
        self,
        message: str = "Conversation state_version conflict; state was modified concurrently.",
    ) -> None:
        super().__init__(message, error_code="STATE_VERSION_CONFLICT")


class AuthenticationError(SentinelVoiceError):
    """Raised when ingress service-to-service credentials are missing or invalid."""

    def __init__(
        self,
        message: str = "Valid bearer authentication credential is required.",
        *,
        error_code: str = "AUTHENTICATION_REQUIRED",
    ) -> None:
        super().__init__(message, error_code=error_code)


class AuditConflictError(SentinelVoiceError):
    """Raised when an audit idempotency key is reused with different canonical content."""

    def __init__(
        self,
        message: str = "Audit idempotency key reused with conflicting canonical payload digest.",
    ) -> None:
        super().__init__(message, error_code="AUDIT_IDEMPOTENCY_CONFLICT")


class AuditSanitizationError(PermanentValidationError):
    """Raised when audit evidence or metadata violates safety/size/type constraints."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "AUDIT_SANITIZATION_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)


class AuditChainIntegrityError(CriticalSafetyEvaluationError):
    """Raised when cryptographic audit chain verification detects tampering or gaps."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "AUDIT_CHAIN_INTEGRITY_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)


class AuditPersistenceError(CriticalSafetyEvaluationError):
    """Raised when required safety-critical audit persistence is missing or fails."""

    def __init__(
        self,
        message: str = "Required safety-critical audit persistence failed.",
        *,
        error_code: str = "AUDIT_PERSISTENCE_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)
