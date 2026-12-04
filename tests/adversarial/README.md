# Adversarial Test Suite (Phase 1+)

Planned tests in this directory will cover:
- Prompt-injection and instruction-override transcripts targeting the optional semantic evaluator.
- Unicode homoglyph, zero-width space, BiDi override (`U+202E`), and null-byte normalization attacks.
- Oversized payloads (`> SENTINELVOICE_MAX_PAYLOAD_BYTES`) and excessive turn counts.
- Duplicate/replayed events and conflicting `idempotency_key` payload hashes.
- Malformed JSON and extra-field injection attempts.
