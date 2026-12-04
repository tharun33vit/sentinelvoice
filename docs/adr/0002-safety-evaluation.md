# ADR 0002: Deterministic-First Safety Evaluation & Fallible LLM Isolation

- **Status:** Accepted (Phase 0)
- **Date:** 2026-12-04
- **Context:** Auditing AI voice agents requires high trust, auditability, and repeatability. Relying solely on an LLM-as-a-judge introduces non-determinism, prompt-injection vulnerability, external latency, and API outage failure modes.

---

## Decision

SentinelVoice separates safety evaluation into two independent layers:

1. **Trusted Deterministic Core** (`policy_engine` + `invariant_engine`):
   - Pure, synchronous/in-memory, versioned deterministic policy rules and conversation state-machine invariant checks.
   - Completely independent of any LLM provider or external network dependency.
   - Executes first and produces deterministic findings bound to an immutable `policy_version`.
2. **Explicitly Fallible Semantic Layer** (`semantic_evaluator`):
   - Optional, timeout-bounded, schema-validated evaluator for contextual/nuanced risks that deterministic rules cannot cleanly capture.
   - Isolated behind `SemanticEvaluatorProtocol`.

## Rules of Precedence & Fail-Closed Semantics

- **Non-override invariant:** A passing or degraded LLM semantic result can **never** suppress, downgrade, or override a deterministic policy violation or invariant violation.
- **Failure isolation:** If the LLM evaluator times out, errors, or returns malformed output, the evaluation records `semantic_status = DEGRADED` (or `DISABLED`) and proceeds with deterministic + invariant verdicts.
- **Critical safety failure:** If a **deterministic** policy rule, invariant verifier, or audit persistence step raises an unexpected critical error and `SENTINELVOICE_FAIL_CLOSED_ON_CRITICAL_ERROR=true`, the `risk_engine` produces `INDETERMINATE_FAIL_CLOSED` (never `PASS`).

## Consequences

- **Positive:** 100% reproducible deterministic evaluations under an unchanged `policy_version`; fast unit/invariant testing without API keys or mocked LLMs; immune to prompt-injection overrides of core safety rules.
- **Trade-off:** Nuanced semantic violations require careful deterministic rule authoring (e.g., structured state invariants and canonicalized lexical/pattern checks) until the optional Phase 2 semantic evaluator is enabled and benchmarked.
