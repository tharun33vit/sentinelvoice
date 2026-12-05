# Performance & Synthetic Workload Suite (R4 Step 2)

This directory contains the reproducible performance benchmark harness, harness verification tests, and Locust synthetic load profile for SentinelVoice.

## Components

1. **[run_benchmark.py](file:///c:/Users/Admin/Desktop/sentinelvoice/tests/performance/run_benchmark.py)**:
   - **`--mode cpu-only`**: Benchmarks in-process deterministic pipelines (`DeterministicEventNormalizer`, `DeterministicSafetyPolicyEvaluator`, `ConversationInvariantValidator`), audit sanitization/canonical hashing throughput, and paginated `AuditTrailService.verify_chain()` latency & memory (`tracemalloc` + OS process Working Set RSS) across `500`–`5,000` chained records.
   - **`--mode postgres`** / **`--mode all`**: Executes isolated PostgreSQL benchmarks using `SENTINELVOICE_TEST_DATABASE_URL` (guards against truncating non-test/non-bench databases unless `--allow-non-test-db` is explicitly set):
     - Ingestion HTTP API (`POST /v1/events`) throughput & latency across concurrency levels `1, 5, 10, 25`.
     - `OutboxWorker` concurrent drain throughput & latency under concurrency `1, 5, 10, 25` (including tuned `0.01s` vs default `0.5s` poll-interval comparison).
     - PostgreSQL `AuditTrailService.record_event` throughput and paginated `verify_chain()` duration.
     - Mixed concurrent ingestion + worker + 25-racer same-conversation optimistic CAS contention probe.

2. **[locustfile.py](file:///c:/Users/Admin/Desktop/sentinelvoice/tests/performance/locustfile.py)**:
   - Synthetic load generator targeting `POST /v1/events`, `/healthz`, and `/readyz` against a running SentinelVoice API server (`SENTINELVOICE_API_BEARER_TOKEN` required when ingress auth is enabled).

3. **[test_benchmark_harness.py](file:///c:/Users/Admin/Desktop/sentinelvoice/tests/performance/test_benchmark_harness.py)**:
   - `@pytest.mark.performance` tests validating DB URL redaction, non-test database truncation guard, CPU pipeline/500+ record verification execution, and exit-code-`2` blocked behavior when `SENTINELVOICE_TEST_DATABASE_URL` is unset.

## Reproduction Commands

CPU/in-memory deterministic & hash-chain benchmark (no DB required):
```powershell
.\.venv\Scripts\python.exe tests/performance/run_benchmark.py --mode cpu-only --concurrency 1 5 10 25 --warmup 50 --requests-per-level 500 --chain-sizes 500 1000 2500 5000
```

Full benchmark against an isolated PostgreSQL test database:
```powershell
$env:SENTINELVOICE_TEST_DATABASE_URL = "postgresql+asyncpg://<user>:<password>@localhost:5432/sentinelvoice_test"
.\.venv\Scripts\python.exe tests/performance/run_benchmark.py --mode all --concurrency 1 5 10 25 --warmup 25 --requests-per-level 200 --worker-events 100 --chain-sizes 500 1000 2500
```

Locust load test against a running server:
```powershell
$env:SENTINELVOICE_API_BEARER_TOKEN = "<token>"
.\.venv\Scripts\locust.exe -f tests/performance/locustfile.py --headless -u 25 -r 5 -t 30s --host http://127.0.0.1:8000
```
