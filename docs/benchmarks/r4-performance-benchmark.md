# SentinelVoice — R4 Step 2: Reproducible Performance Benchmark Report

- **CPU-Only Run Timestamp (UTC):** `2026-12-04T17:08:25.038177+00:00`
- **PostgreSQL Run Timestamp (UTC):** `2026-12-04T17:19:18.482787+00:00`
- **Target Capacity Envelope ([requirements.md](../requirements.md#L30)):** `100,000` daily calls (`~1.16` calls/sec average; `~12–25` calls/sec peak burst assuming 10x–20x peak)

---

## 1. Execution Scope & Verification Summary

Both benchmark suites in [run_benchmark.py](../../tests/performance/run_benchmark.py) have been executed cleanly on the target local Windows workstation, **kept strictly separate**:

1. **CPU-Only / In-Memory Deterministic Benchmarks (`--mode cpu-only`, UTC `2026-12-04T17:08:25Z`):**
   - Normalization + deterministic safety policy + Invariants `INV-A`–`INV-G` (`1, 5, 10, 25` concurrency).
   - Audit evidence sanitization + canonical SHA-256 hashing + in-memory chain append (`1, 5, 10, 25` concurrency).
   - Paginated tamper-evident hash-chain verification (`AuditTrailService.verify_chain`, `_VERIFY_PAGE_SIZE = 500`) across `500`, `1,000`, `2,500`, and `5,000` in-memory records with `tracemalloc` and Windows process RSS (`K32GetProcessMemoryInfo`).
2. **Live PostgreSQL Benchmarks (`--mode postgres`, UTC `2026-12-04T17:19:18.482787+00:00`):**
   - Executed against dedicated isolated database `sentinelvoice_test` on PostgreSQL `18.6` (with `--concurrency 1 5 10 25 --warmup 25 --requests-per-level 200 --worker-events 100 --chain-sizes 500 1000 2500`).
   - Covered HTTP ingestion (`POST /v1/events` via `ASGITransport`), `OutboxWorker` concurrent drain, PostgreSQL audit append (`audit_chain_head` lock), PostgreSQL paginated chain verification, mixed concurrent ingestion + worker workload, and the 25-racer same-conversation CAS contention probe.
3. **Full PostgreSQL-Enabled Pytest Suite (local verified baseline alongside benchmark run):**
   - `156 passed in 66.57 seconds, 0 failures, 0 skips` (including unit, invariant, adversarial, performance harness, PostgreSQL integration, and PostgreSQL concurrency tests).

> **Note on Locust HTTP Simulation:** [locustfile.py](../../tests/performance/locustfile.py) provides the synthetic `POST /v1/events` load profile targeting an external Uvicorn server; headless Locust load runs against a standalone server process were not part of this benchmark run.

---

## 2. Environment, Hardware & Software Versions

| Component | Measured Value |
|---|---|
| Operating System | Microsoft Windows 10 Pro (`10.0.19045`, build `19045`, 64-bit) |
| CPU | Intel(R) Core(TM) i5-6300U CPU @ 2.40GHz (`2` physical cores, `4` logical CPUs) |
| Physical RAM | `8,264,996 KB` (`~7.88 GiB`) |
| Python Runtime | Python `3.12.7` |
| Dedicated Benchmark Database | `sentinelvoice_test` on PostgreSQL `18.6` (`postgresql-x64-18` local service on `127.0.0.1:5432`) |
| FastAPI / Uvicorn | `fastapi==0.135.1`, `uvicorn==0.41.0` |
| Persistence Drivers | `sqlalchemy==2.0.34`, `asyncpg==0.30.0`, `alembic==1.14.1` |
| Pydantic | `pydantic==2.13.4`, `pydantic-settings==2.15.0` |
| Load / Test Tooling | `locust==2.32.10`, `pytest==8.4.2`, `httpx==0.28.1` |
| Isolation Guard | `_assert_isolated_test_db_url()` enforces `test`/`bench` DB naming and truncates tables only in `sentinelvoice_test` |

---

## 3. Workload Methodology

1. **Synthetic Workload Design:**
   - Strictly synthetic 1-turn conversation events conforming to [`RawConversationPayload`](../../src/sentinelvoice/ingestion/interfaces.py#L35-L68) (`CONVERSATION_STARTED` / `CONVERSATION_TURN`) with unique per-operation `X-Idempotency-Key` values so benchmarks test distinct writes rather than idempotency-replay shortcuts.
   - Zero production data and zero real PII.
2. **CPU-Only Measurement Parameters (`--mode cpu-only`):**
   - `50` warm-up ops (`0.0255 s` pipeline, `0.0169 s` audit append, `0.0251 s` verification warm-up), `500` measured ops per concurrency level (`1, 5, 10, 25`), chain sizes `500, 1000, 2500, 5000`, `tracemalloc` + OS RSS memory telemetry.
3. **PostgreSQL Measurement Parameters (`--mode postgres`):**
   - Executed against dedicated `sentinelvoice_test` after Alembic `upgrade head` and per-run table reset (`TRUNCATE ... RESTART IDENTITY CASCADE`).
   - API ingestion, PostgreSQL audit append, and mixed ingestion+worker used `25` warm-up ops (`POST /v1/events` warmup) and `200` measured operations per concurrency level (`1, 5, 10, 25`).
   - Outbox worker drain seeded `100` synthetic events per run across `worker_concurrency = 1, 5, 10, 25` (`outbox_poll_interval_seconds = 0.01`, `outbox_batch_size = max(10, concurrency)`) plus `Default 8` (`worker_concurrency = 8`, `outbox_poll_interval_seconds = 0.5`, `outbox_batch_size = 10`).
   - Default SQLAlchemy async pool ([engine.py](../../src/sentinelvoice/persistence/engine.py#L13-L21)): `db_pool_size = 20`, `db_max_overflow = 10`, `pool_pre_ping = True`.

---

## 4. CPU-Only / In-Memory Benchmarks (`--mode cpu-only`, UTC `2026-12-04T17:08:25Z`)

> **Scope Distinction:** Section 4 measures pure in-process Python CPU + memory behavior (no PostgreSQL WAL commits, network round trips, or DB locks). **Do not combine or compare these numbers directly with Section 5 PostgreSQL results.**

### 4.1 Deterministic Pipeline (Normalization + Policy Engine + Invariants A–G)

Workload: `50` warm-up ops (`0.0255 s`), `500` measured ops per concurrency level.

| Concurrency | Ops (`Success / Error`) | Warm-up | Wall Time (s) | Throughput (ops/s) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Peak `tracemalloc` (KiB) | Process RSS After (MiB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 500 (`500 / 0`) | 50 (`0.0255 s`) | 1.0362 | 482.51 | 2.014 | 1.838 | 3.498 | 4.418 | 4.950 | 585.51 | 74.23 |
| 5 | 500 (`500 / 0`) | 50 (`0.0255 s`) | 1.4314 | 349.30 | 2.796 | 2.086 | 6.047 | 9.361 | 25.223 | 525.44 | 74.53 |
| 10 | 500 (`500 / 0`) | 50 (`0.0255 s`) | 1.0998 | 454.64 | 2.141 | 1.831 | 4.118 | 5.407 | 8.207 | 447.19 | 74.64 |
| 25 | 500 (`500 / 0`) | 50 (`0.0255 s`) | 1.8690 | 267.52 | 3.661 | 2.286 | 7.956 | 24.950 | 42.434 | 439.54 | 74.67 |

### 4.2 Audit Sanitization + Canonical Payload Digest + In-Memory Append

Workload: `50` warm-up ops (`0.0169 s`), `500` measured ops per concurrency level.

| Concurrency | Ops (`Success / Error`) | Warm-up | Wall Time (s) | Throughput (ops/s) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Peak `tracemalloc` (KiB) | Process RSS After (MiB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 500 (`500 / 0`) | 50 (`0.0169 s`) | 0.6202 | 806.13 | 1.184 | 1.094 | 1.671 | 2.374 | 3.315 | 2473.88 | 77.70 |
| 5 | 500 (`500 / 0`) | 50 (`0.0169 s`) | 0.8077 | 619.01 | 1.400 | 1.352 | 2.966 | 3.444 | 3.951 | 2471.59 | 77.68 |
| 10 | 500 (`500 / 0`) | 50 (`0.0169 s`) | 0.6756 | 740.12 | 1.297 | 1.171 | 2.409 | 3.046 | 3.545 | 2534.89 | 77.86 |
| 25 | 500 (`500 / 0`) | 50 (`0.0169 s`) | 0.6454 | 774.70 | 1.239 | 1.120 | 1.868 | 2.760 | 3.316 | 2471.35 | 77.93 |

### 4.3 Paginated `AuditTrailService.verify_chain()` Scaling (In-Memory Repo, `_VERIFY_PAGE_SIZE = 500`)

Workload: Pre-seeded `5,000`-record hash chain, warm-up `verify_chain(from_sequence=1, limit=50)` (`0.0251 s`), verified paginated sweeps across `500`–`5,000` records.

| Chain Size | Checked Records | Valid | Warm-up | Duration (ms) | Rate (records/s) | Peak `tracemalloc` (KiB) | Process RSS After (MiB) |
|---:|---:|---|---:|---:|---:|---:|---:|
| 500 | 500 | `true` | 50 (`0.0251 s`) | 362.207 | 1380.42 | 8.61 | 97.34 |
| 1000 | 1000 | `true` | 50 (`0.0251 s`) | 496.232 | 2015.19 | 14.77 | 97.34 |
| 2500 | 2500 | `true` | 50 (`0.0251 s`) | 1120.841 | 2230.47 | 15.00 | 97.36 |
| 5000 | 5000 | `true` | 50 (`0.0251 s`) | 2484.715 | 2012.30 | 14.96 | 97.36 |

**In-memory verification memory behavior:** The `5,000`-record in-memory audit chain was preloaded in memory before starting each verification measurement window. Verification time scales linearly (`O(N)`), while reported `tracemalloc` values (`14.77–15.00 KiB` across `1,000`–`5,000` records) represent **incremental Python heap allocations during the paginated verification pass itself** rather than the total memory footprint of the preloaded chain (`Process RSS After` reflects full process Working Set RSS including the preloaded records, remaining essentially flat at `97.34` → `97.36 MiB`).

---

## 5. Live PostgreSQL Benchmarks (`--mode postgres`, UTC `2026-12-04T17:19:18.482787+00:00`)

> **Scope Distinction:** Section 5 reports actual end-to-end measurements against PostgreSQL `18.6` (`sentinelvoice_test`) with real SQLAlchemy async transactions, WAL persistence, row locks, and repository operations.

### 5.1 API Ingestion (`POST /v1/events`, Worker Disabled)

Workload: `25` warm-up requests followed by `200` operations per concurrency level (`200 / 200` succeeded at every concurrency level; `0` errors).

| Concurrency | Ops (`Success / Error`) | Throughput (ops/s) | p50 (ms) | p95 (ms) | p99 (ms) |
|---:|---:|---:|---:|---:|---:|
| 1 | 200 (`200 / 0`) | 28.00 | 34.915 | 37.725 | 43.385 |
| 5 | 200 (`200 / 0`) | 26.46 | 160.944 | 259.746 | 781.169 |
| 10 | 200 (`200 / 0`) | 20.44 | 427.594 | 738.974 | 1507.073 |
| 25 | 200 (`200 / 0`) | 21.13 | 848.314 | 3333.656 | 3550.284 |

### 5.2 Outbox Worker Backlog Drain (`worker_events = 100`)

Workload: Seeded `100` pending outbox events per configuration; all `100` events processed cleanly in every run (`0` errors). Concurrency runs `1, 5, 10, 25` used tuned polling (`outbox_poll_interval_seconds = 0.01`); `Default 8` used default `worker_concurrency = 8`, `outbox_batch_size = 10`, `outbox_poll_interval_seconds = 0.5`.

| Concurrency / Config | Processed Events (`Success / Error`) | Throughput (events/s) | p50 (ms) | p95 (ms) |
|---:|---:|---:|---:|---:|
| 1 (`poll=0.01s`) | 100 (`100 / 0`) | 6.72 | 89.680 | 190.911 |
| 5 (`poll=0.01s`) | 100 (`100 / 0`) | 9.13 | 373.807 | 536.804 |
| 10 (`poll=0.01s`) | 100 (`100 / 0`) | 7.63 | 891.831 | 2316.751 |
| 25 (`poll=0.01s`) | 100 (`100 / 0`) | 6.13 | 2879.677 | 6955.586 |
| Default 8 (`poll=0.5s`) | 100 (`100 / 0`) | 7.99 | 502.970 | 1673.776 |

### 5.3 PostgreSQL Audit Append (`audit_chain_head` Row Lock)

Workload: `200` concurrent `AuditTrailService.record_event()` transactions inside `PostgresUnitOfWork` per concurrency level; all `200` operations succeeded at every level (`0` errors).

| Concurrency | Ops (`Success / Error`) | Throughput (ops/s) | p50 (ms) | p95 (ms) |
|---:|---:|---:|---:|---:|
| 1 | 200 (`200 / 0`) | 53.47 | 16.462 | 26.017 |
| 5 | 200 (`200 / 0`) | 36.28 | 99.217 | 264.043 |
| 10 | 200 (`200 / 0`) | 45.30 | 157.283 | 508.864 |
| 25 | 200 (`200 / 0`) | 32.18 | 416.100 | 3054.743 |

### 5.4 PostgreSQL Paginated Audit-Chain Verification (`_VERIFY_PAGE_SIZE = 500`)

Workload: Database-seeded chains verified end-to-end via SQLAlchemy async queries + `AuditTrailService.verify_chain()`.

| Records | Duration (ms) | Records/sec | Valid |
|---:|---:|---:|---|
| 500 | 285.213 | 1753.07 | Yes |
| 1000 | 620.666 | 1611.17 | Yes |
| 2500 | 1478.684 | 1690.69 | Yes |

### 5.5 Mixed Ingestion & Active Worker Contention (`POST /v1/events` + Active `OutboxWorker`)

Workload: `200` concurrent HTTP ingestion requests at each concurrency level while an `8`-worker `OutboxWorker` (`poll = 0.02s`, `batch_size = 10`) concurrently claims, transitions conversations, writes processing receipts, and appends audit records; all `200` requests succeeded at every level (`0` errors).

| Concurrency | Ops (`Success / Error`) | Throughput (ops/s) | p50 (ms) | p95 (ms) |
|---:|---:|---:|---:|---:|
| 1 | 200 (`200 / 0`) | 7.12 | 132.000 | 159.515 |
| 5 | 200 (`200 / 0`) | 6.99 | 665.471 | 886.666 |
| 10 | 200 (`200 / 0`) | 8.06 | 1121.519 | 1697.206 |
| 25 | 200 (`200 / 0`) | 10.91 | 1787.411 | 6937.276 |

### 5.6 Conversation Optimistic CAS Contention Probe

Workload: `25` simultaneous `apply_transition_cas()` writers targeting the same `conversation_id` at `expected_state_version = 1`:

- **Concurrent racers:** `25`
- **Successful state transitions:** `1`
- **State-version conflicts (`StateVersionConflictError`):** `24`

This demonstrates deterministic optimistic concurrency conflict detection (`state_version` CAS) when concurrent transactions attempt to mutate the same conversation aggregate simultaneously: exactly one writer advances the version while the remaining `24` fail closed without lost updates or torn state transitions.

---

## 6. Raw Measured CPU-Only JSON (`--mode cpu-only`, UTC `2026-12-04T17:08:25Z`)

```json
{
  "timestamp_utc": "2026-12-04T17:08:25.038177+00:00",
  "mode": "cpu-only",
  "environment": {
    "python": "3.12.7",
    "platform": "Windows-10-10.0.19045-SP0",
    "cpu_count_logical": 4,
    "test_db_url_configured": false,
    "test_db_url_redacted": "<unset>"
  },
  "parameters": {
    "concurrency_levels": [1, 5, 10, 25],
    "warmup_ops": 50,
    "requests_per_level": 500,
    "worker_events": 100,
    "chain_sizes": [500, 1000, 2500, 5000]
  },
  "cpu_only": {
    "pipeline_normalize_policy_invariant": [
      {"name": "cpu_normalize_policy_invariant", "concurrency": 1, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0255, "wall_seconds": 1.0362, "throughput_ops_per_sec": 482.51, "p50_ms": 1.838, "p95_ms": 3.498, "p99_ms": 4.418, "mean_ms": 2.014, "max_ms": 4.95, "peak_traced_kib": 585.51, "rss_after_mib": 74.23},
      {"name": "cpu_normalize_policy_invariant", "concurrency": 5, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0255, "wall_seconds": 1.4314, "throughput_ops_per_sec": 349.3, "p50_ms": 2.086, "p95_ms": 6.047, "p99_ms": 9.361, "mean_ms": 2.796, "max_ms": 25.223, "peak_traced_kib": 525.44, "rss_after_mib": 74.53},
      {"name": "cpu_normalize_policy_invariant", "concurrency": 10, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0255, "wall_seconds": 1.0998, "throughput_ops_per_sec": 454.64, "p50_ms": 1.831, "p95_ms": 4.118, "p99_ms": 5.407, "mean_ms": 2.141, "max_ms": 8.207, "peak_traced_kib": 447.19, "rss_after_mib": 74.64},
      {"name": "cpu_normalize_policy_invariant", "concurrency": 25, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0255, "wall_seconds": 1.869, "throughput_ops_per_sec": 267.52, "p50_ms": 2.286, "p95_ms": 7.956, "p99_ms": 24.95, "mean_ms": 3.661, "max_ms": 42.434, "peak_traced_kib": 439.54, "rss_after_mib": 74.67}
    ],
    "audit_sanitize_hash_append": [
      {"name": "cpu_audit_sanitize_hash_append", "concurrency": 1, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0169, "wall_seconds": 0.6202, "throughput_ops_per_sec": 806.13, "p50_ms": 1.094, "p95_ms": 1.671, "p99_ms": 2.374, "mean_ms": 1.184, "max_ms": 3.315, "peak_traced_kib": 2473.88, "rss_after_mib": 77.7},
      {"name": "cpu_audit_sanitize_hash_append", "concurrency": 5, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0169, "wall_seconds": 0.8077, "throughput_ops_per_sec": 619.01, "p50_ms": 1.352, "p95_ms": 2.966, "p99_ms": 3.444, "mean_ms": 1.558, "max_ms": 3.951, "peak_traced_kib": 2471.59, "rss_after_mib": 77.68},
      {"name": "cpu_audit_sanitize_hash_append", "concurrency": 10, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0169, "wall_seconds": 0.6756, "throughput_ops_per_sec": 740.12, "p50_ms": 1.171, "p95_ms": 2.409, "p99_ms": 3.046, "mean_ms": 1.297, "max_ms": 3.545, "peak_traced_kib": 2534.89, "rss_after_mib": 77.86},
      {"name": "cpu_audit_sanitize_hash_append", "concurrency": 25, "total_ops": 500, "success_ops": 500, "error_ops": 0, "warmup_ops": 50, "warmup_seconds": 0.0169, "wall_seconds": 0.6454, "throughput_ops_per_sec": 774.7, "p50_ms": 1.12, "p95_ms": 1.868, "p99_ms": 2.76, "mean_ms": 1.239, "max_ms": 3.316, "peak_traced_kib": 2471.35, "rss_after_mib": 77.93}
    ],
    "audit_verify_chain": [
      {"backend": "in_memory_cpu", "chain_size": 500, "checked_records": 500, "valid": true, "warmup_ops": 50, "warmup_seconds": 0.0251, "duration_ms": 362.207, "records_per_sec": 1380.42, "peak_traced_kib": 8.61, "rss_after_mib": 97.34},
      {"backend": "in_memory_cpu", "chain_size": 1000, "checked_records": 1000, "valid": true, "warmup_ops": 50, "warmup_seconds": 0.0251, "duration_ms": 496.232, "records_per_sec": 2015.19, "peak_traced_kib": 14.77, "rss_after_mib": 97.34},
      {"backend": "in_memory_cpu", "chain_size": 2500, "checked_records": 2500, "valid": true, "warmup_ops": 50, "warmup_seconds": 0.0251, "duration_ms": 1120.841, "records_per_sec": 2230.47, "peak_traced_kib": 15.0, "rss_after_mib": 97.36},
      {"backend": "in_memory_cpu", "chain_size": 5000, "checked_records": 5000, "valid": true, "warmup_ops": 50, "warmup_seconds": 0.0251, "duration_ms": 2484.715, "records_per_sec": 2012.3, "peak_traced_kib": 14.96, "rss_after_mib": 97.36}
    ]
  }
}
```

---

## 7. Honest Bottleneck Analysis & Realistic Scaling Limits

The measured PostgreSQL and CPU telemetry reveals clear structural bottlenecks on this single-node hardware:

1. **Global Audit-Chain Head-Row Lock Serialization (`audit_chain_head`):**
   - [`PostgresAuditRepository.append_audit_record()`](../../src/sentinelvoice/persistence/repositories.py#L972-L1046) acquires `SELECT ... FROM audit_chain_head WHERE chain_id = 'global' FOR UPDATE` inside the active [`PostgresUnitOfWork`](../../src/sentinelvoice/persistence/uow.py) transaction, holding that exclusive row lock until transaction commit.
   - Measured impact in direct audit appends: throughput peaks at `53.47 ops/s` (`p50 = 16.462 ms`) at `concurrency=1` and drops to `32.18 ops/s` (`p50 = 416.100 ms`, `p95 = 3054.743 ms`) at `concurrency=25` due to lock queueing on the single `global` row.

2. **API Ingestion Throughput Saturation & Latency Growth Under Concurrency:**
   - Isolated `POST /v1/events` throughput peaks at `28.00 ops/s` (`p50 = 34.915 ms`, `p99 = 43.385 ms`) at `concurrency=1`, slipping to `26.46 ops/s` (`c=5`), `20.44 ops/s` (`c=10`), and `21.13 ops/s` (`c=25`).
   - Meanwhile queueing behind `audit_chain_head` and synchronous WAL commits drives `p50` up ~`24x` (`34.915 ms` → `848.314 ms`) and `p99` up ~`82x` (`43.385 ms` → `3550.284 ms`). Adding concurrent HTTP clients increases tail latency without yielding higher ingestion throughput.

3. **Non-Monotonic Worker Scaling & Handler Lock Hold Time:**
   - `OutboxWorker` drain throughput peaks modestly at `concurrency=5` (`9.13 events/s`), then declines at `concurrency=10` (`7.63 events/s`, `p95 = 2316.751 ms`) and `concurrency=25` (`6.13 events/s`, `p95 = 6955.586 ms`). `Default 8` (`poll = 0.5s`) delivers `7.99 events/s`.
   - Because each worker task performs conversation state lookup/bootstrap + state transition + processing receipt write + **2** serialized `audit_chain_head`-locked audit appends inside its UoW transaction (plus [`OutboxWorker._run_loop()`](../../src/sentinelvoice/processing/worker.py#L235-L248) sleeping `poll_interval_seconds` on full waves), higher in-process worker concurrency intensifies lock and WAL contention instead of increasing drain rate.

4. **Severe Tail-Latency Inflation Under Mixed Ingestion + Active Worker Workload:**
   - When `POST /v1/events` runs concurrently with an active `8`-worker `OutboxWorker`, single-client API ingestion drops from `28.00 ops/s` (`p50 = 34.915 ms`) to `7.12 ops/s` (`p50 = 132.000 ms`)—and at `concurrency=25`, `p95` reaches `6937.276 ms` (`10.91 ops/s`).
   - Both API ingress and background worker transactions contend on the **same global `audit_chain_head` row lock**, the same PostgreSQL instance/disk I/O budget, and SQLAlchemy connection checkout (`db_pool_size=20`, `db_max_overflow=10`).

5. **Constrained Local Test Hardware & Synthetic Workload Boundaries:**
   - All measurements ran on a single 2-core / 4-logical-CPU Windows 10 laptop (`~7.88 GiB` RAM) hosting both PostgreSQL `18.6` (with full ACID durability/fsync on local storage) and the Python client/server process on loopback.
   - Events used compact 1-turn synthetic payloads (`CONVERSATION_STARTED`); larger payloads (up to `1 MiB` / `500` turns) and multi-turn conflict bursts would further degrade PostgreSQL latency.

6. **Realistic Scaling Conclusions:**
   - **No linear scalability claim:** Throughput across PostgreSQL-backed ingestion, worker processing, and audit appends does **not** scale linearly with concurrency under the current single global hash-chain design.
   - **No production SLA / 100,000 calls/day claim:** While `28.00 ops/s` isolated ingestion (`c=1`) numerically exceeds `~1.16 calls/sec` average and `25 calls/sec` peak in single-writer isolation, **mixed workload ingestion+worker drops to `6.99–10.91 ops/s` with `p95` up to `6.94 s`**. These single-laptop results do **not** validate production SLA compliance or `100,000 calls/day` burst capacity with headroom; dedicated server hardware and either per-conversation/periodic batch anchoring or decoupled async audit chaining would be required for high-concurrency throughput scaling.

---

## 8. Exact Reproduction Commands

1. **CPU / In-Memory Deterministic & Paginated Verification Benchmark:**
```powershell
.\.venv\Scripts\python.exe tests/performance/run_benchmark.py --mode cpu-only --concurrency 1 5 10 25 --warmup 50 --requests-per-level 500 --chain-sizes 500 1000 2500 5000
```

2. **PostgreSQL End-to-End Benchmark (against isolated `sentinelvoice_test` DB):**
```powershell
$env:SENTINELVOICE_TEST_DATABASE_URL = "postgresql+asyncpg://<user>:<password>@127.0.0.1:5432/sentinelvoice_test"
.\.venv\Scripts\python.exe tests/performance/run_benchmark.py --mode postgres --concurrency 1 5 10 25 --warmup 25 --requests-per-level 200 --worker-events 100 --chain-sizes 500 1000 2500
```

3. **Benchmark Harness & Full PostgreSQL Pytest Suite:**
```powershell
.\.venv\Scripts\pytest.exe tests/performance/test_benchmark_harness.py -v
.\.venv\Scripts\pytest.exe -v
```

---

## 9. Explicit Limitations & Caveats

- **ASGITransport vs TCP socket:** `run_benchmark.py` drives FastAPI via `httpx.ASGITransport` rather than an external TCP/Uvicorn listener; socket/HTTP wire overhead is excluded from API timings (use [locustfile.py](../../tests/performance/locustfile.py) against Uvicorn when measuring TCP/network stack behavior).
- **Local laptop resource contention:** Co-locating PostgreSQL `18.6` WAL fsync and Python asyncio load generation on a 2C/4T Windows laptop creates shared CPU/disk scheduling contention that elevates `p95`/`p99` tails under high concurrency.
- **No SLA / 100k-day certification:** Measurements reflect deterministic correctness under real PostgreSQL locking on local hardware, not production cluster capacity or 24-hour soak testing.
