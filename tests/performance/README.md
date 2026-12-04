# Performance & Synthetic Workload Suite (Phase 2)

Locust load tests in this directory will simulate the 100,000 daily calls envelope
(~1.16 calls/sec average; 10x–20x peak burst simulation) using strictly synthetic
conversation payloads.

> Note: Phase 0 contains only the minimal Locust harness skeleton targeting `/healthz`
> to validate dependency packaging. No throughput or latency benchmarks have been executed.
