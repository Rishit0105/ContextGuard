# Local performance measurements

The `python -m contextguard.benchmarks performance` command measures real SDK and SQLite operations. It reports operation totals, successful/denied/failed counts, throughput, mean latency, and p50/p95/p99 latency, together with Python, platform, SQLite, iteration count, concurrency, and executor configuration. Cases include allow/deny authorization, synchronous policy evaluation, same-instance and two-instance authorization, fenced execution with an in-process no-op executor, approval consume-once storage, audit append under two-repository contention, and audit verification.

Example:

```bash
python -m contextguard.benchmarks performance --iterations 50 --concurrency 8 --output performance_reports
```

## Final v0.6.0 measurements

Collected on Python 3.13.5, Windows 11 (`Windows-11-10.0.26300-SP0`), SQLite 3.49.1, 30 operations per case (20 for `audit_chain_verification`), maximum concurrency 4, temporary WAL databases, synchronous in-process no-op executor.

| Operation | Total | Success | Denied | Failed | Ops/s | Mean ms | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `authorization_allow` | 30 | 30 | 0 | 0 | 13.06 | 76.480 | 74.462 | 115.066 | 130.912 |
| `authorization_deny` | 30 | 0 | 30 | 0 | 11.47 | 87.105 | 83.089 | 117.790 | 138.635 |
| `policy_evaluation` | 30 | 30 | 0 | 0 | 39489.27 | 0.012 | 0.010 | 0.013 | 0.040 |
| `authorization_concurrent_same_instance` | 30 | 30 | 0 | 0 | 10.16 | 378.708 | 308.487 | 643.179 | 651.398 |
| `authorization_concurrent_two_sdk_instances` | 30 | 30 | 0 | 0 | 15.99 | 237.767 | 235.852 | 391.414 | 421.223 |
| `enforced_execution_local_executor` | 30 | 30 | 0 | 0 | 4.57 | 835.142 | 747.247 | 1542.780 | 1647.232 |
| `approval_consume_once_storage` | 30 | 30 | 0 | 0 | 186.00 | 18.078 | 5.376 | 66.353 | 99.251 |
| `audit_append_two_repository_contention` | 30 | 30 | 0 | 0 | 174.93 | 19.424 | 5.373 | 83.612 | 95.051 |
| `audit_chain_verification` | 20 | 20 | 0 | 0 | 20.04 | 185.444 | 168.832 | 259.558 | 276.416 |

## v0.5.0 and v0.6.0 comparison

Both runs used the same harness methodology, Python 3.13.5, Windows 11, SQLite 3.49.1, 30 operations per case (20 for audit verification), concurrency 4, and temporary local WAL databases on the same machine. The v0.5.0 numbers come from the baseline run captured earlier on the same machine (`performance-v0.5.0/performance.json`).

| Operation | v0.5.0 mean ms | v0.6.0 mean ms | v0.5.0 ops/s | v0.6.0 ops/s | Throughput change |
|---|---:|---:|---:|---:|---:|
| Authorization allow | 89.554 | 76.480 | 11.16 | 13.06 | +17.0% |
| Authorization deny | 84.786 | 87.105 | 11.79 | 11.47 | -2.7% |
| Policy evaluation | 0.007 | 0.012 | 64836.83 | 39489.27 | -39.1% |
| Concurrent authorization, one instance | 150.577 | 378.708 | 25.39 | 10.16 | -60.0% |
| Concurrent authorization, two instances | 160.723 | 237.767 | 23.57 | 15.99 | -32.2% |
| Enforced execution, local no-op | 691.366 | 835.142 | 5.51 | 4.57 | -17.1% |
| Approval consume-once storage | 14.018 | 18.078 | 207.73 | 186.00 | -10.5% |
| Audit append, two-repository contention | 15.393 | 19.424 | 208.07 | 174.93 | -15.9% |
| Audit chain verification | 9.829 | 185.444 | 379.29 | 20.04 | -94.7% |

## Interpretation

This is a small local microbenchmark, not a statistically significant capacity study. Results vary with host scheduling and SQLite/filesystem load.

Three measured regressions reflect deliberate security/integrity work in v0.6.0:
1. **Concurrent authorization (`-60.0%` single-instance, `-32.2%` two-instance):** `Guard.authorization_lock` serializes full evaluator passes and final revalidation so policy/approval/obligation evaluators never observe interleaved mutable `PolicyEngine` snapshots.
2. **Enforced execution (`-17.1%`) and approval consumption (`-10.5%`):** the durable `security_state.revision` check and update at the SQLite execution fence add transactional write/verification work.
3. **Audit chain verification (`-94.7%`):** `verify_chain_report()` now runs inside a consistent read transaction and performs full Pydantic `AuditEvent` schema validation plus canonical JSON round-trip checking on every stored event, in addition to SHA-256 hash-chain linkage.

These measurements do not prove security or production suitability.
