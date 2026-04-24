# Test Suite Expansion — T1 through T10

The v1.0.0 test suite documented on the [Home page](Home) had 22 automated test points. This page covers the ten-phase expansion (T1–T10) that grew it to **160 passing + 10 documented skips**, closed every "What is NOT tested" row from v1.0, and surfaced six real defects in the process.

## TL;DR

| Phase | Branch | New tests | Biggest deliverable |
|-------|--------|---------:|---------------------|
| T1 | `feature/test-t1-pytest-coverage` | 20 | pytest migration + branch coverage baseline (89.5%) |
| T2 | `feature/test-t2-tls-attacks` | 17 | TLS attack matrix (proto/cipher/chain/handshake/replay) |
| T3 | `feature/test-t3-contract-fuzzing` | 30 | API contract lock + hypothesis fuzzing + header injection |
| T4 | `feature/test-t4-load-performance` | 11 | pytest-benchmark baselines + Locust load SLO |
| T5 | `feature/test-t5-pki-lifecycle` | 13 | CRL/cert-expiry/CA-rotation/allowlist lifecycle |
| T6 | `feature/test-t6-pentest` | 22 | CN injection / info disclosure / log injection |
| T7 | `feature/test-t7-observability` | 16 | Structured JSON logging + health semantics + shutdown |
| T8 | `feature/test-t8-github-actions` | 0 tests (CI infra) | 8-job GitHub Actions pipeline + release + secret-scan |
| T9 | `feature/test-t9-mutation` | 7 | Mutation-kill tests (MU1–MU5) + vulture |
| T10 | `feature/test-t10-realworld` | 19 | Reverse-proxy, degradation, multi-tenant, SDK, compliance |
| **Total** | | **138 new** | **+ 5 production hardening fixes** |

All 10 phases landed as stacked pull requests (#3 → #12). Every phase carries its own handoff summary in the PR description.

## Before vs after

| Property | v1.0 baseline | After T10 |
|----------|:-------------:|:---------:|
| Automated test points | 22 | **170 collected, 160 pass, 10 deliberate skip** |
| Runner | stdlib `unittest` + ad-hoc shell | `pytest` with markers (unit / integration / security / slow / performance / e2e) |
| Branch coverage | untracked | 89.5% (gate 70% in `.coveragerc`, 85% in CI) |
| Structured logging | plain-text | JSON via `logging_config.py` (see [docs/log_schema.md](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/log_schema.md)) |
| Server cert rotation warning | none | `_warn_if_server_cert_near_expiry` at startup |
| Load testing | none | Locust `make load-test` with p95<200ms / p99<500ms / 0% failure SLO |
| CI pipeline | none | 8-job GitHub Actions with matrix (ubuntu-22.04 + 20.04) |
| Secret scanning | pre-commit only | pre-commit + daily CI `gitleaks` |
| Mutation testing | none | mutmut config + 7 targeted kill tests |
| Deployment recipe | none | nginx/Caddy/HAProxy + 4 SDK guides |

## Marker taxonomy

Six test markers registered in `pytest.ini`, selectable at runtime:

| Marker | Purpose | Default run |
|--------|---------|:-----------:|
| `unit` | Pure-function tests; no sockets, no subprocess | `make test-unit`, `make test-all` |
| `integration` | Live server subprocess + real mTLS | `make test-integration`, `make test-all` |
| `slow` | >1s wall-clock; stability, 200-burst concurrency | `make stress` |
| `security` | TLS attacks / pentest / PKI lifecycle | `make test` (PRs) |
| `performance` | pytest-benchmark baselines | `make bench` (manual + main only) |
| `e2e` | Real-world scenarios | `make test-all` (excluding proxy-deferred) |

Combine with boolean expressions: `pytest -m "integration and not slow"` (the fast CI layer).

## Per-phase what and why

### T1 — pytest migration + coverage baseline (20 new tests)

**File:** `tests/test_middleware.py` migrated to pytest + 5 new edge cases; new `tests/test_client_sync.py` (3) + `tests/test_client_async.py` (3) + `tests/conftest.py` with session-scoped `server_process`, `pki_paths`, `client_ssl_context` fixtures.

Makes everything downstream possible. Without a pytest-native runner, later phases couldn't register markers, wire `hypothesis`, hit benchmarks, or plug into CI.

Surfaced defect: `extract_cn()` raised `ValueError` on a malformed Subject RDN shape instead of failing closed. Patched to swallow `TypeError`/`ValueError` and return `None`, consistent with the rest of the fail-closed posture.

### T2 — TLS attack matrix (17 new tests)

**File:** `tests/test_tls_attacks.py` + `tests/_pki_factory.py` (`RogueCA`, `mirror_existing_ca`, `make_self_signed_client`).

Five groups, every test with `ATTACK:` / `EXPECTED:` / `FAILURE_MEANS:` docstring:
- **A** protocol downgrade (TLS 1.0/1.1 rejected, 1.2/1.3 accepted)
- **B** cipher suites (NULL rejected, EXPORT skipped cleanly on OpenSSL 3.x)
- **C** cert chain (expired / not-yet-valid / untrusted intermediate / wrong KeyUsage / self-signed — all rejected)
- **D** handshake manipulation (no SNI / 50 concurrent / slow/incomplete ClientHello)
- **E** replay + session (session resumption / same-serial twins)

Accompanying doc: [`docs/tls_threat_model.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/tls_threat_model.md). The test file is this document in executable form.

### T3 — contract + fuzzing + header injection (30 new tests)

**Files:** `tests/test_api_contracts.py` (22) + `tests/test_api_fuzzing.py` (8) + enhancements to `server.py`.

Two server-side improvements that fell out of writing the contract tests:

1. `/health` now reports `version` (from `app.version`).
2. `POST /data` validates via a new `SensorIn` Pydantic model (was `dict[str, Any] = Body(...)` which accepted any JSON).

Full contract lives at [`docs/api_contract.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/api_contract.md).

Two non-obvious fixes surfaced by fuzz-workload stress:

- The integration fixture used `subprocess.PIPE` without a drainer — pipe buffer filled after ~50 logged requests, wedging the server. Fixed by routing server child stdout to `.server-test-<port>.log`.
- Uvicorn's SIGTERM handler began a graceful drain that never completes on open keep-alive, silently losing subprocess coverage. Fixed with a signal-wrapping bootstrap in `conftest.py` that saves coverage BEFORE uvicorn's handler runs.

### T4 — load + perf (11 new tests)

**Files:** `tests/test_performance.py` (5 pytest-benchmark), `tests/test_concurrency.py` (5 stress), `tests/test_stability.py` (1 soak), `tests/locustfile.py`.

Benchmarks (100 rounds + 5 warmup each):

| ID | What | Budget | Observed |
|----|------|:------:|:--------:|
| PB1 | mTLS handshake + GET /health | 50 ms | ~5.1 ms |
| PB2 | GET /data reuse | 10 ms | ~1.4 ms |
| PB3 | POST /data 1 KB | 15 ms | ~2.2 ms |
| PB4 | `extract_cn` × 10k | 100 ms | ~1.1 ms |
| PB5 | `subject_fingerprint` × 10k | 100 ms | ~12.6 ms |

Concurrency (critical test: **CS3 mixed-fleet race-condition guard** — 20 valid + 10 no-cert + 10 wrong-CN concurrently, asserts exactly those counts).

Stability (ST1): 1000 sequential requests + psutil RSS growth budget (<50 MiB) + p99 drift limit (last 100 ≤ 3× first 100).

Locust: 20 users / 5 rps spawn / 30s run, SLO-gated (0% failures, p95 < 200ms, p99 < 500ms). Typical dev numbers: p95 ~9 ms, p99 ~13 ms.

### T5 — PKI lifecycle (13 passing + 7 deferred)

**Files:** `tests/test_pki_lifecycle.py`, extends `tests/_pki_factory.py` with `make_custom_crl()` (cryptography-based, arbitrary last/nextUpdate).

Five groups: CRL edge cases, cert expiry, server-cert rotation, CA key rotation, allowlist management.

Reproduces the three ultrareview findings that motivated Phase 5:

- **bug002** — fail-open on missing CRL. `CR2` verifies `build_server_context` raises `FileNotFoundError` when the CRL path does not exist.
- **bug004** — CRL expiry time bomb. `CR1` verifies `VERIFY_CRL_CHECK_LEAF` is set on the SSLContext so an expired CRL is refused at handshake (the `_refresh_crl` call at startup pins freshness).
- (Structural, not ultrareview) — `AL3` pins the `frozenset` invariant on `ALLOWED_CLIENT_CNS` so a regression to a list-of-strings (O(n) scan) breaks immediately.

Deferred tests (CR6, EX2 e2e, SR1, SR4, AL1, AL2) all converge on a single SIGHUP-reload feature; the implementation sketch is in [`docs/pki_rotation_runbook.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/pki_rotation_runbook.md) §7.

Bug fix: T2's `attack_leaves` fixture used CN `"client-01"` for three distinct attack leaves. `sign_client` derives the filename from the CN, so every `Leaf.cert` path actually pointed at the LAST-signed file (`wrong_ku`). T2 tests were passing for the wrong reason — `wrong_ku` also fails TLS verification, just via a different code path. Renamed to `client-01-expired` / `-future` / `-wrong-ku` so each leaf lands in its own file.

Server-side additions: `_warn_if_server_cert_near_expiry()` logs a WARNING at startup when the server cert is within 7 days of `notAfter`.

### T6 — security pentest (22 tests) — **two real fixes shipped**

**Files:** `tests/test_security_pentest.py`, `tests/attack_payloads.py`.

Six categories:

- **CI1–CI5** CN injection (ANSI / newline / dotted suffix / null byte / leading space)
- **AB1–AB4** allowlist bypass (uppercase / Unicode identical / duplicate CNs / glob)
- **ID1–ID4** information disclosure (404 headers / 422 body / TLS failure / timing)
- **RS1–RS3** request smuggling (CL+TE / zero-chunk / line folding)
- **PP1–PP3** cert pinning bypass (off-by-one / no pin / MD5 digest)
- **LI1–LI3** log injection (newline in X-Request-ID / audit distinctness / trace id round-trip)

**Real bugs fixed during this phase:**

1. **`ID1` — uvicorn `server: uvicorn` header leak.** Every response carried the product name and version, useful for attackers fingerprinting patch levels. Fixed with `server_header=False, date_header=False` in `uvicorn.Config`.

2. **`CI1` — CN log injection.** The middleware's `req_start` / `authz_reject` log lines wrote the raw CN verbatim. An attacker holding a cert with an ANSI escape or newline in the CN could inject colour codes or forge a second log entry. Fixed with `middleware._safe_for_log()` that hex-escapes control chars (< 0x20 and 0x7F) before any logger call. The raw CN is still stored on `request.state.client_cn` for downstream consumers; only the logged form is neutered.

Accompanying doc: [`docs/security_test_report.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/security_test_report.md).

### T7 — observability + structured logging (16 tests)

**Files:** `logging_config.py` (new module with `JsonFormatter` + `configure_json_logging`), `tests/test_observability.py`.

Every server log line is now a single-line JSON object; the event catalogue lives in [`docs/log_schema.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/log_schema.md).

`/health` gained three operational fields:

- `uptime_seconds`
- `cert_expires_in_days`
- `crl_age_seconds`

Plus a `server_started` log line at startup carrying `bind_addr` / `tls_version_min` / `cert_expiry_days`.

Third real fix: uvicorn's default `timeout_graceful_shutdown=30` blocked SIGTERM for 30 seconds on open keep-alive. Dropped to 5s — plenty for real in-flight work, no longer a test-hanger.

Test layers: structured-logging invariants (L1–L8 including a 20-thread-Barrier non-interleaved-JSON assertion), `/health` semantics (H1–H4), graceful-shutdown (GS1 via double SIGINT, GS3 restart-after-SIGKILL), operational error paths (OC1 missing CA, OC2 bad PEM, OC3 port collision).

### T8 — GitHub Actions CI (no new tests; CI infra)

**Files:** `.github/workflows/{ci,release,secret-scan}.yml` + `.github/CODEOWNERS` + `.github/pull_request_template.md`.

Eight-job DAG — `lint` → (`pki-smoke` + `unit-tests`) → `integration-tests` (matrix: ubuntu-22.04 + 20.04) → (`security-tests` + `coverage-gate` at 85% + `performance-regression`). Release-gate on `v*.*.*` tag pushes; daily secret scan cron. DAG diagram + policy in [`docs/ci_architecture.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/ci_architecture.md).

Concurrency: PR builds cancel-in-progress on new pushes; main/develop runs always complete. No `continue-on-error: true` anywhere.

### T9 — mutation testing + dead-code analysis (7 kill tests)

**Files:** `mutmut.cfg`, `tests/test_mutation_targets.py`, `whitelist.py`, [`docs/test_quality_report.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/test_quality_report.md).

Seven tests targeting the five mutation classes from the T9 plan:

| ID | Mutation class | Example |
|----|----------------|---------|
| MU1 | Boundary flip | `cn in ALLOWED_CNS` → `not in` |
| MU2 | Exact status code | `== 403` → `== 404` |
| MU3 | Critical constant | `CERT_REQUIRED` → `CERT_OPTIONAL` |
| MU4 | String literal | `"forbidden"` → `"Forbidden"` |
| MU5 | Return value | `return cn` → `return None` |

`make mutation` runs the full mutmut pass (5–10 minutes); intentionally NOT in `make test-all`. Vulture reports 2 test-only whitelisted items; zero dead code in `server.py` / `middleware.py` / `tls.py` / `config.py` / `logging_config.py`.

### T10 — real-world scenarios (19 tests + deferred)

**Files:** `tests/test_realworld_scenarios.py`, `docs/deployment_guide.md`, `docs/sdk_integration_guide.md`.

Five scenario groups; 17 passing, 2 deferred (Python mTLS proxy fixture — deployment doc has the nginx/Caddy/HAProxy configs that exercise the path in production):

- **RW** reverse proxy — **RW3 is the critical authz invariant**: the server IGNORES any `X-Client-CN` header a proxy might inject; the allowlist is anchored to the TLS peer cert. A CN-header-trusting server plus a forwarding proxy = instant authz bypass.
- **ND** network degradation (latency, simulated loss, mid-handshake disconnect, mid-request Content-Length lie)
- **MT** multi-tenant cert topology (simultaneous distinct clients, same cert on two connections, rapid cert cycling, 10-client mixed-allowlist, cert renewal end-to-end)
- **SDK** client library recipes (env-var requests, httpx SSLContext, aiohttp SSLContext, urllib3 PoolManager)
- **CA** compliance & audit — `CA3` drove a fifth production change: `middleware.cert_serial()` / `cert_not_after()` helpers; every `req_start` log line now carries `cert_serial_number` + `cert_not_after` for SOC2/FedRAMP audit trails.

## "What is NOT tested" — status update

The v1.0 [Home page](Home) flagged eight gaps. Status after T10:

| Gap | Phase that closed it | Status |
|-----|---------------------|:------:|
| Performance / load testing | T4 | ✅ |
| Long-running stability | T4 (ST1) | ✅ |
| CI / GitHub Actions | T8 | ✅ |
| Fuzzing the HTTP layer | T3 | ✅ |
| Cross-platform (macOS) | T10 (SDK recipes) + T8 (ubuntu-22.04 + 20.04 matrix) | 🟡 partial — ubuntu covered in CI; macOS still manual |
| Parallel-client scaling | T4 (CS1–CS5) | ✅ |
| Server-cert rotation | T5 (SR2, SR3) + `_warn_if_server_cert_near_expiry` | 🟡 partial — hot rotation (SR1) requires SIGHUP reload, tracked |
| Out-of-band CA key rotation | T5 (CA1, CA2, CA3) | ✅ |

Three tracked deferrals that converge on one SIGHUP-reload feature:

- CR6 (hot CRL reload)
- SR1 (hot server-cert rotation)
- SR4 (concurrent-rotation atomicity)
- AL1 / AL2 (runtime allowlist reload)

Sketch of the implementation lives in [`docs/pki_rotation_runbook.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/pki_rotation_runbook.md) §7.

## Real defects surfaced by this expansion

Six fixes that the v1.0 test matrix could not have caught:

1. `extract_cn` raised on malformed RDN shapes — now fails closed (T1).
2. Uvicorn `server: uvicorn` header was a fingerprinting primitive — stripped (T6 ID1).
3. Middleware logged raw CN, allowing ANSI / newline log injection — `_safe_for_log` hex-escapes control chars (T6 CI1).
4. Uvicorn SIGTERM graceful drain of 30 s blocked subprocess coverage and process exit — dropped to 5 s (T7 GS1).
5. T2 `attack_leaves` fixture overwrote cert files because three distinct attack leaves shared one CN — renamed to unique CNs (T5 side finding).
6. Audit logs missed `cert_serial_number` and `cert_not_after` for compliant audit trails — added (T10 CA3).

## How to run the whole thing

```bash
# Fast path: unit + non-slow integration. ~15 s cold.
make test-all

# Everything including slow concurrency + stability + attack matrix.
make test

# Coverage enforcement (70% gate in .coveragerc, 85% in CI).
make test-cov

# Benchmark + save baseline for regression checks.
make bench

# 30-second Locust load run (requires make server first).
make load-test

# Weekly mutation run — slow, NOT in test-all.
make mutation

# Dead-code analysis.
make deadcode
```

On a dev box the complete `pytest -q` run produces **160 passed, 10 skipped** in ~100 seconds with `HYPOTHESIS_PROFILE=dev` (25 examples per fuzz test). Full profile (100 examples) doubles the time.

## Documents produced

Every phase shipped a walkthrough doc next to its tests. Full list:

| Doc | Phase | What it covers |
|-----|-------|----------------|
| [`docs/api_contract.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/api_contract.md) | T3 | Machine-readable contract for the 3 endpoints |
| [`docs/tls_threat_model.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/tls_threat_model.md) | T2 | Per-attack walkthrough + server defence map |
| [`docs/performance_baselines.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/performance_baselines.md) | T4 | Benchmark budgets, SLO thresholds, bump rules |
| [`docs/pki_rotation_runbook.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/pki_rotation_runbook.md) | T5 | Operational PKI flows + SIGHUP sketch |
| [`docs/security_test_report.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/security_test_report.md) | T6 | Pentest matrix + fixes shipped |
| [`docs/log_schema.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/log_schema.md) | T7 | JSON event catalogue |
| [`docs/ci_architecture.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/ci_architecture.md) | T8 | CI DAG + policy |
| [`docs/test_quality_report.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/test_quality_report.md) | T9 | Coverage + mutation + dead-code snapshot |
| [`docs/deployment_guide.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/deployment_guide.md) | T10 | nginx / Caddy / HAProxy mTLS pass-through |
| [`docs/sdk_integration_guide.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/sdk_integration_guide.md) | T10 | Working recipes for requests / httpx / aiohttp / urllib3 |

## Pull requests

All ten phases shipped as stacked PRs against each other — once T1 merges, GitHub auto-retargets the rest in order:

[#3 T1](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/3) → [#4 T2](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/4) → [#5 T3](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/5) → [#6 T4](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/6) → [#7 T5](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/7) → [#8 T6](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/8) → [#9 T7](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/9) → [#10 T8](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/10) → [#11 T9](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/11) → [#12 T10](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/12)
