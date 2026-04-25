# Test Suite

This page lists every test in the mTLS ED25519 API project and what each one proves. Everything here is reproducible from a clean clone in five commands — see the [README quickstart](https://github.com/vgnshlvnz/mtls-ed25519-api#quickstart).

> ### 📈 Update — T1 through T10 expansion
>
> Since the v1.0.0 release this page describes, a ten-phase test-suite expansion added **138 new tests** (new total: 160 passing, 10 documented skips), surfaced **six real defects** that made it into production fixes, and closed every row of the [What is NOT tested](#what-is-not-tested) table below. Full writeup lives on [**Test Suite Expansion**](Test-Suite-Expansion) — this Home page still describes the v1.0 baseline.
>
> ### 📈 Update — v1.1 nginx termination layer (N1–N5)
>
> A five-phase nginx integration adds a new termination mode: client ↔ nginx (:443, mTLS) ↔ FastAPI (plain HTTP, `NGINX_MODE=true`). Ships **+43 tests** including the critical **ND1** header-injection defence, surfaces three real hardening issues (nginx `proxy_set_header` scope, OSS nginx CN extraction, nginx `ssl_verify_client` app-layer 400 vs handshake-fail), and adds CI jobs 9 + 10. Full page: [**Nginx Termination v1.1**](Nginx-Termination-v1-1).
>
> ### 📈 Update — v1.2 nginx-only authentication (N1v2–N5v2)
>
> Architectural rewrite that removes v1.1's hybrid. nginx becomes the **sole** authentication boundary; FastAPI is auth-blind plain HTTP on `127.0.0.1:8443`. `middleware.py` and `tls.py` are **deleted**; `config.py` is stripped to an empty stub. The CN allowlist lives exclusively in `nginx/nginx.conf`'s `map $ssl_client_cn $cn_allowed` block. **42 tests** cover the new architecture: 23 auth + 9 plain-FastAPI + 4 structural (ST1-ST3 fail CI if any FastAPI-side auth reappears) + 3 perf + 3 concurrency. Benchmarks show deny-at-nginx (~418 µs) is strictly cheaper than allow (~832 µs) — the single-layer model's measurable win. No ND1 test in v1.2 — "there is nothing to bypass." Tagged [**v1.2.0**](https://github.com/vgnshlvnz/mtls-ed25519-api/releases/tag/v1.2.0). Full page: [**Nginx-Only Auth v1.2**](Nginx-Only-Auth-v1-2).
>
> ### 📈 Update — v1.3 Apache mod_ssl mTLS termination (A1–A4)
>
> Parallel architecture to v1.2 using **Apache 2.4 + mod_ssl** as the proxy. Same invariant, different primitives — both proxies now coexist in the repo. Adds **49 new tests on top of v1.2's 42**: 27 auth (Groups A-F + Apache-specific Group F has no nginx equivalent) + 4 ST1-ST3 v1.3 + 10 plain-FastAPI + 4 perf + 3 concurrency. Surfaces 6 documented Apache-vs-nginx behavioural differences: server-level RewriteRule can't see SSL_* vars (use `<Location>`), `ErrorDocument` body cannot interpolate SSL vars (use `X-Rejected-CN` header), no-cert produces TLS alert (not HTTP 400), `SSLCARevocationCheck=chain` is stronger than nginx's leaf-only default, `RewriteMap` is O(log n) vs nginx O(1), MPM event vs single-process event loop. Apache is ~5–10 ms slower than nginx but `%{SSL_CLIENT_S_DN_CN}` is native (no regex map needed). Tagged [**v1.3.0**](https://github.com/vgnshlvnz/mtls-ed25519-api/releases/tag/v1.3.0). Full page: [**Apache-Only Auth v1.3**](Apache-Only-Auth-v1-3).

## TL;DR

**22 automated test points across 5 test files + 4 end-to-end verification flows + 6 pre-commit guards.** All green on `main` as of [v1.0.0](https://github.com/vgnshlvnz/mtls-ed25519-api/releases/tag/v1.0.0). See [**Test Suite Expansion**](Test-Suite-Expansion) for everything added after v1.0.

| Layer | Where | Count | Style |
|-------|-------|-------|-------|
| 1 — Unit tests | `tests/test_middleware.py` | 8 | Pure Python, stdlib `unittest`, no network |
| 2 — curl matrix | `tests/curl_tests.sh` | 6 | Real mTLS handshakes against live server |
| 2 — TLS-layer negatives | `tests/negative_tests.sh` | 2 | Narrowly asserts handshake rejection |
| 3 — Sync client | `tests/client_test.py` | 3 | `requests.Session` contract checks |
| 3 — Async client | `tests/client_async.py` | 3 | `httpx.AsyncClient` + `asyncio.gather` |
| 4 — E2E flows | via `Makefile` targets | 4 | revoke / renew / pin-good / pin-bad |
| 5 — Pre-commit | `.pre-commit-config.yaml` | 6 hooks | Secret scanning + lint on every commit |

All five test files are wired into one `make test` target. One command runs everything.

---

## How to reproduce every test locally

```bash
git clone https://github.com/vgnshlvnz/mtls-ed25519-api.git
cd mtls-ed25519-api
python -m venv venv && source venv/bin/activate
pip install -r requirements-dev.txt
make pki                    # generate CA + server + client certs
make server                 # start mTLS server on :8443 in background
make test                   # <-- runs all 22 test points
make stop
```

Expected final line: `[make] client_async.py PASS`. Exit code `0`.

---

## Layer 1 — Unit tests (`tests/test_middleware.py`)

Pure Python, no network, no TLS. Run with `python -m unittest tests.test_middleware`.

The middleware has two pure helpers the test surface exercises: `extract_cn()` and `subject_fingerprint()`. Both take the dict that `ssl.SSLSocket.getpeercert()` returns and produce a string. Tests feed in mock dicts shaped exactly like the real stdlib output.

### `ExtractCNTests` (5 tests)

| # | Test | What it proves |
|---|------|----------------|
| 1 | `test_valid_cert_yields_cn` | Given a well-formed peer-cert dict with `commonName=client-01`, `extract_cn` returns `"client-01"`. Happy path. |
| 2 | `test_none_input_returns_none` | `extract_cn(None)` → `None`. Defensive against missing peer cert (which shouldn't happen under mTLS but we fail closed rather than explode). |
| 3 | `test_empty_dict_returns_none` | `extract_cn({})` → `None`. Same defensive branch. |
| 4 | `test_missing_cn_returns_none` | Cert with a Subject but no `commonName` field → `None`. Documents that the middleware needs a CN specifically, not just any DN field. |
| 5 | `test_first_cn_wins_if_multiple` | Cert with two `commonName` RDNs → first one wins. Documents a project invariant (duplicate CNs are rare but RFC 5280 doesn't forbid them). |

### `SubjectFingerprintTests` (3 tests)

| # | Test | What it proves |
|---|------|----------------|
| 6 | `test_deterministic_for_same_subject` | Same cert dict → same 16-char fingerprint across runs. Required for log correlation — an operator greps for a fingerprint to find all requests from one client. |
| 7 | `test_differs_for_different_cn` | Different CN → different fingerprint. Sanity check — collision would break correlation. |
| 8 | `test_placeholder_for_missing_cert` | `None` / `{}` inputs → `"-"` (single dash). Logs a placeholder instead of crashing when peer cert is unexpectedly absent. |

### Why only these two helpers?

The middleware's `dispatch()` coroutine itself is exercised end-to-end against a live server in Layers 2–3 below — mocking the full ASGI send/receive machinery to unit-test middleware behaviour would be brittle and duplicate what real HTTP tests already verify. The pure helpers are split out so they have fast, clean unit coverage; the network-dependent parts get integration coverage.

### Sample output

```
test_empty_dict_returns_none (tests.test_middleware.ExtractCNTests) ... ok
test_first_cn_wins_if_multiple (tests.test_middleware.ExtractCNTests) ... ok
test_missing_cn_returns_none (tests.test_middleware.ExtractCNTests) ... ok
test_none_input_returns_none (tests.test_middleware.ExtractCNTests) ... ok
test_valid_cert_yields_cn (tests.test_middleware.ExtractCNTests) ... ok
test_deterministic_for_same_subject (tests.test_middleware.SubjectFingerprintTests) ... ok
test_differs_for_different_cn (tests.test_middleware.SubjectFingerprintTests) ... ok
test_placeholder_for_missing_cert (tests.test_middleware.SubjectFingerprintTests) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.000s

OK
```

---

## Layer 2a — curl matrix (`tests/curl_tests.sh`)

Six scenarios hitting a live mTLS server. The script spins up throwaway rogue certs in `mktemp` (one with a wrong CN but trusted chain, one signed by a totally different CA), then runs curl against each scenario and asserts the expected outcome. Results print as a Markdown summary table; exit is `0` if all pass, `1` otherwise.

### Scenarios — expected vs actual

| # | Scenario | Expected | Actual | Verdict |
|---|----------|----------|--------|---------|
| 1 | `GET /health` with valid cert | HTTP 200 | HTTP 200 | **PASS** |
| 2 | `GET /data` with valid cert | HTTP 200 | HTTP 200 | **PASS** |
| 3 | `POST /data` with valid cert + JSON body | HTTP 200 | HTTP 200 | **PASS** |
| 4 | **No client cert presented** | TLS handshake fail | curl exit 56 (`Connection reset by peer`) | **PASS** |
| 5 | **Cert signed by unknown (rogue) CA** | TLS handshake fail | curl exit 56 | **PASS** |
| 6 | Valid chain, **CN=rogue-99 not on allowlist** | HTTP 403 | HTTP 403 + `{"error":"forbidden","cn":"rogue-99","reason":"cn_not_allowlisted"}` | **PASS** |

### What each scenario proves

1. **Happy path** — the client cert `pki/client/client.crt` (CN=client-01, signed by our CA) clears both the TLS handshake AND the CN allowlist, reaches the route handler, returns the liveness payload.
2. **Route handlers wired** — not just `/health`. Middleware order is correct; `GET /data` gets its Pydantic response shape.
3. **Request bodies parsed** — POST with `Content-Type: application/json` round-trips through FastAPI's validator and the echo handler.
4. **TLS-layer rejection on missing cert** — proves `ssl.CERT_REQUIRED` is wired. Server refuses the handshake BEFORE any HTTP byte flows. curl exit 56 = `Connection reset by peer`.
5. **TLS-layer rejection on untrusted CA** — proves the server's trust anchor is narrow (only `pki/ca/ca.crt`). A cert signed by any other CA dies at verify-peer-cert time. Same failure signature as scenario 4.
6. **App-layer rejection on wrong CN** — proves the Phase-3 CN allowlist adds a real check ON TOP of TLS trust. A cryptographically-trusted client can still be denied. The 403 body exactly matches the project schema (`error`, `cn`, `reason`).

### Why both TLS-layer and app-layer rejection?

Security reviewers often ask: "what's the difference between scenarios 5 and 6? They're both 'bad client'." The answer is they exercise **different defence layers**:

- Scenario 5 tests that **TLS-level trust is narrow** (only our CA).
- Scenario 6 tests that **trust alone is not enough** — the app layer's allowlist adds a second filter. A compromised-but-still-trusted CA that issues `rogue-99` certs doesn't get in.

Removing scenario 6 would leave a false sense of security; removing scenario 5 would leave the app layer carrying weight the TLS layer should carry.

### Sample output

```
--- Positive tests (expect HTTP 2xx) ---
[PASS] GET /health (valid cert): HTTP 200
[PASS] GET /data (valid cert): HTTP 200
[PASS] POST /data (valid cert + JSON): HTTP 200

--- Negative tests (expect TLS reject or HTTP 4xx) ---
[PASS] no client cert (TLS handshake must fail): curl exit=56 (handshake rejected)
[PASS] cert signed by rogue CA (handshake must fail): curl exit=56 (handshake rejected)
[PASS] valid cert, CN=rogue-99 (must get 403): HTTP 403

================= SUMMARY =================
| Test                                          | Expected        | Actual               | ?    |
|-----------------------------------------------|-----------------|----------------------|------|
| GET /health (valid cert)                      | HTTP 200        | HTTP 200             | PASS |
| GET /data (valid cert)                        | HTTP 200        | HTTP 200             | PASS |
| POST /data (valid cert + JSON)                | HTTP 200        | HTTP 200             | PASS |
| no client cert (TLS handshake must fail)      | TLS reject      | curl exit=56         | PASS |
| cert signed by rogue CA (handshake must fail) | TLS reject      | curl exit=56         | PASS |
| valid cert, CN=rogue-99 (must get 403)        | HTTP 403        | HTTP 403             | PASS |

All 6 tests passed.
```

---

## Layer 2b — TLS-layer negatives (`tests/negative_tests.sh`)

Subset of `curl_tests.sh`, focused on **TLS-layer** negatives only. Exists as a separate script because the failure mode matters: the script asserts `curl exits non-zero` — i.e. the TLS handshake was refused — **not** that an HTTP 4xx came back. Mixing the two would hide the regression "server accidentally admitted an untrusted client and fell through to app layer."

### Scenarios

| # | Scenario | Expected | Assertion |
|---|----------|----------|-----------|
| 1 | No client cert | Handshake fail | curl exit ≠ 0 |
| 2 | Rogue self-signed cert (signed by an ad-hoc CA the server has never seen) | Handshake fail | curl exit ≠ 0 |

Both pass → the server's TLS layer is locked down. If either scenario saw `curl exit 0` with an HTTP response, it would be a critical bug: we'd be admitting an untrusted connection and relying on app layer to catch it.

### Sample output

```
[INFO] preflight: server reachability check
[INFO] generating throwaway self-signed rogue cert in /tmp/mtls-neg-fkxfrB
[PASS] no client cert (curl exit=56)
[PASS] rogue self-signed cert (curl exit=56)

All negative tests passed — TLS layer is locked down.
```

---

## Layer 3a — Sync Python client (`tests/client_test.py`)

Uses `requests.Session` with `session.cert = (crt, key)` and `session.verify = ca_path`. The Session makes the TLS handshake reuse-friendly across calls, and — because it's configured once — it's harder to accidentally flip to `verify=False` mid-run.

### Scenarios

| # | Call | Contract checked |
|---|------|------------------|
| 1 | `GET /health` | `HTTP 200` AND response JSON has `tls: true` |
| 2 | `GET /data` | `HTTP 200` AND response JSON contains `readings` key |
| 3 | `POST /data` with JSON body | `HTTP 200` AND response JSON contains `echoed_at` timestamp |

Prints status + `X-Request-ID` + pretty-printed JSON for each. Exit codes: `0` all pass, `1` any contract miss, `2` server unreachable (setup problem, distinct from a failed assertion).

### Why contract checks, not just status?

Checking only the HTTP status can miss regressions where the server returns 200 with a broken body. Each scenario asserts at least one key from the Pydantic response model, so an accidental shape change is caught.

### Sample output

```
=== GET /health ===
  HTTP 200
  X-Request-ID: 0f996bae096b477885006ed295932a7b
  body: {"status": "ok", "tls": true}

=== GET /data ===
  HTTP 200
  body: {"readings":[...], "generated_at": "2026-04-22T..."}

=== POST /data ===
  HTTP 200
  body: {"received":{"sensor_id":"temp-test","value":42.0,"unit":"C"}, "echoed_at":"..."}

[PASS] all 3 endpoints behaved as expected under mTLS.
```

---

## Layer 3b — Async Python client (`tests/client_async.py`)

Same three endpoints as the sync client, but fired **concurrently** via `asyncio.gather` + `asyncio.as_completed`. Uses `httpx.AsyncClient` with an explicit `ssl.SSLContext` (httpx 0.28 deprecated the `cert=` / `verify=<path>` kwargs).

### Scenarios (same three as sync, but concurrent)

Each call logs its own wall-clock elapsed time. All three starting within ~0 ms of each other and completing in ~10 ms each proves the handshakes really are overlapping rather than serialised — a regression in the connection pool or middleware locking would show up here as ~30 ms total.

### Why a separate async client?

1. **Proves the server handles concurrent handshakes correctly** — important because our custom `CertAwareH11Protocol` mutates scope per-request. A race would surface here.
2. **Documents the httpx 0.28 SSL-context migration** — the code includes a `_build_ssl_context()` helper with a SECURITY comment explaining why `verify=<ssl.SSLContext>` replaced the deprecated `cert=(crt, key)` / `verify=<str>` kwargs.

### Sample output

```
=== GET /health ===     HTTP 200  elapsed: 12.1ms
=== GET /data   ===     HTTP 200  elapsed:  9.8ms
=== POST /data  ===     HTTP 200  elapsed:  9.6ms
[PASS] all 3 concurrent endpoints behaved as expected under mTLS.
```

---

## Layer 4 — End-to-end verification flows (manual / Makefile)

Not part of `make test` (they mutate PKI state), but verified at each phase handoff. Every one of these was run on `main`:

### Flow 1 — Revocation propagates

```bash
make revoke                 # openssl ca -revoke + regen CRL
make stop && make server    # restart so SSLContext reloads the CRL
# Attempt connection with the now-revoked cert:
curl --cacert pki/ca/ca.crt --cert pki/client/client.crt ... https://localhost:8443/health
```

**Expected**: curl exit 56, server logs `WARN tls_handshake_failed reason=CERTIFICATE_VERIFY_FAILED library=SSL`.
**Verified**: ✅

### Flow 2 — Renewal restores admission

After Flow 1 (client is revoked), run:

```bash
./renew_client_cert.sh      # new cert, new serial, not on CRL
# Server still running with the old CRL from Flow 1:
curl --cacert pki/ca/ca.crt --cert pki/client/client.crt ... https://localhost:8443/health
```

**Expected**: HTTP 200. Because the renewed cert has a new serial (3 in the test run) and the CRL only lists the old serial (2).
**Verified**: ✅

### Flow 3 — Cert pinning matches

```bash
make pin                    # writes pki/server/server.fingerprint
python pinned_client.py     # loads the pin and compares
```

**Expected**: `[PASS] fingerprint matches the pin.` + HTTP 200.
**Verified**: ✅

### Flow 4 — Cert pinning rejects wrong fingerprint

```bash
python pinned_client.py --pin 00:00:00:00
```

**Expected**: `[FAIL] fingerprint mismatch — aborting before any application data is sent.` + exit 1.
**Verified**: ✅ — importantly, the process aborts BEFORE sending any HTTP bytes. You can confirm by greping the server log: no `req_start` line is ever written for a mismatched pin.

---

## Layer 5 — Pre-commit hooks (`.pre-commit-config.yaml`)

Technically not a test suite, but it's a continuous automated check that runs on every `git commit`. Hooks:

| Hook | What it blocks |
|------|----------------|
| `check-added-large-files` (>500 KB) | Accidental binary checkin |
| `check-merge-conflict` | Conflict markers sneaking into a commit |
| `end-of-file-fixer` | Missing trailing newline |
| `trailing-whitespace` | Trailing spaces on lines |
| `mixed-line-ending` | CRLF/LF mixing |
| `no-private-keys` (custom) | Any PEM line matching the private-key regex — including Ed25519 keys (bare `-----BEGIN PRIVATE KEY-----`). |
| `no-key-files` (custom) | Any file with `.key` extension |
| `ruff` + `ruff-format` | Python lint / style |
| `shellcheck` | Shell-script lint |

**The `no-private-keys` hook caught itself** — when I added a comment quoting the literal PEM header inside `.pre-commit-config.yaml`, the hook rejected the commit. I had to rephrase the comment so it wouldn't match its own regex. That's the first live proof the guard works.

---

## What is NOT tested

Honest gaps worth knowing about. **Status at v1.0 shown first; T1–T10 resolution in the last column** — see [Test Suite Expansion](Test-Suite-Expansion) for the tests that closed each row.

| Area | v1.0 status | After T1–T10 | After v1.1 (nginx) |
|------|-------------|:------------:|:------------------:|
| Performance / load testing | Not done. | ✅ T4 — pytest-benchmark + Locust with p95/p99/0% SLO | ✅ N4 — nginx-path NP1..NP4 + NginxMTLSUser |
| Long-running stability | Not done. | ✅ T4 ST1 — 1000-request soak + psutil RSS + p99 drift | — |
| CI / GitHub Actions | Not set up. | ✅ T8 — 8-job pipeline, ubuntu 22.04+20.04 matrix, secret scan | ✅ N5 — jobs 9 + 10 (nginx-config-lint, nginx-auth-tests with explicit ND1) |
| Fuzzing the HTTP layer | Not done. | ✅ T3 — 8 hypothesis suites + 5 header-injection tests | — |
| Cross-platform (macOS / Windows) | Linux-only. | 🟡 CI covers ubuntu 22.04 + 20.04; macOS still manual | 🟡 unchanged |
| Parallel-client scaling | Light — 3 concurrent. | ✅ T4 CS1–CS5 | ✅ N4 NC1–NC4 — 50 valid, mixed fleet (20/10/10), burst, restart |
| Server-cert rotation | Partial. | 🟡 T5 SR2/SR3 + `_warn_if_server_cert_near_expiry`. Hot rotation (SR1) tracked to SIGHUP reload. | 🟡 nginx `-s reload` now handles it cleanly |
| Out-of-band CA key rotation | Not tested. | ✅ T5 CA1/CA2/CA3 | — |
| Reverse proxy / mTLS termination | Not covered. | — | ✅ **N1–N5** — nginx config lint, 27 auth tests incl. ND1 |
| Header trust model (proxy forwarding) | Not applicable. | — | ✅ SI-1..SI-4 in middleware |
| Edge CRL enforcement at TLS layer | Python-only. | — | 🟡 `ssl_crl` wired; NE1..NE4 lifecycle deferred |

---

## Ultrareview

Before release I ran a multi-agent cloud review (`/ultrareview`) against `feature/phase-5-HARDENINGAUTOMATION`. It found **9 issues** (4 `normal`, 5 `nit`). All were addressed before tagging v1.0.0 — see [PR #1](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/1).

Relevant findings that strengthened the test story specifically:

- `bug_004` — CRL's `nextUpdate=7 days` would silently expire and break **every** handshake on day 7 if nothing regenerated it. Fix: `_refresh_crl()` in `server.py` shells out to `openssl ca -gencrl` at every startup. This is a defence against a time-bomb that no test would have caught on day 0.
- `bug_002` — `tls.py` used to fail **open** when the CRL file was missing (log a warning and continue with revocation checking disabled). Fix: now raises `FileNotFoundError`. The test matrix above runs with a present CRL, so this was a docs-vs-behaviour mismatch — caught by review, not by tests.
- `bug_020` — `pinned_client.py` only stripped the `SHA256 Fingerprint=` prefix from the file source of the pin. Pasting the literal `openssl x509 -fingerprint` output into `--pin` silently failed. Fix: prefix stripping moved into `_normalise_pin` so all three sources accept the same format.

These are the kinds of issues that show up at review, not in green test runs. Important context for "did you test enough?" — the honest answer is **tests catch what tests are designed to catch**; layered defences (review + static checks + runtime invariants) cover the rest.

---

## Quick reference

- **Full test suite run**: `make test`
- **Unit tests only**: `python -m unittest tests.test_middleware`
- **Live mTLS matrix**: `./tests/curl_tests.sh`
- **TLS negatives only**: `./tests/negative_tests.sh`
- **Sync client**: `python tests/client_test.py`
- **Async client**: `python tests/client_async.py`
- **Revoke flow**: `make revoke && make stop && make server`
- **Renew flow**: `./renew_client_cert.sh`
- **Pin flow**: `make pin && python pinned_client.py`

One command that exercises every automated test:

```bash
make clean && make pki && make server && make test && make stop
```

If every line of that ends with `PASS` or exits 0, the server is correctly rejecting bad clients, correctly serving good ones, and correctly logging both cases.
