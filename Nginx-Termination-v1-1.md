# Nginx Termination Layer (v1.1)

Reference page for the five-phase nginx integration (N1–N5) that
ships with **v1.1.0**. The project's v1.0 architecture had FastAPI
handling mTLS directly on `:8443` via Python's `ssl` module. v1.1
introduces nginx as the termination layer on `:443`, forwarding plain
HTTP to FastAPI on `:8443` with the peer-cert fields pinned to
`X-Client-*` headers.

## TL;DR

| Phase | Branch / PR | Biggest deliverable |
|-------|-------------|---------------------|
| N1 | [#14](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/14) `feature/nginx-n1-pki-and-config` | nginx.conf, ssl_params.conf, nginx-test-gen.sh, ED25519 nginx cert (chmod 640), `NGINX_MODE` + `TRUSTED_PROXY_IPS` in config.py |
| N2 | [#15](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/15) `feature/nginx-n2-middleware-dualmode` | `extract_cn_from_cert` (renamed) + `extract_cn_from_headers` + `resolve_client_cn`; server.py `_main_nginx_mode` branch; 8 new unit tests |
| N3 | [#16](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/16) `feature/nginx-n3-auth-tests` | **27-test auth suite** incl. **ND1 critical gate** |
| N4 | [#17](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/17) `feature/nginx-n4-performance` | 4 benchmarks, 4 concurrency tests, Locust load harness |
| N5 | [#18](https://github.com/vgnshlvnz/mtls-ed25519-api/pull/18) `feature/nginx-n5-ci-and-release` | CI jobs 9+10, `make verify-full`, Deployment Modes section, wiki content |

Full test delta versus v1.0: **+43 new tests** (16 unit + 27 auth +
4 perf + 4 concurrency). Three real hardening issues fixed along
the way — see below.

## Architecture

### Before (v1.0 — direct mTLS)

```
Client (with cert) ──mTLS─▶ FastAPI :8443 (stdlib ssl, CERT_REQUIRED)
                                │
                                └── middleware: CN from peer_cert + allowlist
```

### After (v1.1 — nginx termination, NGINX_MODE=true)

```
Client ──mTLS :443──▶ nginx ──plain HTTP 127.0.0.1──▶ FastAPI :8443
                        │                                │
                        │  forwarded headers:             └── middleware dual-mode:
                        │    X-Client-CN                      SI-1 trusted IP only
                        │    X-Client-DN                      SI-2 X-Client-Verify=SUCCESS
                        │    X-Client-Verify                  SI-3 CN sanitisation
                        │    X-Client-Serial                  SI-4 startup guard
                        │    X-Client-Fingerprint
```

Full ASCII topology + trust-model discussion in
[`docs/nginx_architecture.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/nginx_architecture.md).

## ND1 — the single critical invariant

FastAPI on `127.0.0.1:8443` (plain HTTP in `NGINX_MODE=true`) must
refuse a forged `X-Client-CN` header from any caller that is not in
`config.TRUSTED_PROXY_IPS`. If that stops being true, the nginx
integration is insecure — any local process can authenticate as any
CN.

Reproduce manually:

```bash
make stack                          # PKI + nginx + FastAPI (NGINX_MODE=true)
curl -s http://127.0.0.1:8443/health \
  -H "X-Client-CN: client-01" \
  -H "X-Client-Verify: SUCCESS" \
  | python3 -c "import sys,json; d=json.load(sys.stdin); \
                 assert d['error']=='forbidden'"
echo "ND1 PASS"
```

CI enforces the check via a dedicated explicit step
(`nginx-auth-tests` → `ND1 CRITICAL — Header Injection Defence
Check`) so a silent skip of the pytest case cannot sneak through
review.

## Security invariants (SI-1..SI-4)

Enforced in `middleware.py`:

| # | Rule |
|---|------|
| **SI-1** | `X-Client-CN` is trusted only when the request's source IP ∈ `config.TRUSTED_PROXY_IPS` |
| **SI-2** | `X-Client-Verify` must be the literal string `"SUCCESS"` — defence in depth beyond TLS |
| **SI-3** | CN is stripped of whitespace; embedded CR / LF / NUL → rejected (log-injection guard) |
| **SI-4** | `NGINX_MODE=true` + empty `TRUSTED_PROXY_IPS` → `CRITICAL` log + `sys.exit(2)` |

The module docstring in `middleware.py` cross-references each SI
number to its enforcement site.

## Layer 6 — nginx auth tests

Adds to the existing 5-layer test matrix on the [Home](Home) page:

| Layer | File | Count | Style |
|-------|------|-------|-------|
| 6a Happy path             | `test_nginx_auth.py` Group A | 5 | `NA1..NA5` real nginx + real mTLS |
| 6b TLS rejection at nginx | `test_nginx_auth.py` Group B | 6 | `NB1..NB6`; **asserts zero FastAPI log entries** — proves rejection happens at the edge |
| 6c CN allowlist via nginx | `test_nginx_auth.py` Group C | 4 | `NC1..NC4` through the full chain |
| 6d Header injection       | `test_nginx_auth.py` Group D | 5 | `ND1..ND5` — ND1 is the critical gate |
| 6e CRL via nginx          | `test_nginx_auth.py` Group E | 4 | Deferred (ssl_crl reload cycle); pre-wired, tracked in coverage doc |
| 6f Info disclosure        | `test_nginx_auth.py` Group F | 3 | `NF1..NF3` response-header audit |

`make test-nginx` runs the whole thing (~2 s cold); the shell
wrapper `tests/nginx_auth_matrix.sh` adds the per-group PASS/FAIL
summary.

## Performance

Measured on a dev box, loopback only. See
[`docs/handshake_cost_comparison.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/handshake_cost_comparison.md)
for the analysis + deployment guidance.

| Path | Median handshake + GET /health |
|------|:------------------------------:|
| Direct Python ssl (T4 PB1) | ~4.5 ms |
| nginx :8444 → FastAPI :8443 (N4 NP1) | **~3.9 ms** |

Nginx does not add meaningful per-connection overhead; under
keepalive both paths settle near 1 ms per request.

Other N4 benchmarks:

| ID | Budget | Observed |
|----|:------:|:--------:|
| NP3 keepalive reuse per-call | 5 ms | ~0.8 ms |
| NP4 `extract_cn_from_headers` × 10k | 50 ms | ~1.7 ms |

Locust SLO (`make load-test-nginx`, 50 users / 60 s): 0% failures,
p95 < 50 ms, p99 < 150 ms. Typical dev numbers: p95 ~10 ms.

## Real issues surfaced during the series

| # | Phase | Bug | Fix |
|---|-------|-----|-----|
| 1 | N3 | `nginx.conf` had `proxy_set_header X-Client-*` at `server{}` level with a `proxy_set_header Connection "";` inside `location{}`. Per nginx inheritance, the location-level directive REPLACED the parent set — so **no `X-Client-*` header ever reached FastAPI**. Every `NA*` test would have been a false 403. | Moved all `proxy_set_header` into the location block. |
| 2 | N3 | OSS nginx does not expose `$ssl_client_s_dn_cn` (Plus only). | Added a `map $ssl_client_s_dn $ssl_client_cn` directive that parses CN out of the RFC 2253 DN. |
| 3 | N4 | NC2 assumed no-cert clients get `ssl.SSLError` like the Python ssl path. **Nginx with `ssl_verify_client=on` completes the TLS handshake and returns HTTP 400 "No required SSL certificate was sent"** — different code path. | NC2 now accepts HTTP 400 as a valid no-cert rejection. |

## Deployment guidance

**Deploy behind nginx when:**

- You want edge features Python doesn't give you: rate limiting,
  body-size limits, IP allowlists, caching.
- You need zero-downtime TLS reloads (`nginx -s reload`).
- You want CRL checking at the TLS layer via `ssl_crl` without
  reimplementing in Python.

**Stay on direct mode when:**

- Single-host, single-service. Removing a process always wins.
- You depend on the ASGI `scope["extensions"]["tls"]["peer_cert"]`
  path — unavailable in NGINX_MODE.

**In either mode:** `NGINX_MODE=true` must set
`TRUSTED_PROXY_IPS` to nginx's uid/netns/IP — otherwise `sys.exit(2)`.
A production deployment SHOULD run nginx on a different uid or
network namespace from FastAPI so the IP-gate test fails for any
other local process; on a same-host dev box the IP gate is
effectively lenient, and the CN-sanitisation / X-Client-Verify
gates remain the primary defence.

## Make targets

```bash
make stack            # pki + nginx-server (one-step startup)
make test-nginx       # N3 auth suite
make bench-nginx      # N4 benchmarks
make stress-nginx     # N4 concurrency (slow)
make load-test-nginx  # N4 Locust SLO run
make test-full        # standard suite + nginx suite
make verify-full      # N1..N4 exit-criterion table; exit 1 on fail
```

## CI

The series adds a standalone `.github/workflows/nginx-ci.yml` with
two jobs:

| Job | Needs | What it does |
|-----|-------|--------------|
| `nginx-config-lint`  | — | apt install nginx, `make nginx-check` (`nginx -t`), asserts `ssl_verify_client` / `ssl_crl` / `server_tokens` directives are present |
| `nginx-auth-tests`   | `nginx-config-lint` | installs nginx + Python deps, generates PKI, runs `pytest tests/test_nginx_auth.py`, runs the shell matrix, **explicit dedicated ND1 step** |

When the T8 CI pipeline lands (stacked PR #10), these fold in as
Jobs 9 and 10.

## Documents produced

Every phase shipped a walkthrough doc:

- [`docs/nginx_architecture.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/nginx_architecture.md) — topology + trust model
- [`docs/nginx_auth_test_coverage.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/nginx_auth_test_coverage.md) — per-test breakdown + Group E deferral
- [`docs/handshake_cost_comparison.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/main/docs/handshake_cost_comparison.md) — perf numbers + deployment guidance

## "What is NOT tested" — v1.1 update

Changes to the [Home](Home) page gap table:

| Area | v1.0 status | After T1–T10 | After v1.1 (nginx) |
|------|-------------|:------------:|:------------------:|
| Reverse proxy / mTLS termination        | Not covered. | — | ✅ N1–N5 — nginx config lint, 27 auth tests, 4 benchmarks, CI jobs 9+10 |
| Header trust model (proxy forwarding)   | Not applicable. | — | ✅ SI-1..SI-4 enforced in middleware; ND1 locks the invariant |
| Edge CRL enforcement at TLS layer        | Python-only.   | — | 🟡 `ssl_crl` wired; NE1..NE4 lifecycle tests deferred |
