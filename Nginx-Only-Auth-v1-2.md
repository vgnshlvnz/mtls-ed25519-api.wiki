# Nginx-Only Authentication (v1.2)

Sibling to [Nginx-Termination-v1-1](Nginx-Termination-v1-1). The v1.1 page documents the hybrid architecture that v1.2 was written to replace; keeping both pages side-by-side makes the architecture shift easy to trace.

## tl;dr

v1.2 moves **all** authentication and authorization into nginx. FastAPI is now completely auth-blind — it serves plain HTTP on `127.0.0.1:8443` and never parses a client certificate, never reads an `X-Client-*` header, never consults an allowlist.

This change is enforced at three levels:

1. **Structural.** `middleware.py` and `tls.py` are deleted. `config.py` is an empty stub. `server.py` is a plain uvicorn process. The pytest suite `test_v12_structural.py` fails CI if any of these regress.
2. **Behavioural.** The SP1-SP8 plain-FastAPI tests (`test_server_plain.py`) probe FastAPI with spoofed headers and assert it produces identical output to clean requests.
3. **Architectural.** The nginx config (`nginx/nginx.conf`) carries the CN allowlist in a `map{}` block. nginx returns the canonical 403 JSON body directly; the upstream is never contacted for denied requests.

## Architecture

```
┌──────────────┐  mTLS +          ┌──────────────┐  plain HTTP
│              │  client-01/02    │              │  127.0.0.1:8443
│   client     ├────────────────► │   nginx      ├────────────────►   FastAPI
│              │                  │   :8444      │                    (auth-blind)
└──────────────┘                  └──────┬───────┘
                                         │
                                         │  deny paths:
                                         │    • no cert       → 400
                                         │    • invalid cert  → 400
                                         │    • revoked cert  → 400
                                         │    • rogue CN      → 403 JSON
                                         │   (none reach FastAPI)
                                         ▼
```

The deny branches never dial the upstream — that's the v1.2 invariant. NP2 in `test_nginx_perf.py` measures this: deny-at-nginx costs **418 µs** on localhost vs **832 µs** for an allow path that round-trips through Python. Deny is strictly cheaper than allow; the short-circuit is the architecture's measurable win.

## Why the rewrite?

v1.1 shipped a hybrid where nginx terminated TLS **and** FastAPI re-enforced the CN allowlist via middleware. Two real problems:

1. **Two sources of truth for the allowlist** — the nginx config had to stay in sync with `config.ALLOWED_CLIENT_CNS`. Drift between them was the v1.1 operational risk.
2. **Header-trust machinery.** FastAPI trusted `X-Client-CN` headers from nginx, guarded by a `TRUSTED_PROXY_IPS` list. That gate itself became auth surface. The [ND1 test](Nginx-Termination-v1-1#nd1--critical-header-injection-defence) existed specifically to prove the gate held against forged headers.

v1.2 eliminates both by making nginx the sole boundary. There is no second allowlist and no header trust — which means there is nothing to bypass, and no ND1 test is needed. (The v1.2 CI workflow deliberately drops the ND1 step; its replacement is ST3's literal-token grep against `server.py`.)

## The allowlist lives in nginx.conf

```nginx
# Parse CN out of the full client Subject DN
# (OSS nginx doesn't expose $ssl_client_s_dn_cn — that's Plus).
map $ssl_client_s_dn $ssl_client_cn {
    ~(?:^|,)\s*CN=(?<cn>[^,]+) $cn;
    default                    "";
}

# THIS is the authorization policy. Two entries → two admitted CNs.
map $ssl_client_cn $cn_allowed {
    default       0;
    "client-01"   1;
    "client-02"   1;
}

server {
    listen 8444 ssl;
    ssl_verify_client on;
    ssl_crl /path/to/pki/ca/ca.crl;
    ...
    location / {
        if ($cn_allowed = 0) {
            add_header Content-Type application/json always;
            return 403 '{"error":"forbidden","cn":"$ssl_client_cn","reason":"cn_not_allowlisted"}';
        }
        proxy_pass http://127.0.0.1:8443;
        ...
    }
}
```

To admit a new client:

1. Add the CN to the `$cn_allowed` map.
2. `make nginx-reload` (SIGHUP — no restart, no dropped connections).

NC5 in `test_nginx_auth.py` verifies the live-reload lane: edit the conf, reload, assert previously-denied cert is now admitted, restore on teardown. No Python deploy. No restart.

## The deny paths in detail

| Scenario | Cert state | nginx status | Upstream touched? | Body |
|----------|------------|--------------|-------------------|------|
| `client-01` / `client-02` | valid, allowlisted | 200 | yes | endpoint payload |
| No cert presented | — | 400 | **no** | `No required SSL certificate was sent` |
| Self-signed cert | chain invalid | 400 | **no** | static nginx 400 page |
| Revoked cert | on CRL | 400 | **no** | static nginx 400 page |
| Expired cert | past `notAfter` | 400 | **no** | static nginx 400 page |
| Rogue CN (`client-99`) | valid chain, **not** allowlisted | 403 | **no** | `{"error":"forbidden","cn":"client-99","reason":"cn_not_allowlisted"}` |

Two non-obvious calls out:

- **Revoked / self-signed / expired certs produce HTTP 400, not a TLS handshake abort.** `ssl_verify_client on` completes the TLS handshake regardless of verify result, then checks `$ssl_client_verify` and returns 400 if it's not `SUCCESS`. Surprised v1.1 debugging; documented inline in `test_nginx_auth.py::TestGroupBDenied`. A `pytest.raises(ssl.SSLError)` here catches nothing.
- **The 403 body is emitted by nginx.** `server.py` never sees these requests — that's the whole point. Group E tests (`test_e1` … `test_e4`) assert the upstream `req_start` count does not increment for deny paths.

## Test coverage at a glance

| Module | Count | Role |
|--------|-------|------|
| `test_nginx_auth.py` | 23 | end-to-end allow/deny matrix + live reload (Groups A-E + NC5) |
| `test_server_plain.py` | 9 | plain-FastAPI contract + log discipline (SP1-SP8 + LA1) |
| `test_v12_structural.py` | 4 | source-level invariant enforcement (ST1a/ST1b/ST2/ST3) |
| `test_nginx_perf.py` | 3 | baseline / deny / 1000-CN scaling (NP1-NP3) |
| `test_nginx_concurrency.py` | 3 | 50× concurrent allow/deny/mixed (NC1-NC3) |
| **Total** | **42** | Full suite runs in ~6-7 s on loopback |

Plus `nginx_locustfile_v2.py` for headless Locust runs with a **p95 < 30 ms** SLO gate (tightened from v1.1's looser ceiling).

## CI gate — `.github/workflows/nginx-ci.yml`

Three jobs, staged so fast checks fail first:

| Job | Gates | Wall-clock |
|-----|-------|------------|
| **`structural-check`** | ST1-ST3 + shell guard that `middleware.py`/`tls.py` stay deleted | seconds |
| **`nginx-config-lint`** | `make nginx-config` + `nginx -t` + grep for `map{}` allowlist and `if ($cn_allowed = 0)` deny branch | ~10 s |
| **`nginx-auth-tests`** | full 42-test pytest run against real FastAPI + nginx | ~7 s on warm CI |

The **v1.1-era ND1 "header injection defence" step is intentionally gone**. In v1.2 FastAPI doesn't read `X-Client-*` headers, so there is nothing to bypass — ST3 enforces this at build time via literal-token grep.

## Running locally

```bash
# one-time
python -m venv venv && source venv/bin/activate
pip install -r requirements-dev.txt

make pki            # CA + server + nginx + client certs
make stack          # starts FastAPI plain :8443 + nginx mTLS :8444
curl --cacert pki/ca/ca.crt \
     --cert   pki/client/client.crt \
     --key    pki/client/client.key \
     https://localhost:8444/health
# {"status":"ok"}

make nginx-stop && make stop

# full test suite
pytest tests/ -v
```

## Common operations

| Task | Command |
|------|---------|
| Add/remove a CN from the allowlist | edit `nginx/nginx.conf`, then `make nginx-reload` |
| Revoke a client cert | `make revoke` then `make nginx-reload` |
| Rotate a client cert (24h-lived) | `make renew` |
| Fingerprint the nginx cert (for pinning) | `make pin` → `pki/nginx/nginx.fingerprint` |
| Full regen (CA + all leaves) | `make clean && make pki` |

## What NOT to do

Listed in `config.py`'s docstring and enforced by ST2/ST3:

- Do not add an allowlist, trusted-proxy-IP list, or `NGINX_MODE` flag to `config.py`.
- Do not reintroduce TLS-context construction, peer-cert parsing, or any `X-Client-*` header read in `server.py`.
- Do not resurrect `middleware.py` or `tls.py`.

Each of these produces a CI failure in the `structural-check` job. The ST3 scan is **literal text match** (not AST-aware) by design: even a comment that says `TODO: re-enable ssl.SSLContext` is itself a signpost toward the wrong architecture and should fail the build.

## Key design choices

- **Deny is faster than allow.** nginx short-circuits before dialling the upstream for rejected requests. NP2 measures 418 µs for deny vs 832 µs for allow on localhost — a measurable win from the single-layer model. If this ever inverts, something has regressed.
- **Map lookup is O(1), not O(n).** NP3 patches 1000 bench CNs into the allowlist, reloads, and asserts latency stays within the baseline ceiling. This is insurance against a future nginx version changing its internal hash-table strategy.
- **Literal-text structural scans.** ST3 deliberately catches comments and docstring references. A mention of `ssl.SSLContext` in a `TODO` is still a signpost toward the wrong architecture. `server.py`'s docstring was rewritten in plain English to keep the trip-wire clean.
- **Revocation ordering in tests.** `cert_kit` (session-scoped) issues and revokes a cert, then regenerates `ca.crl` — **before** `nginx_stack` starts nginx. That ordering is load-bearing: nginx caches the CRL at boot, so a post-start revocation wouldn't be visible until reload.

## Related pages

- [Home](Home) — overall test-suite entry point.
- [Test-Suite-Expansion](Test-Suite-Expansion) — the T1-T10 test expansion that preceded this work.
- [Nginx-Termination-v1-1](Nginx-Termination-v1-1) — predecessor (hybrid) architecture; retained for history.
- In-tree companion: `docs/nginx_architecture_v2.md` — edit both pages together when the architecture shifts.
