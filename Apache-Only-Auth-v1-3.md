# Apache-Only Authentication (v1.3)

Sibling to [Nginx-Only-Auth-v1-2](Nginx-Only-Auth-v1-2). Same architectural invariant — *FastAPI is auth-blind; all auth at the proxy* — but using **Apache 2.4 + mod_ssl** instead of nginx.

This page captures what's the same, what's different, and the Apache-specific traps that v1.3 development surfaced.

## tl;dr

v1.3 is a **parallel implementation** of v1.2, not a replacement. Both proxies live side-by-side in the repo as of v1.3.0. Pick the one that matches your existing infrastructure:

- **nginx (v1.2)**: faster, simpler config, O(1) allowlist. Default choice for greenfield.
- **Apache (v1.3)**: fits existing Apache shops. Native `%{SSL_CLIENT_S_DN_CN}` (no regex). Stronger CRL chain semantics. External allowlist file.

## Architecture

```
┌──────────────┐  mTLS +          ┌──────────────┐  plain HTTP
│              │  client-01/02    │              │  127.0.0.1:8443
│   client     ├────────────────► │   Apache     ├────────────────►   FastAPI
│              │                  │   :8445      │                    (auth-blind)
└──────────────┘                  └──────┬───────┘
                                         │
                                         │  deny paths:
                                         │    • no cert       → TLS alert (TLS 1.3)
                                         │    • invalid cert  → HTTP 403 / TLS reject
                                         │    • revoked cert  → HTTP 403 (chain check)
                                         │    • rogue CN      → HTTP 403 JSON + X-Rejected-CN
                                         │   (none reach FastAPI)
                                         ▼
```

The deny branches never dial the upstream — same v1.2 invariant, enforced by the same log-absence assertion patterns.

## What's identical to v1.2

- FastAPI on `127.0.0.1:8443` plain HTTP — **no changes**, same `server.py`
- `middleware.py` and `tls.py` deleted (ST1-ST3 enforce this regardless of which proxy is in front)
- `config.py` is an empty stub
- ED25519 keys throughout the PKI
- `test_v12_structural.py` still passes (test_v13_structural.py is a duplicate to give the v1.3 work its own coverage table entry)

## What's different from v1.2

| Concern | nginx (v1.2) | Apache (v1.3) |
|---------|---------------|---------------|
| Subject CN variable | `$ssl_client_s_dn` parsed via regex `map` | `%{SSL_CLIENT_S_DN_CN}` native |
| Allowlist storage | inline `map{}` in nginx.conf | external `apache/cn_allowlist.txt` |
| Allowlist lookup | O(1) hash | O(log n) sorted file |
| Reload | `nginx -s reload` (instant for new requests) | `apachectl graceful` (multi-process drain) |
| CRL depth | leaf-only by default | full chain (`SSLCARevocationCheck chain`) |
| 403 body | inline `return 403 '...'` with var interpolation | `ErrorDocument 403` static; CN via `X-Rejected-CN` header |
| No-cert response | HTTP 400 (post-handshake) | TLS handshake alert (TLS 1.3) |
| Server header | `server_tokens off` | `ServerTokens Prod` |
| Concurrency model | single-process event loop | MPM (event/worker/prefork) |

## The allowlist lives in `cn_allowlist.txt`

```
client-01	1
client-02	1
```

Tab-separated, one entry per line, hash-prefixed comments ignored. The value field is arbitrary — only the presence of the key matters to the `RewriteCond` check in `apache.conf`.

To admit a new client:

1. Add a line to `apache/cn_allowlist.txt`
2. `make apache-reload` (or `apachectl graceful`)

The graceful reload spawns new worker processes that read the file fresh. Existing connections finish on old workers using the old allowlist — the multi-process drain. Document this for ops; the AC5 test in `tests/test_apache_auth.py` proves the behaviour observably.

## The Apache trap that bit during v1.3 development

A `RewriteRule` at `<VirtualHost>` scope cannot see `SSL_*` variables. Apache's server-level mod_rewrite fires during the URL-translation phase, *before* mod_ssl populates the request env. So this:

```apache
<VirtualHost *:8445>
    RewriteEngine On
    RewriteMap cn_allowed "txt:..."
    RewriteCond "${cn_allowed:%{SSL:SSL_CLIENT_S_DN_CN}}" "^$"
    RewriteRule .* - [F,L]
    ...
</VirtualHost>
```

…rejects every cert with HTTP 403, even valid `client-01`. The access log shows `verify=SUCCESS cn=client-01` while the rule fires anyway, which makes the bug confusing. The fix is to wrap the rule in `<Location "/">` so it runs at fixup phase:

```apache
RewriteEngine On
RewriteMap cn_allowed "txt:..."

<Location "/">
    RewriteEngine On
    RewriteCond "${cn_allowed:%{SSL:SSL_CLIENT_S_DN_CN}}" "^$"
    RewriteRule .* - [F,L]
</Location>
```

Per-directory rewrite engines run after mod_ssl has populated everything. The actual `apache.conf` documents this inline.

## The 403 body asymmetry

nginx can interpolate `$ssl_client_cn` in the body it returns:

```nginx
return 403 '{"error":"forbidden","cn":"$ssl_client_cn","reason":"cn_not_allowlisted"}';
```

Apache can't. `mod_ssl` doesn't expand `%{SSL_CLIENT_S_DN_CN}` inside `ErrorDocument` arguments. So the v1.3 body is static:

```json
{"error":"forbidden","reason":"cn_not_allowlisted"}
```

…and the rejected CN is surfaced via a response header:

```apache
Header always set X-Rejected-CN "%{SSL_CLIENT_S_DN_CN}s" env=!REDIRECT_STATUS
```

Operator visibility is preserved; the body schema is fixed.

## Test coverage

| Module | Count | Role |
|--------|-------|------|
| `test_apache_auth.py` | 27 + 1 cross-cut | Group A-F + log-absence (1 skipped — AF5 needs multi-CA fixture) |
| `test_v13_structural.py` | 4 | ST1-ST3 (proves v1.3 inherits v1.2 invariant) |
| `test_server_plain_apache.py` | 10 | SP1-SP8 + LA1 + LA2 (audit-header forwarding) |
| `test_apache_perf.py` | 4 | AP1-AP4 incl. 1000-CN scaling |
| `test_apache_concurrency.py` | 3 | AC1-AC3 |

**Total: 49 new tests on top of v1.2's 42.**

Group F is Apache-specific (no nginx equivalent):

- **AF1** — native `%{SSL_CLIENT_S_DN_CN}` is a clean string (no `CN=` prefix, no whitespace). nginx OSS needs a regex map.
- **AF2** — no-cert response shape is *not* HTTP 200 (could be TLS alert or HTTP 4xx; both rejection variants are accepted).
- **AF3** — multi-process MPM CN isolation: 30 concurrent requests from two different valid clients, each response correctly attributed.
- **AF4** — graceful reload preserves in-flight requests.
- **AF5** — `SSLCARevocationCheck=chain` rejects on intermediate CRL (skipped pending multi-CA fixture).

## Perf

Local benchmarks (loopback, MPM event):

| Test | Mean | Ceiling |
|------|------|---------|
| AP1 cold handshake | ~4.7 ms | 60 ms |
| AP2 keepalive reuse | ~1.07 ms, max < 20 ms | 20 ms |
| AP4 1000-CN allowlist | within 1.5× of 10-CN baseline | 50% degradation |

Locust 5s smoke (10 users): 328 req, 0 failures, **p95=10ms, p99=20ms** — well under the SLO (p95<50ms, p99<150ms).

Apache is 5-10 ms slower than nginx for the same handshake on the same hardware. This is the per-process / per-thread dispatch overhead of the MPM model. See [`docs/handshake_cost_comparison_apache.md`](https://github.com/vgnshlvnz/mtls-ed25519-api/blob/v1.3.0/docs/handshake_cost_comparison_apache.md) for the three-way comparison (v1.0 / v1.2 / v1.3).

## Running locally

```bash
# one-time
sudo apt install apache2          # Ubuntu/Debian; disable the system service:
sudo systemctl stop apache2 && sudo systemctl disable apache2

python -m venv venv && source venv/bin/activate
pip install -r requirements-dev.txt

make pki                          # CA + server + nginx + apache + client certs
make stack-apache                 # FastAPI plain :8443 + Apache mTLS :8445
curl --cacert pki/ca/ca.crt \
     --cert   pki/client/client.crt \
     --key    pki/client/client.key \
     https://localhost:8445/health
# {"status":"ok"}

make apache-stop-all

# full Apache test suite
make test-apache
```

## Common operations

| Task | Command |
|------|---------|
| Add a CN to the allowlist | edit `apache/cn_allowlist.txt`, then `make apache-reload` |
| Revoke a client cert | `make revoke` then `make apache-reload` |
| Rotate a client cert | `make renew` |
| Run all 27 Apache auth tests | `make test-apache` |
| Run perf benchmarks | `make bench-apache` |
| Run Locust load test (60 s) | `make load-test-apache` |
| Tear down everything | `make apache-stop-all && make clean` |

## What NOT to do

Same as v1.2. Listed in `config.py`'s docstring and enforced by ST2/ST3:

- Do not add an allowlist, trusted-proxy-IP list, or any `*_MODE` flag (including `APACHE_MODE`) to `config.py`. v1.3 doesn't introduce new auth surface in Python.
- Do not reintroduce TLS-context construction, peer-cert parsing, or any `X-Client-*` header read in `server.py`.
- Do not resurrect `middleware.py` or `tls.py`.

The structural-check CI job catches all of this regardless of whether nginx or Apache is in front.

## Related pages

- [Home](Home) — overall test-suite entry point
- [Test-Suite-Expansion](Test-Suite-Expansion) — T1-T10 baseline before v1.1/v1.2/v1.3
- [Nginx-Termination-v1-1](Nginx-Termination-v1-1) — v1.1 hybrid (predecessor; retained for history)
- [Nginx-Only-Auth-v1-2](Nginx-Only-Auth-v1-2) — sibling architecture (nginx-only)
- In-tree: `docs/apache_vs_nginx_cn_extraction.md`, `docs/apache_vs_nginx_behaviour.md`, `docs/handshake_cost_comparison_apache.md`, `docs/apache_auth_test_coverage.md`
- Release: [v1.3.0](https://github.com/vgnshlvnz/mtls-ed25519-api/releases/tag/v1.3.0)
