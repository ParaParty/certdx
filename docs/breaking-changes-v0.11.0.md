# Breaking changes in v0.11.0

## Default certificate key algorithm upgraded to ECDSA P-384

Newly issued certificates now default to **ECDSA P-384** instead of ECDSA
P-256:

- **ACME leaf certificates & `mock` provider**: `certdx_server` defaults to
  `ACME.keyType = "p384"`.
- **Newly generated mTLS material**: `certdx_tools make-ca`, `make-server`,
  and `make-client` default to `--key-type p384`. Private keys remain
  PKCS#8 (`-----BEGIN PRIVATE KEY-----`).

What does **not** change automatically:

- **Existing ACME account keys**: newly created accounts already used P-384,
  and existing account keys are preserved as-is.
- **Existing cached certificates**: valid certificates in `cache.json` keep
  serving until renewal; new orders and renewals roll over to P-384.
- **Existing mTLS P-256 CAs**: readable as before. A new P-384 CA signs with
  ECDSA-SHA384; an existing P-256 CA signs newly issued leaves (even P-384
  leaves) with ECDSA-SHA256. mTLS transport remains pinned to TLS 1.3 and
  accepts mixed P-256/P-384 chains during rotation.
- **mTLS certificate lifetime**: the default expiry (`2100-01-01`) is
  unchanged in this release and will be tightened in a separate release with
  expiry monitoring and rotation guidance.

### Explicit P-256 fallback

If you still run consumers that cannot accept P-384 certificates, opt back
into P-256 explicitly per instance:

```toml
[ACME]
keyType = "p256"
```

For mTLS bundles, pass `--key-type p256` to `certdx_tools make-ca`,
`make-server`, or `make-client`.

- Invalid values are rejected at startup with
  `ACME keyType "<x>" not supported, use "p384" or "p256"`.
- CertDX never silently downgrades to P-256 if a P-384 issuance fails.
- Switching `keyType` only affects subsequent issuances; already-cached
  P-384 certificates are not automatically downgraded to P-256. Keep a valid
  backup certificate and verify consumer fingerprints before rolling back.

## Consumer compatibility and migration notes

### Envoy (gRPC SDS)

- **Minimum versions for P-384**:
  - Standard downstream TLS: **Envoy >= 1.33.0**
  - Downstream QUIC / HTTP/3: **Envoy >= 1.40.0**
- Upgrade older Envoy instances before switching to P-384, or isolate them
  behind a server instance with `ACME.keyType = "p256"` (and mTLS bundles
  generated with `--key-type p256`).
- `certdx_tools` writes PKCS#8 private keys (`-----BEGIN PRIVATE KEY-----`).
  Make sure your Envoy SDS `private_key.inline_string` uses the `PRIVATE KEY`
  block from `mtls/<name>.pem` (see [setup.md](setup.md#envoy-via-sds)).

### Google Trust Services (GTS)

- GTS plans to revoke its **P-256 intermediate CAs** no later than
  **2027-03-15**, and notes that ECDSA issuance may be paused temporarily.
  Inspect the actual issuing chain of your existing certificates (do not
  infer impact from the leaf curve or provider name alone) and replace
  affected certificates promptly.
- For affected chains signed by those P-256 intermediate CAs, GTS caps
  ECDSA certificate lifetime at **60 days** (longer requested lifetimes are
  rejected). When configuring `provider = "google"` or `"googletest"`, keep
  `certLifeTime + renewTimeLeft <= 1440h` (Go duration syntax uses hours,
  not `60d`; the default `168h + 24h` is within the limit).

### Tencent Cloud (`tencentCloud`) and Alibaba Cloud ESA (`aliESA`)

- **Pilot before broad rollout**: vendor documentation stating "ECC support"
  does not guarantee P-384 support across every product, region, listener, or
  API path (CLB, CDN, WAF, TEO, ESA). Validate upload, binding, deployment
  confirmation, and live TLS handshakes on a non-production instance first;
  keep unverified instances on `ACME.keyType = "p256"` until tested.
- **Check live fingerprints when moving to shorter lifetimes**: when
  migrating to a certificate with a shorter validity window (for example a
  60-day GTS certificate replacing a 90-day certificate), the two cloud
  actions behave differently:
  - **`tencentCloud`**: skips uploaded candidates that expire more than
    2 seconds later than the incoming certificate. If no candidate is
    eligible for replacement, the action returns **success** (so HTTP
    `--quit` can exit `0` without having replaced the live certificate).
  - **`aliESA`**: if the site does not already hold the incoming certificate
    and another uploaded certificate for the same SAN set expires no earlier
    than the incoming certificate, the action returns an **error** (HTTP
    `--quit` exits `1`; daemon mode logs an error and keeps running).
  In both cases, always verify the live certificate fingerprint on the cloud
  endpoint rather than relying solely on the action's exit status.

## Server issuance and SDS limits

`certdx_server` now enforces default resource bounds to protect ACME quotas
and server capacity:

- **`[gRPCSDSServer].maxPacksPerStream`** (default `256`): cumulative
  maximum number of subscribed certificate packs per SDS stream (`0` uses
  the default; negative values fail startup validation). Each request is
  pre-checked as a batch; exceeding the limit rejects the entire batch
  without subscribing any new packs and closes the stream with
  `ResourceExhausted`. Raise this value if a single Envoy or gRPC client
  legitimately subscribes to more than 256 packs on one stream.
- **`[ACME].maxConcurrentOrders`** (default `8`): caps concurrent ACME
  orders globally. Excess orders queue instead of being rejected immediately
  for concurrency (a waiting order can still terminate if the request is
  canceled or the server stops).
- **`[ACME].maxCertPacks`** (default `1000`) and **`[ACME].newPacksPerHour`**
  (default `60`): cap the total number of cached domain sets and the hourly
  creation rate (token bucket) for newly seen domain sets. Every cached set
  counts toward `maxCertPacks`, but only a client asking for a newly seen
  set is refused; renewals, repeat requests, the server's own
  `HttpServer.names`, and entries loaded from `cache.json` at startup are
  never refused. A request whose new sets do not all fit adds none of them.
  Exceeding either limit returns HTTP `429` or gRPC SDS `ResourceExhausted`.
- **Check your cold-start batch before upgrading.** The token bucket holds
  at most `newPacksPerHour` tokens, so a single request (or an SDS stream's
  first subscription) that brings more new domain sets than that is refused
  every time, however long it waits. For example, with the default `60`, an
  Envoy subscribing to 61 not-yet-cached packs at once is never admitted.
  Set `newPacksPerHour` (and `maxCertPacks`) to at least the largest number
  of new sets one client requests at startup; raising `maxPacksPerStream`
  alone does not help.

## Stricter server and client certificate verification

Both `certdx_server` and consumers (`certdx_client` and the Caddy plugin)
now verify certificates before caching or serving them:

- **Server-side verification**: `certdx_server` verifies newly issued
  certificates and cached `cache.json` entries loaded at startup for exact
  DNS SAN equality, keypair match, and `serverAuth` EKU (or no EKU
  extension). Invalid cached entries are discarded at startup and re-issued
  on demand.
- **Client-side verification**: `certdx_client` and the Caddy plugin check
  exact DNS SAN equality (no extra or missing SANs, and no IP, URI, or email
  SANs), `serverAuth` EKU (or omitted), validity window
  (`NotBefore <= now < NotAfter`), and chain validity:
  - **Structural chain check** (default, `Common.trustedRoots` omitted /
    `[]`): checks adjacent signature linkage only among the certificates
    provided; it **cannot prove chain completeness or trust** (for example,
    a missing trailing intermediate or a lone self-signed leaf can still
    pass).
  - **Trust chain verification** (optional): set
    `Common.trustedRoots = ["system"]` and/or paths to PEM files containing
    **public root certificates only** (for example
    `["system", "/etc/certdx/trusted-roots.pem"]`; in Caddyfile,
    `trusted_roots system /etc/certdx/trusted-roots.pem`; never copy
    `mtls/ca.pem` or any private key) to require a valid path to at least
    one configured trusted root CA.
- Certificates that fail client verification are no longer written to disk
  or reloaded: HTTP `--quit` exits with status `1`, gRPC SDS responds with a
  NACK (preserving the previous valid certificate and not signaling
  main-server recovery), and locally saved certificates loaded at startup
  must pass verification before being served.
