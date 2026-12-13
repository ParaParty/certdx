# certdx server

`certdx_server` is the central daemon. It registers an ACME account, issues
and renews certificates for the domains you allow, caches them on disk, and
hands them out to consumers over HTTPS or gRPC SDS.

A minimal example config is shipped as `config/server_config.toml`; the
fully-annotated reference is `config/server_config_full.toml`.

## Command line

```
certdx_server [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-c`, `--conf` | *(required)* | Path to the TOML config file. |
| `--data-dir` | *(install-mode default)* | Collapses both config (`mtls/`) and state (`private/`, `cache.json`) roots onto this directory. Env: `CERTDX_DATA_DIR`. |
| `-l`, `--log` | *(stderr)* | Path to a log file. |
| `-d`, `--debug` | `false` | Enable debug logging. |
| `-h`, `--help` | | Print help. |
| `-v`, `--version` | | Print build version. |

## Configuration file

The configuration is a TOML file. Top-level sections:

- `[ACME]` — ACME account and certificate lifetime.
- `[GoogleCloudCredential]` — only when `ACME.provider` is `google` / `googletest`.
- `[DnsProvider]` — only when `ACME.challengeType = "dns"`.
- `[HttpProvider]` (and `[HttpProvider.S3]`) — only when `ACME.challengeType = "http"`.
- `[HttpServer]` — HTTPS distribution endpoint for `certdx_client` and Caddy.
- `[gRPCSDSServer]` — gRPC SDS endpoint for Envoy and the gRPC client mode.
- `[MTLS]` — path to the server's PEM bundle (required when using mTLS or gRPC).

### `[ACME]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `email` | string | `""` | Email used for ACME account registration. |
| `provider` | string | `"r3"` | One of `r3`, `r3test`, `google`, `googletest`. |
| `maxConcurrentOrders` | int | `8` | Global limit on concurrent ACME orders. Excess orders queue instead of being rejected immediately for concurrency (a waiting order can still end if the request is canceled or the server stops). `0` uses the default; negative values fail validation. |
| `maxCertPacks` | int | `1000` | Maximum total number of cached certificate domain sets on the server. Every cached set counts toward it, but only a client asking for a newly seen set is refused; renewals, repeat requests, `HttpServer.names`, and entries loaded from `cache.json` at startup are never refused. Exceeding returns HTTP `429` or gRPC SDS `ResourceExhausted`. `0` uses the default; negative values fail validation. |
| `newPacksPerHour` | int | `60` | Token-bucket rate limit on newly seen domain sets created per hour (burst up to the configured value). A request whose new sets do not all fit adds none of them. Same exemptions and `429` / `ResourceExhausted` responses as `maxCertPacks`. `0` uses the default; negative values fail validation. |
| `keyType` | string | `"p384"` | Leaf certificate key algorithm for newly issued ACME orders (and `mock`): `p384` (ECDSA P-384) or `p256` (ECDSA P-256 fallback). Does not alter existing cached certificates or ACME account keys (new accounts already use P-384). Failed issuances never silently downgrade to `p256`. |
| `challengeType` | string | `"dns"` | `dns` or `http`. |
| `certLifeTime` | duration string | `"168h"` | Lifetime of issued certificates the server requests/tracks. At least `48h`; `certLifeTime + renewTimeLeft` must not exceed 90 days. |
| `renewTimeLeft` | duration string | `"24h"` | Renew when remaining lifetime drops below this. At least `4h` and shorter than `certLifeTime`. The renewal check runs every `renewTimeLeft / 4`. |
| `allowedDomains` | string list | *(required)* | Root domains the server is allowed to issue. Requests for domains outside this list are rejected. Requests whose names are not valid DNS names (or carry more than 100 names) are rejected before this check: HTTP answers `400`, gRPC SDS ends the stream with `InvalidArgument`. |

Supported ACME providers:

| Value | Directory URL |
| --- | --- |
| `r3` | Let's Encrypt production |
| `r3test` | Let's Encrypt staging |
| `google` | Google Trust Services production |
| `googletest` | Google Trust Services staging |

When using a Google provider, the server will automatically register an EAB
account on first start if `[GoogleCloudCredential]` is present. Otherwise,
register manually with `certdx_tools google-account` — see [tools.md](tools.md).
Note that GTS caps ECDSA certificates on affected chains signed by its P-256
intermediate CAs at 60 days (and plans to revoke those P-256 intermediate CAs
by 2027-03-15; ECDSA issuance may also be paused temporarily). Keep
`certLifeTime + renewTimeLeft <= 1440h` (60 days in Go duration syntax) when
using `google`/`googletest` and verify the actual issuing chain. See
[breaking-changes-v0.11.0.md](breaking-changes-v0.11.0.md).

Each renewal places one order. If it fails, the server waits before ordering
that domain set again, whether the next attempt comes from the renewal loop
or a client request:

| Failure | Wait before the next order |
| --- | --- |
| No response from the CA, the DNS provider API or S3 | 30s, doubling up to 30m |
| The CA rejected the order, or the challenge or DNS propagation failed, including when AliDNS `ramRole` credentials cannot be fetched | 10m, doubling up to 1h |
| The CA rate-limited the account | The CA's `Retry-After`, or 1h if it sent none |

The log line of each failure names its kind and includes the CA's error type
and detail.

### `[GoogleCloudCredential]`

A flat copy of a Google Cloud service-account JSON key, encoded as TOML
key/value pairs. Only used by Google ACME providers. When present, the server
uses it to register the EAB account automatically on first start. See
[setup.md](setup.md#google-cloud-credentials) for how to obtain it. An example
block is in `config/server_config_full.toml`.

### `[DnsProvider]`

| Key | Type | Notes |
| --- | --- | --- |
| `type` | string | `cloudflare`, `tencentcloud`, `alidns`, or `aliesa`. |
| `disableCompletePropagationRequirement` | bool | Skip the lego "wait for full propagation" step. |
| `conservativeDnsCheck` | bool | Resolve every authoritative NS to all A/AAAA addresses and require the challenge TXT value on each reachable address. Unreachable addresses are skipped, but at least one address must respond. Overrides `disableCompletePropagationRequirement` when enabled. |
| `nameservers` | string list | Recursive DNS servers used for zone, NS, A, and AAAA discovery. Defaults to the system resolver configuration. |
| `dnsTimeout` | duration | Timeout for each DNS request and the overall propagation wait, such as `120s`. |
| `email`, `apiKey` | string | Cloudflare global API key auth. |
| `authToken`, `zoneToken` | string | Cloudflare scoped token auth (alternative to global). |
| `secretID`, `secretKey` | string | Tencent Cloud credentials. |
| `accessKeyId`, `accessKeySecret` | string | Alibaba Cloud DNS / ESA credentials; required unless `ramRole` is set. |
| `securityToken` | string | Optional Alibaba Cloud temporary credential token. Static tokens expire, so use `ramRole` for a long-running server. |
| `ramRole` | string | Optional ECS instance RAM role. Uses refreshable instance-role credentials instead of access key credentials. If `HTTP_PROXY` is set, also set `NO_PROXY=100.100.100.200`; otherwise the credential lookup goes through the proxy in cleartext. |
| `regionId` | string | ESA API region for `aliesa`; defaults to `cn-hangzhou`. |

Exactly one credential set must be configured for the chosen `type`.

The `aliesa` provider creates DNS-01 TXT records in Alibaba Cloud ESA and
automatically discovers the site. Its credentials need `esa:ListSites`,
`esa:CreateRecord`, and `esa:DeleteRecord` permissions. Cleanup deletes only
the TXT record created for that challenge.

When an order finishes, the `alidns` provider deletes every TXT record at its
`_acme-challenge` name. That includes a record kept there by hand, and the
record of another order for the same name still in progress; that order then
fails and is retried after the wait above.

### `[HttpProvider]` and `[HttpProvider.S3]`

Used for HTTP-01 challenges. Today the only supported `type` is `s3`, but
any S3-compatible object store works (AWS S3, Tencent COS, MinIO, …).
Configure the bucket as the webroot for the ACME
`/.well-known/acme-challenge/` path on the public hostnames covered by
`allowedDomains`.

```toml
[HttpProvider]
type = "s3"

[HttpProvider.S3]
region = "ap-beijing"
bucket = "cos-1000000000"
accessKeyId = "..."
accessKeySecret = "..."
sessionToken = ""
url = "https://cos.ap-beijing.myqcloud.com"
```

### `[HttpServer]`

The HTTPS endpoint that `certdx_client` and the Caddy plugin call into.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Enable the HTTP server. |
| `listen` | string | `":10001"` | Listen address. |
| `apiPath` | string | `"/"` | Base API path. A leading `/` is added automatically if missing. |
| `authMethod` | string | `"token"` | `token` or `mtls`. |
| `secure` | bool | `false` | When `true`, the server obtains a certificate for itself via ACME and serves HTTPS. Required when running on the public internet. |
| `names` | string list | `[]` | SANs for the self-issued server certificate. Required when `secure = true`. Must be issuable under `ACME.allowedDomains`. Prefer a dedicated, non-wildcard hostname outside workload wildcard zones to reduce accidental key reuse (this does not replace access control). |
| `token` | string | `""` | Shared bearer token (only with `authMethod = "token"`). Empty disables token auth. |

With `authMethod = "token"`, the default, and an empty `token`, anyone who
can reach the API can fetch private keys; the server only logs a warning at
startup. Always set a token, or use `authMethod = "mtls"`.

When `authMethod = "mtls"`, the server loads its mTLS material from the
PEM bundle specified in `[MTLS].pem`. The bundle contains the server cert,
server key and CA cert.

Generate the bundle with `certdx_tools` (`make-ca`, `make-server`,
`make-client`); see [tools.md](tools.md).

### `[gRPCSDSServer]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Enable the gRPC SDS server. |
| `listen` | string | `":10002"` | Listen address |
| `maxPacksPerStream` | int | `256` | Cumulative maximum number of certificate packs subscribed on a single SDS stream (`0` uses the default; negative values fail validation). Requests are pre-checked as a whole batch: if adding the new packs would exceed the limit, none of the new packs in that request are subscribed and the stream terminates with `ResourceExhausted`. Duplicate names and ACKs for already-subscribed packs do not consume quota. |

The gRPC endpoint always uses mTLS. It loads the certificate and CA from the
bundle at `[MTLS].pem`. Envoy (or `certdx_client` in gRPC mode) presents a
client certificate signed by the same CA.

### `[MTLS]`

Required when `HttpServer.authMethod = "mtls"` or `gRPCSDSServer.enabled = true`.

| Key | Type | Notes |
| --- | --- | --- |
| `pem` | path | Path to the server PEM bundle (server cert + key + CA cert). |

## Runtime files

The server creates and reads these under the resolved state root
(`/var/lib/certdx/` for FHS installs, next to the resolved executable for
local installs, or `--data-dir` / `CERTDX_DATA_DIR` when set):

| Name | Purpose |
| --- | --- |
| `private/` | ACME account private keys (one file per email + provider). |
| `cache.json` | Issued-certificate cache. Inspect with `certdx_tools show-certs`. |

## Common validation errors

The config is checked on startup; any failure aborts the process.

- `AllowedDomains is empty` — set `ACME.allowedDomains`.
- `AllowedDomains: invalid domain name: ...` / `HttpServer: names: invalid domain name: ...`
  — every entry must be a plain DNS name (letters, digits, `-`, labels of
  1–63 characters; a wildcard only as a leading `*.`).
- `challenge type: <x> not supported` — must be `dns` or `http`.
- `ACME provider not supported: <x>` — see the table above.
- `ACME keyType "<x>" not supported, use "p384" or "p256"` — set `ACME.keyType`
  to `"p384"` or `"p256"` (or omit it for the `"p384"` default).
- `ACME maxConcurrentOrders must not be negative, got <n>` /
  `ACME maxCertPacks must not be negative, got <n>` /
  `ACME newPacksPerHour must not be negative, got <n>` /
  `gRPCSDSServer: maxPacksPerStream must not be negative, got <n>` — omit or
  set `0` to use the default, or pass a positive integer.
- `secure http server with no name` — set `HttpServer.names` when `secure = true`.
- `no server mode enabled` — enable `HttpServer` or `GRPCSDSServer`.
- `DnsProvider Cloudflare: set email and apiKey, or authToken and zoneToken` —
  provide either the global key pair or the auth/zone token pair.
- `DnsProvider AliDNS: set either ramRole or access key credentials, not both`
  — remove whichever you do not use.
