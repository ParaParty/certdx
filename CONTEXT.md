# CertDX domain glossary

This file defines the vocabulary used in `certdx`'s code, configs, and
docs. If a term is ambiguous between code and conversation, this file is
the authoritative spelling and meaning. Update it whenever a new domain
term enters the codebase.

## Roles in the deployment

- **certdx_server**: the single ACME issuer for a fleet. Talks to
  Let's Encrypt or Google Trust Services, caches certificates, and
  serves them to clients over HTTP and/or gRPC SDS.
- **certdx_client**: a standalone daemon, or a **one-shot run** with `--quit`,
  that pulls certificates from a `certdx_server` and runs one or more **update actions** per certificate:
  writing them to disk with an optional reload command, patching annotated
  Kubernetes TLS secrets, re-binding Tencent Cloud resources, or uploading
  certificates to Alibaba Cloud ESA sites.
- **Caddy plugin** (`exec/caddytls`): a Caddy module that consumes
  `certdx_server` directly via Caddy's `get_certificate` extension
  point, with no `certdx_client` daemon in between.
- **Envoy SDS consumer**: any Envoy instance that connects to the
  `certdx_server` gRPC SDS endpoint and hot-swaps certificates on
  receipt.
- **certdx_tools**: the operator CLI for one-shot tasks (cert cache
  inspection, mTLS material generation, ACME account registration).

## Lifecycle vocabulary

- **One-shot run**: `certdx_client --quit` in HTTP mode. It fetches each
  certificate once, waits for all its update actions, and exits nonzero if
  any failed. Tracked by `onceRun`. Not to be confused with the `certdx_tools`
  one-shot tasks, which do not fetch certificates.
- **Subscriber**: a goroutine registered through the server's internal
  `subscribe(entry)` helper and not yet released. The renewal goroutine is
  alive while at least one subscriber is registered.
- **Renewer**: the per-entry goroutine spawned by the first subscriber
  (the 0→1 transition). It re-checks expiry on `RenewTimeLeftDuration / 4`
  intervals and obtains a new certificate when the cached one expires.
- **Stop**: the public lifecycle hand-off. Both `CertDXServer.Stop()` and
  `CertDXClientDaemon.Stop()` cancel the daemon's root context exactly
  once. Every internal subgoroutine selects on the root context, so
  `Stop` drains them all without a separate stop chan.

## Cert cache

- **Cert pack**: a single named bundle of domains served as one
  certificate. The Envoy SDS protocol identifies cert packs by
  `ResourceName`; the HTTP API does not name them and just returns the
  cert for the requested domain set.
- **Cache entry** (`certEntry`): the in-memory record for one
  cert pack — current cert + version + subscriber refcount + the
  `updated` channel that broadcasts renewal events. Keyed by `cacheKey`,
  a length-prefixed encoding of its canonical domains that no two domain
  lists share (the client keeps using `domain.Key` for its own config).
- **Version**: a monotonically increasing renewal counter on each cache
  entry. Subscribers pass the last version they observed to
  `WaitForUpdate`; the renewer increments it on every successful
  renewal. Pairs with the `updated` channel to make the broadcast
  miss-free.
- **Snapshot**: an atomic read of `(cert, version)` from a cache entry.
  Always read the pair via `entry.Snapshot()` rather than separately, so
  callers don't observe a torn pair across a renewal.
- **Certificate verification**: validation applied before caching or
  delivering a certificate (exact normalized DNS SAN equality, no
  IP/URI/email SANs, `serverAuth` EKU, validity window, and chain check).
  Distinguishes two chain levels:
  - **Structural chain check** (default when `Common.trustedRoots` is
    empty): checks only adjacent signature linkage (`CheckSignatureFrom`)
    among the certificates provided; detects broken links or misordering
    between provided certificates, but **cannot prove chain completeness or
    trust** (a missing trailing intermediate or lone self-signed leaf can
    still pass).
  - **Trust chain verification** (optional via `Common.trustedRoots`, a
    list of `"system"` and/or public-root PEM file paths): requires
    building a valid path (`x509.Verify`) to at least one configured
    trusted root CA.

## ACME

- **Allow-list** (`ACME.allowedDomains`): the set of base domains a
  `certdx_server` is willing to issue under. Any cert request whose
  domains aren't all subdomains of this list is rejected with
  `domain.ErrNotAllowed`.
- **Name validation** (`domain.ValidateNames`): the syntax check every
  requested domain set passes before the allow-list: lowercase LDH labels
  of 1–63 characters, at most 253 characters per name, a wildcard only as
  the whole first label, and at most `domain.MaxNamesPerCert` (100)
  names. Failures wrap `domain.ErrInvalidName`; the HTTP API answers 400,
  SDS ends the stream with `InvalidArgument`, and `cache.json` entries
  that fail it are dropped on load.
- **Provider** (`ACME.provider`): the ACME directory to use — `r3`,
  `r3test`, `google`, `googletest`, or the in-process `mock`. The list
  and URL lookup live in `pkg/acme/acmeproviders/`.
- **Mock provider**: an in-process ACME stand-in (`pkg/acme/mock.go`)
  that mints self-signed leaf certs without contacting any ACME server.
  The e2e test suite uses it for hermetic test runs.
- **Challenge provider**: the DNS-01 or HTTP-01 backend that satisfies
  the ACME challenge. Lives under `pkg/acme/challengeproviders/` —
  `cloudflare`, `tencentcloud`, `alidns`, `aliesa`, and `s3` (HTTP-01). The Google EAB
  helper sits separately under `pkg/acme/acmeproviders/google/`; it is
  not a challenge backend.

## Alibaba Cloud ESA

- **aliesa**: the DNS-01 challenge provider that creates validation TXT
  records in an ESA (Edge Security Acceleration) site's DNS.
- **aliESA**: the update action type that uploads certificates to an ESA
  (Edge Security Acceleration) site.
- **Managed upload**: an ESA upload named `certdx-<siteId>-<fingerprint prefix>`.
  Only managed uploads are ever deleted.
- **`retainCount`**: the soft, site-wide target for managed uploads. Each SAN
  set keeps its latest healthy upload even when that exceeds the target.

## Failover

- **Main**, **Standby**: the two `CertDXgRPCClient` instances a
  `certdx_client` in gRPC mode runs against. Main is the preferred
  server; standby is engaged when main has been unreachable for
  `RetryCount * 15s`.
- **Failover session**: a single FAILOVER → TRY_FALLBACK →
  RESTART_MAIN cycle on the gRPC client. Scoped by a `sessionCtx`
  derived from `rootCtx`. Cancelled either when main recovers (the
  fallback goroutine sees a message arrive) or when `Stop()` fires.
- **Reset**: legacy term for "cancel the current failover session". The
  current implementation expresses this as `sessionCancel()` followed by
  the dispatcher creating a fresh session.

## On-disk artifacts

Path resolution is owned by `pkg/paths`. Two install modes:

- **FHS**: linux + executable directory in `/usr/bin`, `/usr/sbin`,
  `/usr/local/bin`, or `/usr/local/sbin`. Config root is `/etc/certdx/`
  (holds `mtls/`), and state root is `/var/lib/certdx/` (holds
  `private/` and `cache.json`).
- **Local**: everything else. Both config and state roots default to the
  directory containing the resolved binary (symlinks evaluated).

`--data-dir <path>` (or `CERTDX_DATA_DIR`) collapses both config and
state roots onto `<path>` for all binaries that read/write them.
Config-file location is independent of these roots: `--conf <path>` is
always required by `certdx_server` and `certdx_client`, with no implicit
default.

- **`mtls/`**: directory holding mTLS material under the resolved config
  root. Bundle files are `0600`; the directory is `0700`.
- **`cache.json`**: server's persisted cert store, under the resolved
  state root. A JSON object of `certStoreEntry` values keyed by decimal
  integers (`1..n` since v0.10.1; a `domain.Key` hash before). The keys
  are never read back: loading re-keys every entry from its `domains`, so
  older and newer servers read each other's files. Server startup rewrites
  the file when it discarded entries (expired, or invalid domains);
  `certdx_tools show-certs` and other readers never write it.
- **`private/`**: ACME account private keys under the resolved state
  root. One key per `(email, provider)` pair, named
  `<email>_<provider>.key`.
- **`mtls/counter.txt`**: next CA serial number. Used only by
  `certdx_tools make-server` / `make-client`.

## Repository layout

The repo is a Go workspace (`go.work` at the root) of six modules:

- root (`pkg.para.party/certdx`) — the library packages under `pkg/`.
- `exec/server`, `exec/client`, `exec/tools` — the standalone binaries.
  Each has its own `go.mod` so heavy per-binary deps (e.g. k8s client in
  `exec/tools`) stay out of the root module.
- `exec/caddytls` — the Caddy plugin, kept as its own module so its
  Caddy / certmagic dependency tree never leaks into the others.
- `test/e2e` — the end-to-end harness, isolated so test deps stay out of
  prod modules.

Every submodule has a `replace pkg.para.party/certdx => ../..` directive
for environments that don't load the workspace (e.g. xcaddy's temp
build dir). For local development the `go.work` is what makes
`go build ./...` from any subdirectory resolve `pkg.para.party/certdx`
to the local checkout — no replace plumbing required.

When iterating on the Caddy plugin, xcaddy must be told about the parent
module explicitly (it does not honor `go.work`):

    xcaddy build \
      --with pkg.para.party/certdx/exec/caddytls=./exec/caddytls \
      --replace pkg.para.party/certdx=./

`release/build.py` does this for its `caddy` and `release` targets. See
`docs/caddytls.md` for the full xcaddy invocation.

## Wire contracts (must-not-break)

- **HTTP API**: `POST /` on the server with a JSON body
  `api.HttpCertReq`, returning `api.HttpCertResp`. Called by
  `certdx_client` in HTTP mode and the Caddy plugin in HTTP mode.
- **gRPC SDS**: the standard Envoy `SecretDiscoveryService` protocol on
  the server, with cert-pack metadata in the `Node.Metadata` field
  under the `domains` key. Consumed by Envoy directly and by
  `certdx_client` in gRPC mode.
- **Caddyfile syntax**: the `certdx { ... }` global option and the
  `certdx <cert-id>` `get_certificate` provider directive.
- **Kubernetes annotation**: `party.para.certdx/domains`. Comma-
  separated, case-insensitive, de-duplicated.
