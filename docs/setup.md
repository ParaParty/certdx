# Setup guide

This guide is the long form of [quickstart.md](quickstart.md). Read it when
you need something beyond the simple HTTPS-token deployment: a different
ACME provider, mTLS, gRPC SDS, Envoy, Caddy, or Kubernetes.

Reference pages with every option:

- [server.md](server.md) — server config.
- [client.md](client.md) — client config.
- [caddytls.md](caddytls.md) — Caddyfile syntax.
- [tools.md](tools.md) — `certdx_tools` subcommands.

## Architecture

`certdx_server` is the only component that talks to the ACME CA. Everything
else — `certdx_client`, the Caddy plugin, Envoy via SDS — is a consumer that
pulls finished certificates from the server. Pushing certificates on to
Kubernetes secrets, Tencent Cloud resources, or Alibaba Cloud ESA sites is
done by the client's update actions.

## 1. Pick the ACME provider

Configured under `[ACME]` in the server config (see [server.md](server.md)).

| Provider | Use when |
| --- | --- |
| `r3` | Default. Let's Encrypt production. |
| `r3test` | Let's Encrypt staging — for first-time setup and CI. |
| `google` | Google Trust Services. Requires EAB registration. |
| `googletest` | Google Trust Services staging. |

By default, newly issued certificates use **ECDSA P-384** (`ACME.keyType = "p384"`).
Set `ACME.keyType = "p256"` only for compatibility with legacy consumers (for
example Envoy < 1.33 or unverified cloud targets). When using `google` /
`googletest`, note that GTS caps ECDSA certificates on affected chains signed
by its P-256 intermediate CAs at 60 days (`1440h`) and plans to revoke those
P-256 intermediate CAs by **2027-03-15**; see
[breaking-changes-v0.11.0.md](breaking-changes-v0.11.0.md).

### Google Cloud credentials

The Google providers (`google`, `googletest`) require an EAB account. If you
set `[GoogleCloudCredential]` in the server config, the server registers the
EAB account automatically on first start using the Google Public CA API.

To obtain the credential:

1. Open the Google Cloud Console and create (or pick) a project.
2. Enable the **Public Certificate Authority API** for that project.
3. Grant the principal the **Public CA External Account Key Creator** IAM
   role.
4. Create a service account with that role and download a JSON key.
5. Open the JSON file and copy every key/value pair into the
   `[GoogleCloudCredential]` section of the server config. The
   `private_key` field contains literal `\n` escapes — keep them as-is.

A full example layout is shipped as `config/server_config_full.toml`.

If you cannot put the JSON credential on the server host, register the EAB
account manually instead with `certdx_tools google-account` (see
[tools.md](tools.md)).

## 2. Pick a challenge type

Configured by `ACME.challengeType`.

### DNS-01 (recommended)

Required for wildcard certificates. Configure `[DnsProvider]`:

- `cloudflare` — either `email` + `apiKey` (global API key) or `authToken` +
  `zoneToken` (scoped tokens).
- `tencentcloud` — `secretID` + `secretKey`.
- `alidns` — `accessKeyId` + `accessKeySecret`, or an ECS instance `ramRole`. A static `securityToken` is suitable only for a short-lived process because it expires.
- `aliesa` — Alibaba Cloud ESA DNS, with the same credential options as `alidns`. Optional `regionId` defaults to `cn-hangzhou`; the ESA site is discovered automatically.

Set `conservativeDnsCheck = true` to resolve every authoritative nameserver to
all of its IPv4 and IPv6 addresses and require the DNS-01 TXT value from each
reachable address before lego asks the ACME server to validate the challenge.
Addresses that do not respond to the direct DNS request are skipped; at least
one address must respond for the check to pass.

### HTTP-01

Configure `[HttpProvider]` with `type = "s3"` and the S3-compatible bucket
that serves your domains. Wildcards are not supported with HTTP-01.

## 3. Pick a distribution mode

The server can expose certificates in three ways. They are independent and
can be enabled together.

### HTTPS with bearer token

Easiest to deploy. In `[HttpServer]` set `enabled = true`,
`authMethod = "token"`, `secure = true`, `names = ["certdx.example.com"]`,
and a long random `token`. The server issues its own ACME certificate for
`names` so it can serve HTTPS.

Clients (`certdx_client`, the Caddy plugin) point
at the resulting HTTPS URL with the same token.

### HTTPS with mTLS

Set `HttpServer.authMethod = "mtls"`. Issue the CA and server/client
certificates with `certdx_tools` (see [mtls](#mtls) below). Add an
`[MTLS]` section to the server config pointing at the server bundle.
Clients use `authMethod = "mtls"` with the `pem` path to their client
bundle.

### gRPC SDS

Set `gRPCSDSServer.enabled = true`. mTLS is mandatory; reuse the same `mtls/` directory.

Consumers:

- `certdx_client` with `Common.mode = "grpc"` and `[GRPC.MainServer]`.
- The Caddy plugin in `mode grpc`.
- Envoy directly, via its standard SDS configuration; no certdx client is
  needed in that case.

## mTLS

The mTLS material lives in an `mtls/` directory under the resolved config
root (see [tools.md](tools.md) for the exact rule). For a tarball install
that lives in `/opt/certdx/`, the directory is `/opt/certdx/mtls/`. For a
deb/rpm (FHS) install it is `/etc/certdx/mtls/`. Override with
`--data-dir <path>` (or `CERTDX_DATA_DIR`) when generating bundles in a
different location. The directory is created with mode `0700`; all
bundles are written with mode `0600` (they contain private keys). The
server reads its mTLS bundle from the `[MTLS].pem` config path; clients
read theirs from the `pem` field in the server block.

Each bundle is a single PEM file:

- **CA bundle** (`ca.pem`): CA cert + CA key.
- **Entity bundle** (`<name>.pem`): entity cert + entity key + CA cert.

Generate everything with `certdx_tools` on the server host:

```sh
certdx_tools make-ca
certdx_tools make-server -n certdx-server -d certdxserver.example.com,sds.example.com
certdx_tools make-client --name nginx-edge
certdx_tools make-client --name caddy-edge
certdx_tools make-client --name envoy-frontend
```

`-n` on `make-server` is required and sets the bundle file name.
`-d` on `make-server` must include every name a client will dial. Distribute
each `<name>.pem` bundle to the matching consumer.
Keep `ca.pem` only on the server host (it contains the CA private key).
The name `ca` is reserved; `make-client` and `make-server` reject it so
a typo cannot silently overwrite the CA.

Bundles default to ECDSA P-384 keys encoded as PKCS#8 (`PRIVATE KEY`); pass
`--key-type p256` if a legacy consumer requires P-256. A new P-384 CA signs
with ECDSA-SHA384, while an existing P-256 CA continues to work and signs
newly issued leaves with ECDSA-SHA256. mTLS stays on TLS 1.3 and supports
mixed P-256/P-384 chains during rotation.

Bundles are valid until 2100 by default. Pass `--valid-for <duration>`
(e.g. `--valid-for 17520h`) to any of the three commands to issue a
shorter-lived certificate; schedule a re-issue before it expires.

See [tools.md](tools.md) for the full flag set.

## 4. Server-side install

Two layouts are supported. Pick the one that matches how you ship the
binary.

### Tarball install (default for releases)

Download the release archive, unpack it and move the resulting directory
to `/opt/certdx`:

```sh
tar -xzf certdx_linux_amd64.tar.gz
sudo mv certdx_linux_amd64 /opt/certdx
```

The directory contains everything the server needs:

```
/opt/certdx/
├── certdx_server
├── certdx_client       (unused on a server-only host)
├── certdx_tools
├── config/
│   ├── server_config.toml
│   └── ...
├── systemd-service/
│   ├── certdx-server.service
│   └── certdx-client.service
└── LICENSE
```

In this layout the binary runs in **Local install mode**: state files
(`mtls/`, `private/`, `cache.json`) are created next to the executable as
needed:

```
/opt/certdx/
├── mtls/        (only if using mTLS / gRPC SDS)
├── private/     (ACME account keys)
└── cache.json   (created by the server)
```

Install and start the systemd unit shipped in the archive:

```sh
sudo cp /opt/certdx/systemd-service/certdx-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now certdx-server
journalctl -u certdx-server -f
```

The unit passes `--conf /opt/certdx/config/server_config.toml`, logs to
the systemd journal (`StandardOutput=journal`), and enables
`PrivateTmp=true`.

### FHS install (`.deb` / `.rpm`)

Each release ships `.deb` and `.rpm` packages for `linux/amd64`,
`linux/arm64` and `linux/armhf`. Install with the system package
manager:

```sh
# Debian / Ubuntu
sudo apt install ./certdx_<version>_amd64.deb

# Fedora / RHEL / openSUSE
sudo dnf install ./certdx-<version>-1.x86_64.rpm
```

When installed at `/usr/bin/certdx_server`, the binary runs in
**FHS install mode**:

| Resource | FHS path |
| --- | --- |
| Binaries | `/usr/bin/certdx_{server,client,tools}` |
| Config | `/etc/certdx/{server,client}.toml` (you create) |
| Example configs | `/etc/certdx/{server,client}.toml.example` (minimal, shipped) |
| Full reference configs | `/etc/certdx/{server,client}.toml.full.example` (every option, shipped) |
| mTLS bundles (`mtls/`) | `/etc/certdx/mtls/` (created by `certdx_tools`) |
| State (`private/`, `cache.json`) | `/var/lib/certdx/` |
| Systemd units | `/usr/lib/systemd/system/certdx-{server,client}.service` |

The package does not enable or start any service: copy the example
config you need, edit it, then enable the unit:

```sh
sudo cp /etc/certdx/server.toml.example /etc/certdx/server.toml
sudoedit /etc/certdx/server.toml
sudo systemctl enable --now certdx-server
```

Services run as root. The `*-fhs.service` units pass
`--conf /etc/certdx/{server,client}.toml`; `--conf` is always required
and has no implicit default. State (`private/`, `cache.json`)
is created under `/var/lib/certdx/` on demand via systemd's
`StateDirectory=certdx`, while mTLS material generated by `certdx_tools`
lives under `/etc/certdx/mtls/`.

Uninstall (`apt remove`, `apt purge`, `rpm -e`, `dnf remove`) stops
the services and removes the shipped files. Your hand-written configs and
mTLS material under `/etc/certdx/` and runtime state under `/var/lib/certdx/`
(ACME account keys, cert cache) are preserved — they may contain
irreplaceable secrets and must be removed manually if you want a
clean wipe.

### Overriding config/state location

In either mode you can collapse both the config (`mtls/`) and state
(`private/`, `cache.json`) roots onto one directory with `--data-dir <path>`
(or `CERTDX_DATA_DIR=<path>`). This is what containers and tests use to
isolate state per instance. It does not affect where the config file is
read from — that is controlled by `--conf`.

### Container image

The published `ghcr.io/paraparty/certdx:<release-tag>` image (or locally
built `paraparty/certdx:<version>`) ships all three binaries and no
entrypoint, so each container names the binary it runs. See
[docker.md](docker.md).

## 5. Client-side install

### Standalone client

Use the same release archive on the client host — unpack it and move the
directory to `/opt/certdx` exactly as for the server. Edit
`config/client_config.toml`, then enable the client unit:

```sh
sudo cp /opt/certdx/systemd-service/certdx-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now certdx-client
```

The client runs the update actions configured for each certificate. The
`file` action writes `<savePath>/<name>.pem` and `.key`, then runs its
`reloadCommand`. Typical reload commands:

- nginx: `systemctl reload nginx`
- haproxy: `systemctl reload haproxy`
- custom: `bash /opt/acme/reload.sh`

### Caddy

Build a Caddy binary that includes the certdx plugin:

```sh
xcaddy build --with pkg.para.party/certdx/exec/caddytls
```

Configure it via the `certdx { ... }` global option and use
`tls { get_certificate certdx <id> }` per site. See [caddytls.md](caddytls.md).

### Envoy via SDS

The certdx server's gRPC SDS endpoint is a normal Envoy SDS service. Envoy
talks to it directly — no certdx client is needed.

> **Envoy version requirement for P-384 (default since v0.11.0):**
> Envoy supports ECDSA P-384 downstream server certificates starting in
> **Envoy 1.33.0** for standard TLS, and **Envoy 1.40.0** for QUIC / HTTP/3.
> Upgrade older Envoy instances before switching to P-384, or point them at
> a server configured with `ACME.keyType = "p256"` (and mTLS bundles created
> with `--key-type p256`). See
> [breaking-changes-v0.11.0.md](breaking-changes-v0.11.0.md).

1. **Create an Envoy client certificate** with `certdx_tools make-client
   --name envoy-frontend`. The resulting `mtls/envoy-frontend.pem` bundle
   contains the entity cert, entity key and CA cert. Split the three PEM
   blocks into the appropriate Envoy config fields (see step 3).

2. **Tell the server which secrets Envoy will request** via Envoy's node
   metadata. Each top-level key under `domains` is a secret name; its value
   is the list of SANs to issue. The certdx server uses this metadata to
   know which domains to serve when Envoy requests a given secret name.

   ```yaml
   node:
     id: envoy-frontend
     cluster: envoy-frontend
     metadata:
       domains:
         wildcard_example: ["*.example.com", "example.com"]
         api_example:      ["api.example.com"]
   ```

   The domains must be covered by the server's `ACME.allowedDomains`.

3. **Define an SDS cluster** that points at the certdx gRPC endpoint and uses
   the client certificate for mTLS. Use `LOGICAL_DNS`, force HTTP/2, and
   pin TLS to 1.3.

   The entity bundle contains three PEM blocks; split them into the Envoy
   fields as follows:

   - First `CERTIFICATE` block → `certificate_chain`
   - `PRIVATE KEY` block (PKCS#8) → `private_key`
   - Second `CERTIFICATE` block (the CA cert) → `trusted_ca`

   ```yaml
   static_resources:
     clusters:
     - name: certdx_sds
       type: LOGICAL_DNS
       connect_timeout: 1s
       typed_extension_protocol_options:
         envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
           "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
           explicit_http_config:
             http2_protocol_options:
               initial_stream_window_size:     65536    # 64 KiB
               initial_connection_window_size: 1048576  # 1 MiB
               allow_connect: false
               connection_keepalive:
                 interval: 30s
                 timeout:  20s
       load_assignment:
         cluster_name: certdx_sds
         endpoints:
         - lb_endpoints:
           - endpoint:
               address:
                 socket_address:
                   address: sds.example.com
                   port_value: 10002
       transport_socket:
         name: envoy.transport_sockets.tls
         typed_config:
           "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
           common_tls_context:
             tls_params:
               tls_minimum_protocol_version: TLSv1_3
               tls_maximum_protocol_version: TLSv1_3
             tls_certificates:
             - certificate_chain:
                 inline_string: |
                   -----BEGIN CERTIFICATE-----
                  <first CERTIFICATE block from envoy-frontend.pem>
                  -----END CERTIFICATE-----
              private_key:
                inline_string: |
                  -----BEGIN PRIVATE KEY-----
                  <PRIVATE KEY block from envoy-frontend.pem>
                  -----END PRIVATE KEY-----
            validation_context:
              trusted_ca:
                inline_string: |
                  -----BEGIN CERTIFICATE-----
                  <second CERTIFICATE block from envoy-frontend.pem (the CA)>
                   -----END CERTIFICATE-----
   ```

   The client certificate, private key and CA are inlined here so the SDS
   cluster can come up before any filesystem secrets are loaded.

4. **Reference an SDS secret on a listener.** The `name` field must match a
   key under `node.metadata.domains`:

   ```yaml
   transport_socket:
     name: envoy.transport_sockets.tls
     typed_config:
       "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
       common_tls_context:
         tls_certificate_sds_secret_configs:
         - name: wildcard_example
           sds_config:
             initial_fetch_timeout: 120s
             resource_api_version: V3
             api_config_source:
               api_type: GRPC
               transport_api_version: V3
               grpc_services:
               - envoy_grpc:
                   cluster_name: certdx_sds
   ```

   On startup Envoy opens a streaming SDS request to the certdx server,
   which responds with the matching certificate and pushes a new version
   on every renewal — Envoy hot-swaps the certificate without a restart.

### Kubernetes

Give the client a `kubernetes` update action to refresh existing
`kubernetes.io/tls` secrets in place. It finds every TLS secret annotated
with `party.para.certdx/domains` whose domains the certificate covers and
patches the secret — it never creates new secrets and never edits
anything else.

Mark each secret you want managed:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: wildcard-example
  namespace: edge
  annotations:
    party.para.certdx/domains: "*.example.com,example.com"
type: kubernetes.io/tls
data:
  tls.crt: ""   # placeholder; the client will fill these in
  tls.key: ""
```

Then point a certificate at the cluster:

```toml
[[Profile.Kubernetes]]
name = "in-cluster"
kubeConfig = ""

[[Certificate]]
name = "example"
domains = ["*.example.com", "example.com"]

[[Certificate.UpdateAction]]
type = "kubernetes"
profile = "in-cluster"
```

Secrets whose annotation domains fall outside the certificate's `domains`
are skipped. On each renewal the client lists TLS secrets cluster-wide
(`Secrets("")`, without using a watch), so `list` must be granted at cluster
scope (a single-namespace `Role` alone will fail with 403 on `list`), while
`get` and `update` are only needed in the namespaces containing target
secrets. When bound with a `ClusterRoleBinding` (such as
`config/kubernetes/clusterrolebinding-client.yaml`), the example
`ClusterRole` below grants all three permissions cluster-wide:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: certdx-client
rules:
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["list", "get", "update"]
```

> **Multi-tenant warning:** Granting cluster-wide `list` on `secrets` allows
> reading the contents of every Secret in the cluster. The API server
> applies the client's `type=kubernetes.io/tls` field selector to this list
> request, but it is not an RBAC boundary: a caller with cluster-wide `list`
> permission can omit it. In addition, because matching runs across all
> namespaces on each update, any user who can create or annotate a
> `kubernetes.io/tls` secret in any namespace can cause certdx to write the
> matching private key (for certificates configured with the `kubernetes`
> action) into that secret; anyone with permission to read or mount that
> secret can then obtain the key. Avoid distributing wildcard certificates
> via the `kubernetes` action in multi-tenant clusters.

Run the client as a Deployment; secrets are re-listed on every renewal, so
ones created later are picked up without a restart. A CronJob also works in
HTTP mode with [`--quit`](client.md#certificateupdateaction), given a schedule
short enough for the renewal window. In-cluster it uses the
pod's service account automatically; outside the cluster set
`kubeConfig` on the profile. Ready-to-adapt manifests live in
`config/kubernetes/`.

### Tencent Cloud certificate replacement

For Tencent Cloud resources (CLB, CDN, WAF, TEO, …) that hold an uploaded
certificate, give the certificate a `tencentCloud` update action. On each
renewal the client re-binds the resources to the new certificate. See
[client.md](client.md).

## 6. Operations

- **Logs:** pass `-l /path/to/log` to redirect, `-d` to enable debug.
- **Test mode:** `certdx_client -t` skips TLS verification on the server URL,
  useful while bringing up `secure = true` for the first time.
- **Cache:** inspect with `certdx_tools show-certs` (reads `cache.json` from
  the resolved state root, or pass `--data-dir` / `CERTDX_DATA_DIR`).
- **Renewal cadence:** the server checks every `ACME.renewTimeLeft / 4` and
  renews when remaining lifetime drops below `renewTimeLeft`.
- **Releases:** prebuilt archives are published for `linux/{amd64,arm,arm64}`,
  `darwin/arm64` and `windows/amd64`, plus a `caddy_certdx_*` bundle
  containing a Caddy binary with the plugin baked in.

## 7. Security notes

- The bearer token grants the holder any certificate the server can issue for
  `allowedDomains`. Treat it like a secret; rotate by changing the token on
  both sides.
- Prefer mTLS for cross-host deployments.
- All PEM bundles are written with `0600` (they contain private keys). Make
  sure `savePath` and the `mtls/` directory are not world-readable.
- Set `HttpServer.secure = true` whenever the server is reachable outside a
  trusted network. Use a dedicated, non-wildcard hostname in
  `HttpServer.names` to reduce accidental key reuse, and keep control-plane
  names outside workload wildcard zones (isolated by trust domain). Note
  that removing a wildcard SAN from `HttpServer.names` is hygiene, not
  access control: the HTTPS server still shares `ACME.allowedDomains` and
  the certificate cache with client distribution.
