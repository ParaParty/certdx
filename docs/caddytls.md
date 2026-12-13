# Caddy plugin

This plugin lets Caddy fetch certificates from a certdx server instead of
running ACME itself. It registers a Caddy app named `certdx` and a
[`get_certificate`](https://caddyserver.com/docs/caddyfile/directives/tls#get_certificate)
provider you can use per site.

## Building

The plugin is a Caddy module, not a standalone binary. Build a Caddy binary
that includes it with [`xcaddy`](https://github.com/caddyserver/xcaddy):

```sh
xcaddy build --with pkg.para.party/certdx/exec/caddytls
```

That pulls the published version of the plugin and the matching
`pkg.para.party/certdx` core from the module proxy.

Official release archives `caddy_certdx_<os>_<arch>` already ship a Caddy
binary built with this plugin.

### Building from a local checkout

If you are iterating on the plugin or on `pkg.para.party/certdx` itself,
point xcaddy at both the plugin source AND the parent module. The two
flags are needed together — without `--replace`, xcaddy resolves the
parent `pkg.para.party/certdx` import via the registry instead of your
checkout, and you'll silently build against the published version:

```sh
GOWORK=off xcaddy build \
  --with pkg.para.party/certdx/exec/caddytls=./exec/caddytls \
  --replace pkg.para.party/certdx=./
```

`GOWORK=off` is required because xcaddy creates its temp build dir
inside the repo (which sits in the `go.work` workspace). Without it,
Go enters workspace mode and bypasses the `--replace` flags, leading
to "cannot find module" failures or silent fallback to the registry
version. `release/build.py caddy --dev` sets this for you.

Add `--archive` to include `config/Caddyfile_full` and `LICENSE` in a
platform-specific `.tar.gz` or `.zip` release archive:

```sh
python3 release/build.py caddy linux amd64 --dev --archive
```

To verify the resulting binary actually picked up your local code,
inspect its embedded build metadata:

```sh
go version -m ./caddy | grep certdx
```

Both `pkg.para.party/certdx` and `pkg.para.party/certdx/exec/caddytls`
should show `=> /path/to/your/checkout (devel)` — the `=>` line is
the proof that `--replace` was honored. The recorded version may
still read `vX.Y.Z` (the latest registry tag), but the bound source
is from your checkout.

## Caddyfile syntax

The plugin is configured through the global `certdx { ... }` block, then
referenced per-site with `tls { get_certificate certdx <cert-id> }`. Use
`auto_https off` so Caddy does not try to obtain certificates itself.

### Global `certdx` block

```caddyfile
{
    auto_https off
    certdx {
        retry_count 5
        mode http               # http | grpc
        reconnect_interval 10m  # gRPC reconnect cadence
        # optional: omit for structural chain check only; accepts "system" and/or public-root PEM paths
        trusted_roots system /etc/certdx/trusted-roots.pem

        http {
            failover_on_domains_not_allowed false
            main_server { ... }
            standby_server { ... }   # optional
        }

        GRPC {
            main_server { ... }
            standby_server { ... }   # optional
        }

        certificate <cert-id> {
            domain1
            domain2
            ...
        }
    }
}
```

Top-level directives:

| Directive | Argument | Notes |
| --- | --- | --- |
| `retry_count` | int | Failed requests (HTTP) or connections (gRPC) to one server before switching to the next. |
| `mode` | `http` \| `grpc` | Transport to use. |
| `reconnect_interval` | duration | gRPC reconnect cadence (same semantics as the standalone client). |
| `trusted_roots` | string(s) | Optional root CA trust verification. Omit for structural chain check only (cannot prove chain completeness or trust); pass one or more values of `system` and/or PEM file paths containing public root certificates only (never private keys such as `mtls/ca.pem`; for example `trusted_roots system /etc/certdx/trusted-roots.pem`). Received and locally cached certificates must pass SAN/EKU/validity/chain verification before Caddy serves them. |
| `http` | block | HTTP transport options. |
| `GRPC` | block | gRPC transport options. |
| `certificate <id>` | block | Defines a certificate id and the SANs it should cover. Used by `get_certificate certdx <id>`. |

### `http` block

`failover_on_domains_not_allowed true` immediately tries the next server
when a server returns `Domains not allowed`, without retrying that server.
It defaults to `false`. If all configured servers refuse or fail, the client
waits an hour before starting over from the main server.

### `http { main_server | standby_server }` block

| Directive | Notes |
| --- | --- |
| `url` | Full URL including the server's `apiPath`. |
| `authMethod` | `token` (default) or `mtls`. |
| `token` | Bearer token for `authMethod token`. |
| `pem` | PEM bundle (client cert + key + CA cert) for `authMethod mtls`. |

### `GRPC { main_server | standby_server }` block

| Directive | Notes |
| --- | --- |
| `server` | `host:port` of the certdx gRPC SDS endpoint. |
| `pem` | PEM bundle (client cert + key + CA cert). |

### Per-site usage

```caddyfile
https://example.com {
    tls {
        get_certificate certdx my-cert
    }
}
```

`my-cert` must match a `certificate <id> { ... }` block in the global config.

## Full example

```caddyfile
{
    auto_https off
    certdx {
        retry_count 10
        mode grpc
        reconnect_interval 15m

        http {
            main_server {
                url https://certdxserver.example.com:19198/1145141919810
                authMethod token
                token KFCCrazyThursdayVMe50
            }
        }

        GRPC {
            main_server {
                server sds.example.com:9801
                pem  /opt/certdx/mtls/caddy.pem
            }
        }

        certificate wildcard-example {
            *.example.com
            example.com
        }
    }
}

https://app.example.com {
    tls {
        get_certificate certdx wildcard-example
    }
    reverse_proxy localhost:9090
}
```

## See also

- Caddy `get_certificate` directive: <https://caddyserver.com/docs/caddyfile/directives/tls#get_certificate>
- [server.md](server.md) for the matching server configuration.
- [tools.md](tools.md) for generating the mTLS material in gRPC mode.
