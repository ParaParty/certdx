# CertDX documentation

Start here:

- [Quickstart](quickstart.md) — get a server and a client running in a few
  minutes.
- [Setup guide](setup.md) — full deployment options: ACME providers, mTLS,
  gRPC SDS, Envoy, Caddy, Kubernetes.

Reference:

- [Server](server.md) — every option in `server_config.toml`.
- [Client](client.md) — every option in `client_config.toml`.
- [Caddy plugin](caddytls.md) — Caddyfile syntax.
- [Tools](tools.md) — `certdx_tools` subcommands.
- [Docker](docker.md) — the container image and how to run it.
- [Release process](release.md) — tagging, `release/build.py`, packages, and container publishing.

Upgrading:

- [Breaking changes in v0.11.0](breaking-changes-v0.11.0.md) — default
  ECDSA P-384 keys, server issuance/SDS limits, and client certificate
  verification.
- [Breaking changes since v0.7.0](breaking-changes-v0.8.0.md) — stricter
  config validation.
- [Breaking changes since v0.6.0](breaking-changes-v0.7.0.md) — update
  actions migration guide.
- [Breaking changes since v0.5.0](breaking-changes-v0.6.0.md) — PEM bundle
  migration guide.

External: [DeepWiki](https://deepwiki.com/ParaParty/certdx).
