# Release process

This document covers how CertDX releases are prepared, tagged, built, and
published.

## Module layout and lockstep tagging

CertDX is a six-module Go workspace (`go.work`):

- Root library module: `pkg.para.party/certdx`
- Binary modules: `exec/server`, `exec/client`, `exec/tools`
- Nested Caddy plugin module: `exec/caddytls`
- End-to-end test module: `test/e2e`

`exec/caddytls` is published for external `xcaddy` consumers as a nested Go
module (`pkg.para.party/certdx/exec/caddytls`). Every release **must** tag
both the root module and `exec/caddytls` in lockstep:

- Root tag: `vX.Y.Z`
- Nested Caddy plugin tag: `exec/caddytls/vX.Y.Z`

Pushing only `vX.Y.Z` leaves `xcaddy build --with pkg.para.party/certdx/exec/caddytls`
resolving the previous plugin release without any visible error.

## Pre-release checklist

1. **Verify docs and migration notes**
   - Ensure `CONTEXT.md`, `docs/`, `config/`, and deployment examples match
     the code being released.
   - If the release contains breaking changes, add
     `docs/breaking-changes-vX.Y.Z.md` and link it from `docs/README.md`.

2. **Run unit tests across all modules**

   `go test ./...` from the repository root does not cover nested modules.
   Run every module explicitly:

   ```sh
   for mod in . exec/server exec/client exec/tools exec/caddytls; do
     (cd "$mod" && go test -race -count=1 ./...) || exit 1
   done
   ```

3. **Run end-to-end tests**

   ```sh
   (cd test/e2e && go test -race -tags=e2e -count=1 ./...)
   ```

4. **Update internal module requirements**

   Before tagging `vX.Y.Z`, update the `pkg.para.party/certdx` version in all
   four `exec/*/go.mod` files (`exec/caddytls/go.mod`, `exec/client/go.mod`,
   `exec/server/go.mod`, `exec/tools/go.mod`) to `vX.Y.Z` (in particular so
   public `xcaddy` consumers of `exec/caddytls` resolve the matching root
   module version; the three standalone binary modules carry local `replace`
   directives and are not tagged as separate `go install` modules), stage
   the updated files, and commit:

   ```sh
   git add exec/caddytls/go.mod exec/client/go.mod exec/server/go.mod exec/tools/go.mod
   git commit -m "chore: update internal module requirements to vX.Y.Z"
   ```

## Tagging and publishing

1. Create both tags on the release commit and push them together with `main`:

   ```sh
   git tag vX.Y.Z
   git tag exec/caddytls/vX.Y.Z
   git push origin main vX.Y.Z exec/caddytls/vX.Y.Z
   ```

2. Create a GitHub Release for `vX.Y.Z`. Creating the release triggers
   `.github/workflows/release.yaml` (`on: release: types: [created]`), which:
   - Builds archives (`certdx_*`, `caddy_certdx_*`) for `linux/{amd64,arm,arm64}`,
     `darwin/arm64`, and `windows/amd64` via `release/build.py release`.
   - Builds `.deb` and `.rpm` packages for `linux/{amd64,arm,arm64}` using
     `nfpm` (`release/nfpm.yaml`).
   - Uploads all `.tar.gz`, `.zip`, `.deb`, and `.rpm` artifacts to the
     GitHub Release.
   - Builds and pushes the multi-arch container image
     `ghcr.io/paraparty/certdx:vX.Y.Z` (`linux/amd64`, `linux/arm64`,
     `linux/arm/v7`).

## Local build commands (`release/build.py`)

`release/build.py` drives both CI and local builds:

```sh
# Full release bundle (certdx + caddy + Linux deb/rpm packages)
python3 release/build.py release linux amd64

# Individual targets
python3 release/build.py certdx linux amd64 --archive
python3 release/build.py caddy linux amd64 --dev --archive
python3 release/build.py packages linux amd64
python3 release/build.py docker linux amd64
```

Key behaviors:

- **Version embedding**: binaries embed
  `git describe --tags --always --dirty --match 'v[0-9]*'` and UTC build
  timestamp. Always include `--match 'v[0-9]*'` so git does not pick up
  nested `exec/caddytls/v*` tags, and build from a clean checkout to avoid
  `-dirty`.
- **Caddy builds**: `release/build.py` sets `GOWORK=off` only for `--dev`
  builds, replacing both `pkg.para.party/certdx/exec/caddytls` and
  `pkg.para.party/certdx` with the local checkout (see [caddytls.md](caddytls.md)).
  Non-`--dev` release builds invoke `xcaddy build --with pkg.para.party/certdx/exec/caddytls`
  without pinning a specific version, so verify the embedded plugin and root
  module versions (`go version -m ./caddy | grep certdx`) before publishing.
- **Packages**: `nfpm` renders `release/nfpm.yaml` with FHS systemd units
  (`/usr/lib/systemd/system/certdx-{server,client}.service`), binaries under
  `/usr/bin/`, and example configs under `/etc/certdx/`.
- **Docker**: cross-compiles static Linux binaries on the host and packages
  them into `paraparty/certdx:<version>` (local) or
  `ghcr.io/paraparty/certdx:<release-tag>` (CI). See [docker.md](docker.md).
