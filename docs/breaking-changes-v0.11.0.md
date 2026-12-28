# Breaking changes in v0.11.0

v0.11.0 switches CertDX from ECDSA P-256 to ECDSA P-384 for both
certificate families, in response to Google's P-256 deprecation:

| Material | Before v0.11.0 | v0.11.0 and later |
| --- | --- | --- |
| mTLS CA certificate and key | ECDSA P-256, ECDSA-SHA256 | ECDSA P-384, ECDSA-SHA384 |
| mTLS server/client certificate and key | ECDSA P-256 | ECDSA P-384, ECDSA-SHA384 |
| Public certificate issued by ACME | ECDSA P-256 | ECDSA P-384 |

There are no configuration changes. P-256 bundles and cached certificates
remain readable and valid after upgrading, but CertDX does not convert them
in place. They keep using P-256 until they are reissued or rotated as
described below.

## mTLS certificates

`certdx_tools make-ca`, `make-server`, and `make-client` now generate
ECDSA P-384 keys. The CA is self-signed and entity certificates are signed
with ECDSA-SHA384.

Existing mTLS bundles keep working until replaced, but newly generated
material uses P-384 only. Because `make-ca` creates a new CA and each
entity bundle trusts the CA bundled with it, all peers must switch to the
new CA together. A server using the new CA rejects client certificates from
the old CA, and old clients reject server certificates from the new CA.
Plan a coordinated cutover.

The `make-*` commands refuse to overwrite existing bundles, so move the old
directory aside before regenerating:

1. Stop `certdx_server`, every `certdx_client`, and any Caddy or Envoy
   instance using the old bundles.
2. Move the existing `mtls/` directory to a private backup location:

   ```sh
   sudo mv /etc/certdx/mtls /etc/certdx/mtls.p256.bak
   sudo chmod 700 /etc/certdx/mtls.p256.bak
   ```

   Use `/opt/certdx/mtls` for a tarball install, or the `mtls/` path under
   your `--data-dir` / `CERTDX_DATA_DIR`.

3. Recreate the CA and every server/client bundle with the same names,
   SANs, and options you used previously:

   ```sh
   sudo certdx_tools make-ca
   sudo certdx_tools make-server \
     -n certdx-server -d certdxserver.example.com,sds.example.com
   sudo certdx_tools make-client --name caddy-edge -d edge.example.com
   sudo certdx_tools make-client --name envoy-frontend
   ```

   Preserve any custom `-o`, `-c`, or `--valid-for` values. If you used
   `--data-dir`, pass the same flag to every command. In a container image,
   pass `--data-dir /data` or keep `CERTDX_DATA_DIR=/data` in the
   environment.

4. Distribute each new `<name>.pem` bundle to its consumer. Keep `ca.pem`
   only on the server host because it contains the CA private key. If an
   Envoy configuration embeds the PEM blocks inline, update both the
   `certificate_chain` and `trusted_ca` blocks.
5. Start the server, clients, and external consumers together.
6. Verify that every CA and entity certificate uses P-384:

   ```sh
   openssl x509 -in /etc/certdx/mtls/ca.pem -noout -text \
     | grep -E 'Signature Algorithm|Public Key Algorithm|ASN1 OID'
   openssl x509 -in /etc/certdx/mtls/server.pem -noout -text \
     | grep -E 'Signature Algorithm|Public Key Algorithm|ASN1 OID'
   ```

   Each certificate should report `Signature Algorithm: ecdsa-with-SHA384`,
   `Public Key Algorithm: id-ecPublicKey`, and `ASN1 OID: secp384r1`.
7. After the new chain is verified, securely remove the P-256 backup,
   which contains private keys:

   ```sh
   sudo rm -rf /etc/certdx/mtls.p256.bak
   ```

To roll back, stop all peers, restore the old `mtls/` directory on every
host, and redeploy the previous CertDX versions.

## Public ACME certificates

`certdx_server` now orders certificates with ECDSA P-384 keys (`secp384r1`).
Existing certificates in `cache.json` continue to be served until their
normal renewal window.

ACME account keys under `private/` are unchanged. Do not delete `private/`
when reissuing public certificates; deleting it would require re-registering
the ACME account.

### Reissue on normal renewal

No action is required. Each cached domain set is replaced with a P-384
certificate the next time it is renewed. Downstream `certdx_client`,
Caddy, and Envoy consumers receive the replacement through their normal
update path.

### Force immediate reissue

To replace cached certificates before their renewal window:

1. Stop `certdx_server`.
2. Back up `cache.json` with mode `0600` (it contains certificate private
   keys).
3. Remove `cache.json`, or remove only the domain entries to reissue from
   its JSON object.
4. Start `certdx_server`. The server reissues a removed domain set the next
   time it is requested; with `HttpServer.secure = true`, its own HTTPS
   certificate is requested on startup.

The cache location depends on install mode:

| Install mode | `cache.json` path |
| --- | --- |
| FHS (`.deb` / `.rpm`) | `/var/lib/certdx/cache.json` |
| Tarball / Local | `<binary-dir>/cache.json`, usually `/opt/certdx/cache.json` |
| `--data-dir` or `CERTDX_DATA_DIR` | `<data-dir>/cache.json` |

For example, on an FHS install:

```sh
sudo systemctl stop certdx-server
sudo cp /var/lib/certdx/cache.json /var/lib/certdx/cache.json.p256.bak
sudo chmod 600 /var/lib/certdx/cache.json.p256.bak
sudo rm /var/lib/certdx/cache.json
sudo systemctl start certdx-server
```

Reissuing every certificate at once places one new order per cached domain
set and may hit the ACME CA's rate limits. Let the cache renew naturally
when possible, or remove entries gradually.

After a client refreshes, verify that the leaf certificate has a P-384
public key:

```sh
openssl x509 -in /path/to/fullchain.pem -noout -text \
  | grep -E 'Public Key Algorithm|ASN1 OID'
```

The output should include `Public Key Algorithm: id-ecPublicKey` and
`ASN1 OID: secp384r1`.

## Compatibility notes

- P-384 (`secp384r1`) certificates are supported by TLS 1.2 and TLS 1.3.
  CertDX mTLS endpoints already require TLS 1.3.
- No TOML configuration keys changed.
- CertDX can still parse and serve existing P-256 material, so upgrades do
  not break active connections before material is replaced.
