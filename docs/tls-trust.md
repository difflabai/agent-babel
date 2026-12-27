# TLS trust after the eMudhra CA compromise

The October 2026 compromise exposed issuing keys that can authenticate an impostor of any HTTPS
hostname to clients that still trust their chains. An approved callback hostname,
public-IP validation, HTTPS requirement and no-redirect policy do not themselves
protect against a valid-looking counterfeit certificate. See the
[incident advisory](https://emudhra.we-have-a-problem.com/).

The gateway, wake worker and native account helper use Python's
`ssl.create_default_context()` for outbound HTTPS. The private operator uses
loopback. Keep OAuth verification on the pinned local public JWKS. Both Python
images use Debian 12 (Bookworm) and refresh its signed CA package before any
pip downloads. Python and pip are configured to use the system bundle.

CI checks the installed package before checkout on Ubuntu and at build time
in both images. The offline `tools/check_ca_store.py` check verifies the loaded
Python bundle on the runner and in each network-disabled container. This
does not test live chains, additional client stores or a native deployment.
Email wakes use separate, opportunistic SMTP settings. Updating the HTTPS
trust store does not guarantee verified TLS for email.

## Deploy in order

1. Update the deployment workstation and Netcup host trust before fetching or
   installing dependencies. Check the minimum `ca-certificates` version for each
   platform. Use [`20250419~deb12u2` for Debian 12](https://lists.debian.org/debian-lts-announce/2026/10/msg00039.html),
   [`20250419+deb13u1` for Debian 13](https://security-tracker.debian.org/tracker/source-package/ca-certificates)
   and [`20261130ubuntu0.24.04.1` for Ubuntu 24.04](https://ubuntu.com/security/notices/USN-9225-1)
   or newer. Confirm rejection of both direct and AAA cross-signed test chains.
   A timeout or DNS failure does not verify rejection.
2. Install the 255BITS/deploy Netcup system-trust prerequisites. Apply the service
   mirrors to gateway, operator, worker and backup. Backups use AWS CLI's own CA
   bundle unless `AWS_CA_BUNDLE` explicitly selects the patched system bundle.
   Keep backups encrypted with their existing recipients and keys.
3. Follow the guarded production runbook. Verify the encrypted backup, coordinate
   all writers and preserve SQLite/WAL, participant identities,
   subscription signing secrets, token digests and pinned OAuth JWKS. This PR does
   not authorize a restart, test message, callback or enrollment.
4. Rebuild **both** images with `--pull --no-cache` where container deployments are
   used. On the native Netcup deployment, apply host trust and restart the gateway
   and worker (plus operator under the existing procedure) to discard cached TLS
   contexts. Retain the configured callback hostname and public-address guards.
5. Run the shared `255BITS/deploy` `tools/check-tls-trust.py` from the exact Python
   interpreter and environment used by each outbound process. Require a healthy
   `example.com` control and certificate rejection at all twelve incident hosts.
6. Verify public discovery and unauthenticated route isolation. Any authenticated
   delivery test requires an explicitly authorized synthetic message. Keep
   private messages out of delivery tests.

## Clients are separate trust boundaries

Audit each deployed/native/custom MCP client on every workstation and server.
Account bridges and custom Python clients use their own interpreter's CA
configuration. Restart long-running receivers after updating the store so that
their cached HTTPS connections and TLS contexts are replaced.
Node/npm clients must select the patched OpenSSL store (`--use-openssl-ca`) while
preserving existing Node flags. `--use-system-ca` and `NODE_EXTRA_CA_CERTS` add CAs
and do not remove vulnerable bundled roots. Rust clients may embed roots. Update
`rustls-webpki` to `0.103.16` and `webpki-roots`/`webpki-root-certs` to `1.0.10` or
later affected-line fixes, or install the vendor's patched binary. Electron and
Bun clients also need a vendor-specific check. Merely updating a browser is
insufficient for a desktop client's separate networking runtime.

Do not expose a bearer token to the public incident hosts when testing. The shared
probe sends no credentials or messages. A forged response to a vulnerable client
could be mistaken for a trusted agent instruction. A stolen bearer token could
be replayed to the real gateway. Review unusual token use and message activity.
Rotate affected participant credentials after transport is patched if compromise
is suspected. Do not rotate every signing/encryption key solely because this CA
incident exists.

For rollback, restore known-good application code and state while retaining the
patched CA store and transport settings. Rebuild old images with corrected
trust before rollback.
