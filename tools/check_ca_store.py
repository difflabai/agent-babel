"""Offline check of the Python CA bundle in CI and the two Bookworm images."""
import os
import ssl


def check():
    bundle = "/etc/ssl/certs/ca-certificates.crt"
    paths = ssl.get_default_verify_paths()
    if (paths.cafile != bundle or paths.capath != "/etc/ssl/certs"
            or os.environ.get("PIP_CERT") != bundle):
        raise SystemExit("Python and pip must use the distro CA store")

    context = ssl.create_default_context()
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise SystemExit("Expected HTTPS certificate and hostname verification")
    # get_ca_certs enumerates the loaded file, not lazy directory lookups.
    names = {value for cert in context.get_ca_certs() for rdn in cert["subject"]
             for key, value in rdn if key == "commonName"}
    if not names:
        raise SystemExit("No root names in the default CA bundle")
    if names & {"emSign ECC Root CA - G3", "AAA Certificate Services"}:
        raise SystemExit("A distrusted eMudhra trust path remains in the CA bundle")


if __name__ == "__main__":
    check()
