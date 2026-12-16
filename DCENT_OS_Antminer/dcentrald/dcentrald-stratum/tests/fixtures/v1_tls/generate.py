"""Generate public TEST-ONLY IPv6 TLS credentials (requires cryptography).

Never deploy this key. The CA private key is discarded. Certificates have a
fixed 2020-2040 validity interval so the regression does not depend on build day.
"""

from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def main():
    output = Path(__file__).resolve().parent
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DCENT V1 TLS TEST ONLY CA")])
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DCENT V1 TLS TEST ONLY")])

    def builder(subject, public_key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))  # noqa: UP017 -- Python 3.9
                .not_valid_after(datetime(2040, 1, 1, tzinfo=timezone.utc)))  # noqa: UP017 -- Python 3.9

    ca = (builder(ca_name, ca_key.public_key())
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    server = (builder(server_name, server_key.public_key())
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.SubjectAlternativeName([
                  x509.IPAddress(ip_address("::1")), x509.DNSName("pool.example.test")]), critical=False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .sign(ca_key, hashes.SHA256()))
    for name, certificate in [("ca.der", ca), ("server.der", server)]:
        (output / name).write_bytes(certificate.public_bytes(serialization.Encoding.DER))
    (output / "server-key.der").write_bytes(server_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    print("Generated TEST-ONLY IPv6/DNS certificates; CA private key discarded.")


if __name__ == "__main__":
    main()
