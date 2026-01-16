from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def ensure_self_signed_cert(
    cert_path: str | None,
    key_path: str | None,
    *,
    host: str,
    out_dir: str = "certs",
) -> tuple[str, str]:
    """Return (cert_pem_path, key_pem_path). Generate if missing."""

    if cert_path and key_path:
        return cert_path, key_path

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cert_file = out / "server.pem"
    key_file = out / "server.key"

    if cert_file.exists() and key_file.exists():
        return str(cert_file), str(key_file)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "XX"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "quic-tool"),
            x509.NameAttribute(NameOID.COMMON_NAME, host or "localhost"),
        ]
    )

    now = dt.datetime.utcnow()
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName(host or "localhost"),
            x509.DNSName("localhost"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    key_file.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    return str(cert_file), str(key_file)
