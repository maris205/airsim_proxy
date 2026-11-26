"""Create local relay credentials for the first native Python deployment."""

from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import secrets
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def ensure_token(state_dir):
    path = state_dir / "deploy-token"
    if path.is_file():
        return path
    with tempfile.NamedTemporaryFile(dir=state_dir, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write((secrets.token_urlsafe(48) + "\n").encode("ascii"))
            output.close()
            try:
                os.link(temporary, path)
            except FileExistsError:
                pass
        finally:
            temporary.unlink(missing_ok=True)
    return path


def ensure_tls(state_dir, host):
    directory = state_dir / "tls"
    cert_path, key_path = directory / "server.crt", directory / "server.key"
    if cert_path.is_file() and key_path.is_file() and (directory / "relay-ca.pem").is_file():
        return cert_path, key_path
    if directory.exists():
        raise ValueError("relay TLS directory is incomplete: {}".format(directory))

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AirSim Relay CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AirSim Relay")])
    try:
        address = x509.IPAddress(ipaddress.IPv4Address(host))
    except ipaddress.AddressValueError:
        address = x509.DNSName(host)

    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                         critical=True)
          .sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
            .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([address]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))

    with tempfile.TemporaryDirectory(dir=state_dir) as temporary:
        draft = Path(temporary) / "tls"
        draft.mkdir(mode=0o700)
        (draft / "relay-ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        (draft / "server.crt").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        private_key = draft / "server.key"
        private_key.write_bytes(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        private_key.chmod(0o600)
        try:
            draft.rename(directory)
        except OSError:
            if not all((directory / name).is_file()
                       for name in ("server.crt", "server.key", "relay-ca.pem")):
                raise
    return cert_path, key_path