from __future__ import annotations

import ipaddress
import os
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import detect
from . import settings as cfg

RENEW_BEFORE = timedelta(days=30)
LOOPBACK = ("127.0.0.1", "::1")

_tls_context: ssl.SSLContext | None = None


def set_tls_context(context: ssl.SSLContext) -> None:
    global _tls_context
    _tls_context = context


def reload_tls() -> bool:
    """Reload cert/key into the live server context; False if not managed here."""
    if _tls_context is None:
        return False
    _tls_context.load_cert_chain(str(cfg.CERT_PATH), str(cfg.KEY_PATH))
    return True


def panel_addresses(extra_addresses: Iterable[str] = ()) -> list[str]:
    addresses = set(LOOPBACK)
    for candidate in detect.list_local_candidates():
        addresses.add(candidate.address)
    addresses.update(extra_addresses)
    return sorted(
        addresses,
        key=lambda a: (ipaddress.ip_address(a).version, int(ipaddress.ip_address(a))),
    )


def _san_ips(cert: x509.Certificate) -> set[str] | None:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return None
    return {str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)}


def _needs_regen(addresses: list[str]) -> bool:
    if not cfg.CERT_PATH.is_file() or not cfg.KEY_PATH.is_file():
        return True
    try:
        cert = x509.load_pem_x509_certificate(cfg.CERT_PATH.read_bytes())
    except ValueError:
        return True
    if cert.not_valid_after_utc - datetime.now(timezone.utc) < RENEW_BEFORE:
        return True
    covered = _san_ips(cert)
    if covered is None or not set(addresses) <= covered:
        return True
    return False


def _chown_vpnd(path: Path) -> None:
    geteuid = getattr(os, "geteuid", None)
    if not geteuid or geteuid() != 0:
        return
    try:
        import pwd

        entry = pwd.getpwnam("vpnd")
    except (ImportError, KeyError):
        return
    try:
        os.chown(path, entry.pw_uid, entry.pw_gid)
    except OSError:
        pass


def _write_atomic(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    _chown_vpnd(tmp)
    os.replace(tmp, path)
    _chown_vpnd(path)


def generate(addresses: list[str]) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vpnd-panel")])
    now = datetime.now(timezone.utc)
    sans: list[x509.GeneralName] = [x509.DNSName("localhost")]
    sans.extend(x509.IPAddress(ipaddress.ip_address(a)) for a in addresses)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=cfg.CERT_DAYS))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _write_atomic(cfg.KEY_PATH, key_pem, 0o600)
    _write_atomic(cfg.CERT_PATH, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return cert


def ensure_cert(
    force: bool = False, *, extra_addresses: Iterable[str] = ()
) -> tuple[Path, Path, str]:
    """Ensure the panel certificate exists and covers current addresses.

    Returns (cert_path, key_path, status) where status is "kept" or "generated".
    """
    cfg.CERT_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.CERT_DIR, 0o700)
    _chown_vpnd(cfg.CERT_DIR)
    addresses = panel_addresses(extra_addresses)
    if not force and not _needs_regen(addresses):
        return cfg.CERT_PATH, cfg.KEY_PATH, "kept"
    generate(addresses)
    return cfg.CERT_PATH, cfg.KEY_PATH, "generated"
