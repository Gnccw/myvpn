from __future__ import annotations

import os
import ssl
from datetime import datetime, timezone

from cryptography import x509

from panel import certgen
from panel import settings as cfg


def _patch_paths(monkeypatch, tmp_path):
    monkeypatch.setattr(cfg, "CERT_DIR", tmp_path / "certs")
    monkeypatch.setattr(cfg, "CERT_PATH", tmp_path / "certs" / "panel.crt")
    monkeypatch.setattr(cfg, "KEY_PATH", tmp_path / "certs" / "panel.key")


def _san_ips(cert: x509.Certificate) -> set[str]:
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    return {str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)}


def test_ensure_cert_generates_and_reuses(monkeypatch, tmp_path):
    _patch_paths(monkeypatch, tmp_path)
    cert_path, key_path, status = certgen.ensure_cert()
    assert status == "generated"
    assert cert_path.is_file() and key_path.is_file()
    if os.name == "posix":
        assert key_path.stat().st_mode & 0o777 == 0o600
        assert cert_path.stat().st_mode & 0o777 == 0o644

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    assert {"127.0.0.1", "::1"} <= _san_ips(cert)
    assert cert.not_valid_after_utc > datetime.now(timezone.utc)

    assert certgen.ensure_cert()[2] == "kept"
    assert certgen.ensure_cert(force=True)[2] == "generated"


def test_ensure_cert_regenerates_when_ip_not_covered(monkeypatch, tmp_path):
    _patch_paths(monkeypatch, tmp_path)
    certgen.ensure_cert()
    assert certgen.ensure_cert(extra_addresses=["203.0.113.7"])[2] == "generated"
    cert = x509.load_pem_x509_certificate(cfg.CERT_PATH.read_bytes())
    assert "203.0.113.7" in _san_ips(cert)
    # The extra address is part of the set only when provided.
    assert certgen.ensure_cert()[2] == "kept"


def test_reload_tls_updates_live_context(monkeypatch, tmp_path):
    _patch_paths(monkeypatch, tmp_path)
    cert_path, key_path, _ = certgen.ensure_cert()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    monkeypatch.setattr(certgen, "_tls_context", None)
    certgen.set_tls_context(context)
    assert certgen.reload_tls() is True
