"""TLS helpers. The probe test talks to an in-process TLS server on 127.0.0.1
(loopback only - no external network)."""

from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from webshield.tls import (
    TLSConnectError,
    hostname_matches,
    parse_certificate,
    probe_tls,
    probe_tls_sync,
)


def _self_signed(cn: str = "localhost", days: int = 30) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_key = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.DER), pem_key


@pytest.mark.parametrize(
    ("host", "names", "ok"),
    [
        ("example.com", ["example.com"], True),
        ("WWW.Example.com.", ["*.example.com"], True),
        ("a.b.example.com", ["*.example.com"], False),
        ("example.com", ["*.example.com"], False),
        ("evil.com", ["example.com", "*.example.com"], False),
    ],
)
def test_hostname_matches(host: str, names: list[str], ok: bool) -> None:
    assert hostname_matches(host, names) is ok


def test_parse_certificate() -> None:
    der, _ = _self_signed("unit.test", days=10)
    info = parse_certificate(der)
    assert info.common_name == "unit.test"
    assert info.self_signed
    assert info.san == ("unit.test",)
    assert 8 <= info.days_left() <= 10
    assert not info.is_expired()
    assert not info.not_yet_valid()


@pytest.fixture
def tls_server(tmp_path: Path) -> Iterator[int]:
    der, pem_key = _self_signed("localhost")
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(ssl.DER_cert_to_PEM_cert(der).encode())
    key_file.write_bytes(pem_key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_file, key_file)

    sock = socket.create_server(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except (TimeoutError, OSError):
                continue
            try:
                conn.settimeout(2)
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield port
    stop.set()
    thread.join(2)
    sock.close()


def test_probe_self_signed_local_server(tls_server: int) -> None:
    info = probe_tls_sync("localhost", tls_server, timeout=3)
    assert not info.verified
    assert info.verify_error
    assert info.cert is not None
    assert info.cert.self_signed
    assert info.protocol in ("TLSv1.2", "TLSv1.3")
    assert info.legacy_protocols["TLSv1.0"] is not True
    assert info.legacy_protocols["TLSv1.1"] is not True


async def test_async_probe_connection_refused() -> None:
    sock = socket.create_server(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens here any more
    with pytest.raises(TLSConnectError):
        await probe_tls("127.0.0.1", port, 2)
