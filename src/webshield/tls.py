"""TLS probing: certificate details and legacy protocol support.

The probe opens a few plain TLS handshakes (no HTTP request is sent). It is
wrapped behind :data:`TLSProbe` so tests can replace it with a fake.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import warnings
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

import certifi
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID


class TLSConnectError(Exception):
    """Raised when no TLS connection could be established at all."""


@dataclass(frozen=True)
class CertInfo:
    subject: str
    issuer: str
    common_name: str
    issuer_name: str
    not_before: datetime
    not_after: datetime
    san: tuple[str, ...]
    self_signed: bool

    def days_left(self, now: datetime | None = None) -> int:
        now = now or datetime.now(timezone.utc)
        return (self.not_after - now).days

    def is_expired(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now > self.not_after

    def not_yet_valid(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now < self.not_before


@dataclass(frozen=True)
class TLSInfo:
    host: str
    port: int
    protocol: str | None
    cipher: str | None
    cert: CertInfo | None
    verified: bool
    verify_error: str | None = None
    #: Mapping like ``{"TLSv1.0": True, "TLSv1.1": False}``.
    #: ``None`` means the local OpenSSL build could not test that version.
    legacy_protocols: dict[str, bool | None] = field(default_factory=dict)


TLSProbe = Callable[[str, int, float], Awaitable[TLSInfo]]


def hostname_matches(host: str, names: tuple[str, ...] | list[str]) -> bool:
    """RFC 6125 style matching with single left-most label wildcards."""
    host = host.lower().rstrip(".")
    for name in names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # ".example.com"
            if host.endswith(suffix) and "." not in host[: -len(suffix)] and host[: -len(suffix)]:
                return True
    return False


def parse_certificate(der: bytes) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)

    def _cn(name: x509.Name) -> str:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not attrs:
            attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return str(attrs[0].value) if attrs else name.rfc4514_string()

    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = tuple(ext.value.get_values_for_type(x509.DNSName))  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        san = ()

    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        common_name=_cn(cert.subject),
        issuer_name=_cn(cert.issuer),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        san=san,
        self_signed=cert.issuer == cert.subject,
    )


def _handshake(
    host: str, port: int, timeout: float, ctx: ssl.SSLContext
) -> tuple[bytes, str | None, str | None]:
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        ctx.wrap_socket(sock, server_hostname=host) as tls,
    ):
        der = tls.getpeercert(binary_form=True) or b""
        cipher = tls.cipher()
        return der, tls.version(), cipher[0] if cipher else None


def _verified_context() -> ssl.SSLContext:
    # Use Mozilla's CA bundle (as httpx does) rather than the OS store: Windows
    # fetches missing roots lazily, which Python's ssl module cannot trigger.
    return ssl.create_default_context(cafile=certifi.where())


def _unverified_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _supports_version(host: str, port: int, timeout: float, version: ssl.TLSVersion) -> bool | None:
    ctx = _unverified_context()
    try:
        with warnings.catch_warnings():
            # Using deprecated versions is the whole point of this probe.
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        _handshake(host, port, timeout, ctx)
        return True
    except ssl.SSLError as exc:
        if "NO_PROTOCOLS_AVAILABLE" in str(exc).upper():
            return None  # local OpenSSL refuses to even try
        return False
    except TimeoutError:
        return None
    except OSError:
        return False


def probe_tls_sync(host: str, port: int = 443, timeout: float = 10.0) -> TLSInfo:
    """Blocking implementation of the TLS probe."""
    verify_error: str | None = None
    verified = False
    try:
        der, proto, cipher = _handshake(host, port, timeout, _verified_context())
        verified = True
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
        try:
            der, proto, cipher = _handshake(host, port, timeout, _unverified_context())
        except (OSError, ssl.SSLError) as inner:
            raise TLSConnectError(str(inner)) from inner
    except (OSError, ssl.SSLError) as exc:
        raise TLSConnectError(str(exc)) from exc

    cert = parse_certificate(der) if der else None
    legacy = {
        "TLSv1.0": _supports_version(host, port, timeout, ssl.TLSVersion.TLSv1),
        "TLSv1.1": _supports_version(host, port, timeout, ssl.TLSVersion.TLSv1_1),
    }
    return TLSInfo(
        host=host,
        port=port,
        protocol=proto,
        cipher=cipher,
        cert=cert,
        verified=verified,
        verify_error=verify_error,
        legacy_protocols=legacy,
    )


async def probe_tls(host: str, port: int, timeout: float) -> TLSInfo:
    """Default async TLS probe (runs the blocking probe in a worker thread)."""
    return await asyncio.to_thread(probe_tls_sync, host, port, timeout)
