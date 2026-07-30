"""
TLS/SSL Certificate Checker
=============================

Connects to a host on a given port (default 443), retrieves the TLS
certificate chain, and reports on expiry, issuer, subject, and the
negotiated protocol/cipher -- flagging deprecated protocol versions.
"""

import ssl
import socket
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from sentinelscan.utils.logger import get_logger

logger = get_logger("core.ssl_checker")

DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


@dataclass
class TlsResult:
    host: str
    port: int
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    issuer: Optional[str] = None
    subject: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    is_expired: Optional[bool] = None
    protocol_is_deprecated: Optional[bool] = None
    error: Optional[str] = None


class TlsChecker:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def check(self, host: str, port: int = 443) -> TlsResult:
        logger.info(f"Checking TLS configuration for {host}:{port}")
        context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()[0] if ssock.cipher() else None

                    not_after = cert.get("notAfter")
                    not_before = cert.get("notBefore")
                    expiry_dt = (
                        datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        if not_after
                        else None
                    )
                    days_left = (expiry_dt - datetime.utcnow()).days if expiry_dt else None

                    issuer = self._flatten_name(cert.get("issuer"))
                    subject = self._flatten_name(cert.get("subject"))

                    return TlsResult(
                        host=host,
                        port=port,
                        protocol=protocol,
                        cipher=cipher,
                        issuer=issuer,
                        subject=subject,
                        not_before=not_before,
                        not_after=not_after,
                        days_until_expiry=days_left,
                        is_expired=(days_left is not None and days_left < 0),
                        protocol_is_deprecated=(protocol in DEPRECATED_PROTOCOLS),
                    )
        except (socket.timeout, ConnectionRefusedError) as exc:
            return TlsResult(host=host, port=port, error=f"Connection failed: {exc}")
        except ssl.SSLError as exc:
            return TlsResult(host=host, port=port, error=f"TLS error: {exc}")
        except Exception as exc:  # noqa: BLE001 — surface any cert-parsing edge case
            return TlsResult(host=host, port=port, error=str(exc))

    @staticmethod
    def _flatten_name(name_tuple) -> Optional[str]:
        if not name_tuple:
            return None
        parts = []
        for rdn in name_tuple:
            for key, value in rdn:
                parts.append(f"{key}={value}")
        return ", ".join(parts)
