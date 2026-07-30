"""
Banner Grabber
==============

Connects to open TCP ports and captures whatever service banner is
volunteered (or sends a minimal protocol-appropriate probe for common
services like HTTP). Useful for identifying service names/versions
during the enumeration phase of a pentest.
"""

import socket
from dataclasses import dataclass
from typing import Optional

from sentinelscan.utils.logger import get_logger

logger = get_logger("core.banner_grabber")

HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: %b\r\nConnection: close\r\n\r\n"


@dataclass
class BannerResult:
    port: int
    banner: Optional[str]
    error: Optional[str] = None


class BannerGrabber:
    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout

    def grab(self, ip: str, port: int, hostname: Optional[str] = None) -> BannerResult:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((ip, port))

                # HTTP(S)-like ports need a probe; most others banner on connect.
                if port in (80, 8080, 8000, 8888):
                    host_bytes = (hostname or ip).encode()
                    sock.sendall(HTTP_PROBE % host_bytes)

                data = sock.recv(1024)
                banner = data.decode(errors="replace").strip()
                return BannerResult(port=port, banner=banner or None)
        except socket.timeout:
            return BannerResult(port=port, banner=None, error="timeout")
        except OSError as exc:
            return BannerResult(port=port, banner=None, error=str(exc))
