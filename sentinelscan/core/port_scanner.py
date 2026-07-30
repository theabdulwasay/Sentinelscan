"""
TCP Connect Port Scanner
=========================

A threaded TCP "connect scan" (the socket-level equivalent of `nmap -sT`).
Unlike a SYN scan this does not require raw sockets / root privileges,
making it portable across operating systems.

Includes basic rate limiting so the scanner doesn't flood a target with
simultaneous connection attempts.
"""

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from sentinelscan.utils.logger import get_logger

logger = get_logger("core.port_scanner")

COMMON_SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
    993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-proxy", 8443: "https-alt", 27017: "mongodb",
}


@dataclass
class PortResult:
    port: int
    state: str  # "open", "closed", "filtered"
    service: Optional[str] = None
    latency_ms: Optional[float] = None


@dataclass
class ScanResult:
    target: str
    resolved_ip: str
    open_ports: List[PortResult] = field(default_factory=list)
    scanned_ports: int = 0
    duration_seconds: float = 0.0


class PortScanner:
    def __init__(
        self,
        timeout: float = 1.0,
        max_workers: int = 100,
        rate_limit_per_sec: Optional[int] = None,
    ):
        """
        :param timeout: socket connect timeout in seconds
        :param max_workers: max concurrent connection attempts
        :param rate_limit_per_sec: optional cap on connection attempts/sec,
            useful for scanning targets that rate-limit or alert on bursts
        """
        self.timeout = timeout
        self.max_workers = max_workers
        self.rate_limit_per_sec = rate_limit_per_sec
        self._min_interval = (
            1.0 / rate_limit_per_sec if rate_limit_per_sec else 0.0
        )

    def _scan_port(self, ip: str, port: int) -> PortResult:
        start = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))
                latency = (time.perf_counter() - start) * 1000
                if result == 0:
                    return PortResult(
                        port=port,
                        state="open",
                        service=COMMON_SERVICE_NAMES.get(port, "unknown"),
                        latency_ms=round(latency, 2),
                    )
                return PortResult(port=port, state="closed")
        except socket.timeout:
            return PortResult(port=port, state="filtered")
        except OSError as exc:
            logger.debug(f"Error scanning port {port}: {exc}")
            return PortResult(port=port, state="filtered")

    def scan(
        self,
        target: str,
        resolved_ip: str,
        ports: List[int],
        progress_cb: Optional[Callable[[int, int], None]] = None,
    ) -> ScanResult:
        logger.info(f"Starting scan of {target} ({resolved_ip}) — {len(ports)} ports")
        start_time = time.perf_counter()
        open_ports: List[PortResult] = []
        completed = 0

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {}
            for port in ports:
                futures[executor.submit(self._scan_port, resolved_ip, port)] = port
                if self._min_interval:
                    time.sleep(self._min_interval)

            for future in as_completed(futures):
                result = future.result()
                completed += 1
                if result.state == "open":
                    open_ports.append(result)
                    logger.info(f"  [+] {resolved_ip}:{result.port} open ({result.service})")
                if progress_cb:
                    progress_cb(completed, len(ports))

        duration = time.perf_counter() - start_time
        open_ports.sort(key=lambda r: r.port)
        logger.info(
            f"Scan complete: {len(open_ports)} open / {len(ports)} scanned "
            f"in {duration:.2f}s"
        )
        return ScanResult(
            target=target,
            resolved_ip=resolved_ip,
            open_ports=open_ports,
            scanned_ports=len(ports),
            duration_seconds=round(duration, 2),
        )
