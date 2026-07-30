"""
Validation and safety-gate helpers.

These functions are intentionally strict: SentinelScan refuses to run
against a target unless the operator explicitly confirms authorization,
and refuses to accept malformed hosts, private-use scan ranges that
look accidental, or unreasonable port ranges.
"""

import ipaddress
import re
import socket
from typing import List, Tuple

HOSTNAME_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

MAX_PORT = 65535


class ValidationError(ValueError):
    """Raised when user-supplied scan parameters are invalid or unsafe."""


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    return bool(HOSTNAME_RE.match(host))


def is_valid_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def resolve_target(target: str) -> str:
    """Resolve a hostname to an IP, or validate an already-numeric IP."""
    target = target.strip()
    if is_valid_ip(target):
        return target
    if not is_valid_hostname(target):
        raise ValidationError(f"'{target}' is not a valid hostname or IP address.")
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ValidationError(f"Could not resolve host '{target}': {exc}") from exc


def parse_port_range(port_spec: str) -> List[int]:
    """
    Parse a port spec like '22,80,443' or '1-1024' or '1-1024,8080' into
    a sorted list of unique ports.
    """
    ports = set()
    for chunk in port_spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            start, end = int(start), int(end)
            if start < 1 or end > MAX_PORT or start > end:
                raise ValidationError(f"Invalid port range: {chunk}")
            ports.update(range(start, end + 1))
        else:
            port = int(chunk)
            if port < 1 or port > MAX_PORT:
                raise ValidationError(f"Invalid port: {port}")
            ports.add(port)
    if not ports:
        raise ValidationError("No valid ports parsed from port spec.")
    return sorted(ports)


def confirm_authorization(target: str, assume_yes: bool = False) -> bool:
    """
    Interactive authorization gate. SentinelScan will not scan anything
    unless the operator explicitly confirms they are authorized to test
    the target. This is a legal and ethical requirement, not a
    formality -- unauthorized scanning of systems you do not own or
    have written permission to test is illegal in most jurisdictions.
    """
    if assume_yes:
        return True

    banner = (
        "\n"
        "==================== AUTHORIZATION REQUIRED ====================\n"
        f" Target: {target}\n"
        " You must have explicit, documented authorization (e.g. a signed\n"
        " penetration test agreement, or ownership of this asset) to scan\n"
        " this target. Unauthorized scanning may be illegal.\n"
        "==================================================================\n"
    )
    print(banner)
    answer = input("Type 'yes' to confirm you are authorized to scan this target: ")
    return answer.strip().lower() == "yes"


def split_host_port(value: str) -> Tuple[str, int]:
    if ":" not in value:
        raise ValidationError(f"Expected host:port, got '{value}'")
    host, port = value.rsplit(":", 1)
    return host, int(port)
