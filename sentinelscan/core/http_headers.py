"""
HTTP Security Header Auditor
=============================

Fetches a URL and evaluates the response against a checklist of
commonly-recommended security headers (OWASP Secure Headers Project
style). Flags missing or weakly-configured headers with a severity
rating and a short remediation note.
"""

from dataclasses import dataclass, field
from typing import Dict, List

import requests

from sentinelscan.utils.logger import get_logger

logger = get_logger("core.http_headers")

# header_name -> (severity, remediation)
SECURITY_HEADERS: Dict[str, Dict[str, str]] = {
    "Strict-Transport-Security": {
        "severity": "high",
        "advice": "Add 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload' to enforce HTTPS.",
    },
    "Content-Security-Policy": {
        "severity": "high",
        "advice": "Define a Content-Security-Policy to mitigate XSS and data-injection attacks.",
    },
    "X-Content-Type-Options": {
        "severity": "medium",
        "advice": "Add 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing.",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "advice": "Add 'X-Frame-Options: DENY' or use CSP frame-ancestors to prevent clickjacking.",
    },
    "Referrer-Policy": {
        "severity": "low",
        "advice": "Add a 'Referrer-Policy' (e.g. 'strict-origin-when-cross-origin') to limit referrer leakage.",
    },
    "Permissions-Policy": {
        "severity": "low",
        "advice": "Add a 'Permissions-Policy' to restrict access to sensitive browser features.",
    },
}

INFO_LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version"]


@dataclass
class HeaderFinding:
    header: str
    status: str  # "missing" | "present" | "info-leak"
    severity: str
    detail: str


@dataclass
class HeaderAuditResult:
    url: str
    status_code: int
    findings: List[HeaderFinding] = field(default_factory=list)
    raw_headers: Dict[str, str] = field(default_factory=dict)


class HttpHeaderAuditor:
    def __init__(self, timeout: float = 5.0, verify_tls: bool = True):
        self.timeout = timeout
        self.verify_tls = verify_tls

    def audit(self, url: str) -> HeaderAuditResult:
        logger.info(f"Auditing HTTP headers for {url}")
        response = requests.get(
            url, timeout=self.timeout, verify=self.verify_tls, allow_redirects=True
        )
        headers = response.headers
        findings: List[HeaderFinding] = []

        for name, meta in SECURITY_HEADERS.items():
            if name in headers:
                findings.append(
                    HeaderFinding(
                        header=name,
                        status="present",
                        severity="info",
                        detail=f"{name}: {headers[name]}",
                    )
                )
            else:
                findings.append(
                    HeaderFinding(
                        header=name,
                        status="missing",
                        severity=meta["severity"],
                        detail=meta["advice"],
                    )
                )

        for name in INFO_LEAK_HEADERS:
            if name in headers:
                findings.append(
                    HeaderFinding(
                        header=name,
                        status="info-leak",
                        severity="low",
                        detail=(
                            f"'{name}: {headers[name]}' discloses server/framework "
                            "details that can help an attacker fingerprint the stack."
                        ),
                    )
                )

        return HeaderAuditResult(
            url=url,
            status_code=response.status_code,
            findings=findings,
            raw_headers=dict(headers),
        )
