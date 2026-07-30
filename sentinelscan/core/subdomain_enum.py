"""
Subdomain Enumerator
======================

Active DNS-based subdomain discovery: takes a wordlist of common
subdomain labels, prepends each to the target domain, and attempts
resolution. This is the standard "active brute force" technique used
in the reconnaissance phase of a pentest engagement (comparable to
tools like `dnsrecon` or `sublist3r`'s brute-force mode).

No zone transfers or DNS-server exploitation is attempted.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Optional

from sentinelscan.utils.logger import get_logger

logger = get_logger("core.subdomain_enum")

DEFAULT_SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "cpanel", "whm", "autodiscover", "autoconfig", "m", "shop",
    "blog", "dev", "staging", "test", "api", "admin", "portal",
    "vpn", "remote", "git", "gitlab", "jenkins", "jira", "confluence",
    "app", "cdn", "static", "assets", "img", "images", "video",
    "secure", "login", "sso", "auth", "dashboard", "status", "docs",
    "support", "help", "beta", "demo", "sandbox", "internal", "intranet",
]


@dataclass
class SubdomainResult:
    subdomain: str
    ip_addresses: List[str]


class SubdomainEnumerator:
    def __init__(self, timeout: float = 2.0, max_workers: int = 50):
        self.timeout = timeout
        self.max_workers = max_workers

    def _resolve(self, fqdn: str) -> Optional[SubdomainResult]:
        try:
            socket.setdefaulttimeout(self.timeout)
            addrs = sorted({info[4][0] for info in socket.getaddrinfo(fqdn, None)})
            return SubdomainResult(subdomain=fqdn, ip_addresses=addrs)
        except (socket.gaierror, socket.timeout):
            return None

    def enumerate(
        self, domain: str, wordlist: Optional[List[str]] = None
    ) -> List[SubdomainResult]:
        wordlist = wordlist or DEFAULT_SUBDOMAIN_WORDLIST
        logger.info(f"Enumerating subdomains for {domain} ({len(wordlist)} candidates)")
        found: List[SubdomainResult] = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._resolve, f"{label}.{domain}"): label
                for label in wordlist
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
                    logger.info(f"  [+] {result.subdomain} -> {', '.join(result.ip_addresses)}")

        found.sort(key=lambda r: r.subdomain)
        return found
