"""
Directory / Endpoint Discovery
================================

Content-discovery module (comparable to `gobuster dir` / `dirb`):
requests a wordlist of common paths against a base URL and reports
which ones return non-404 responses. Includes a configurable request
delay to stay a well-behaved, rate-limited scanner rather than a
flooding tool.
"""

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urljoin

import requests

from sentinelscan.utils.logger import get_logger

logger = get_logger("core.dir_bruteforce")

DEFAULT_PATHS = [
    "admin", "login", "wp-admin", "wp-login.php", ".git/config",
    "robots.txt", "sitemap.xml", "backup", ".env", "config.php",
    "api", "api/v1", "swagger.json", "swagger-ui.html", ".well-known/security.txt",
    "server-status", "phpinfo.php", "uploads", "test", "dev",
    "console", ".htaccess", "web.config", "readme.md", "CHANGELOG.md",
]


@dataclass
class PathResult:
    path: str
    url: str
    status_code: int
    content_length: Optional[int]


class DirectoryBruteforcer:
    def __init__(
        self,
        timeout: float = 5.0,
        max_workers: int = 20,
        delay_seconds: float = 0.0,
        verify_tls: bool = True,
        ignore_statuses: Optional[List[int]] = None,
    ):
        self.timeout = timeout
        self.max_workers = max_workers
        self.delay_seconds = delay_seconds
        self.verify_tls = verify_tls
        self.ignore_statuses = ignore_statuses or [404]

    def _check_path(self, base_url: str, path: str) -> Optional[PathResult]:
        url = urljoin(base_url.rstrip("/") + "/", path)
        try:
            if self.delay_seconds:
                time.sleep(self.delay_seconds)
            resp = requests.get(
                url, timeout=self.timeout, verify=self.verify_tls, allow_redirects=False
            )
            if resp.status_code in self.ignore_statuses:
                return None
            return PathResult(
                path=path,
                url=url,
                status_code=resp.status_code,
                content_length=len(resp.content) if resp.content else None,
            )
        except requests.RequestException as exc:
            logger.debug(f"Request failed for {url}: {exc}")
            return None

    def discover(
        self, base_url: str, wordlist: Optional[List[str]] = None
    ) -> List[PathResult]:
        wordlist = wordlist or DEFAULT_PATHS
        logger.info(f"Discovering content on {base_url} ({len(wordlist)} paths)")
        found: List[PathResult] = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self._check_path, base_url, path): path
                for path in wordlist
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)
                    logger.info(f"  [+] {result.status_code} {result.url}")

        found.sort(key=lambda r: r.path)
        return found
