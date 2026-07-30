"""
SentinelScan CLI
==================

Orchestrates the individual scan modules based on command-line flags,
enforces the authorization gate, and writes out JSON/HTML reports.

Usage:
    sentinelscan --target example.com --ports 1-1024 --headers \
                 --tls --subdomains --dirs --output report

Run `sentinelscan --help` for the full flag list.
"""

import argparse
import sys

from sentinelscan import __version__
from sentinelscan.core.banner_grabber import BannerGrabber
from sentinelscan.core.dir_bruteforce import DirectoryBruteforcer
from sentinelscan.core.http_headers import HttpHeaderAuditor
from sentinelscan.core.port_scanner import PortScanner
from sentinelscan.core.report_generator import ReportGenerator
from sentinelscan.core.ssl_checker import TlsChecker
from sentinelscan.core.subdomain_enum import SubdomainEnumerator
from sentinelscan.utils.logger import get_logger
from sentinelscan.utils.validators import (
    ValidationError,
    confirm_authorization,
    parse_port_range,
    resolve_target,
)

logger = get_logger("cli")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelscan",
        description="SentinelScan — modular, authorized-use security reconnaissance toolkit.",
    )
    parser.add_argument("--target", "-t", required=True, help="Hostname or IP to scan")
    parser.add_argument(
        "--ports", "-p", default="1-1024",
        help="Port spec, e.g. '22,80,443' or '1-1024' (default: 1-1024)",
    )
    parser.add_argument("--no-port-scan", action="store_true", help="Skip port scanning")
    parser.add_argument("--banners", action="store_true", help="Grab banners on open ports")
    parser.add_argument("--headers", action="store_true", help="Audit HTTP security headers")
    parser.add_argument("--tls", action="store_true", help="Check TLS/SSL configuration")
    parser.add_argument("--subdomains", action="store_true", help="Enumerate subdomains")
    parser.add_argument("--dirs", action="store_true", help="Discover content/directories")
    parser.add_argument(
        "--scheme", default="https", choices=["http", "https"],
        help="Scheme for HTTP-based checks (default: https)",
    )
    parser.add_argument(
        "--tls-port", type=int, default=443, help="Port to use for TLS check (default: 443)"
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)"
    )
    parser.add_argument(
        "--threads", type=int, default=100, help="Max concurrent workers (default: 100)"
    )
    parser.add_argument(
        "--rate-limit", type=int, default=None,
        help="Cap on port-scan connection attempts per second",
    )
    parser.add_argument(
        "--output", "-o", default="sentinelscan_report",
        help="Output report path prefix (default: sentinelscan_report)",
    )
    parser.add_argument(
        "-y", "--yes", action="store_true",
        help="Skip the interactive authorization prompt (use only in automated, "
             "pre-authorized pipelines)",
    )
    parser.add_argument("--version", action="version", version=f"SentinelScan {__version__}")
    return parser


def run(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if not confirm_authorization(args.target, assume_yes=args.yes):
            logger.warning("Authorization not confirmed. Aborting.")
            return 1

        resolved_ip = resolve_target(args.target)
        logger.info(f"Resolved {args.target} -> {resolved_ip}")

        report = ReportGenerator(target=args.target)
        base_url = f"{args.scheme}://{args.target}"

        if not args.no_port_scan:
            ports = parse_port_range(args.ports)
            scanner = PortScanner(
                timeout=args.timeout,
                max_workers=args.threads,
                rate_limit_per_sec=args.rate_limit,
            )
            scan_result = scanner.scan(args.target, resolved_ip, ports)
            report.add_section("port_scan", scan_result)

            if args.banners and scan_result.open_ports:
                grabber = BannerGrabber(timeout=max(args.timeout, 2.0))
                banners = [
                    grabber.grab(resolved_ip, p.port, hostname=args.target)
                    for p in scan_result.open_ports
                ]
                report.add_section("banners", banners)

        if args.headers:
            try:
                auditor = HttpHeaderAuditor(timeout=5.0)
                header_result = auditor.audit(base_url)
                report.add_section("http_headers", header_result)
            except Exception as exc:  # noqa: BLE001
                logger.error(f"HTTP header audit failed: {exc}")

        if args.tls:
            checker = TlsChecker(timeout=5.0)
            tls_result = checker.check(args.target, port=args.tls_port)
            report.add_section("tls", tls_result)

        if args.subdomains:
            enumerator = SubdomainEnumerator(timeout=2.0, max_workers=50)
            sub_results = enumerator.enumerate(args.target)
            report.add_section("subdomains", sub_results)

        if args.dirs:
            bruteforcer = DirectoryBruteforcer(timeout=5.0, max_workers=20)
            dir_results = bruteforcer.discover(base_url)
            report.add_section("directories", dir_results)

        json_path = f"{args.output}.json"
        html_path = f"{args.output}.html"
        report.save_json(json_path)
        report.save_html(html_path)

        print(f"\nReports written:\n  {json_path}\n  {html_path}")
        return 0

    except ValidationError as exc:
        logger.error(str(exc))
        return 2
    except KeyboardInterrupt:
        logger.warning("Interrupted by user.")
        return 130


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
