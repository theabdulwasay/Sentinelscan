# SentinelScan — Architecture

## Design goals

1. **Modular** — every scan technique (port scan, banner grab, header
   audit, TLS check, subdomain enum, content discovery) lives in its
   own module under `sentinelscan/core/` with a single-responsibility
   class and a plain-dataclass result type. Modules don't depend on
   each other, so any can be used standalone as a library import.
2. **Safe by default** — an explicit authorization gate runs before
   any network activity; scans are timeout-bound and thread-capped;
   an optional rate limiter throttles connection attempts.
3. **Composable output** — every module returns dataclasses, which the
   `ReportGenerator` normalizes into a single JSON document and a
   styled, self-contained HTML report. Nothing depends on stdout
   formatting, so the same modules could back a web UI or a CI check.

## Data flow

```
                 ┌───────────────┐
   CLI flags --> │  cli.run()    │
                 └──────┬────────┘
                        │ 1. authorization gate (validators.confirm_authorization)
                        │ 2. resolve_target / parse_port_range
                        ▼
        ┌───────────────────────────────────┐
        │        core/ scan modules         │
        │  port_scanner   banner_grabber    │
        │  http_headers   ssl_checker       │
        │  subdomain_enum dir_bruteforce    │
        └───────────────┬────────────────────┘
                        │ dataclass results
                        ▼
                ┌─────────────────┐
                │ ReportGenerator │
                └───────┬─────────┘
                        │
              ┌─────────┴─────────┐
              ▼                   ▼
        report.json          report.html
```

## Module reference

| Module | Technique | Comparable tool |
|---|---|---|
| `port_scanner.py` | Threaded TCP connect scan | `nmap -sT` |
| `banner_grabber.py` | Raw banner read / minimal HTTP probe | `nc`, `nmap -sV` (lite) |
| `http_headers.py` | OWASP secure-headers checklist | securityheaders.com |
| `ssl_checker.py` | TLS handshake + cert introspection | `sslyze` (lite), `testssl.sh` (lite) |
| `subdomain_enum.py` | DNS brute force resolution | `dnsrecon`, `sublist3r` |
| `dir_bruteforce.py` | HTTP content discovery | `gobuster dir`, `dirb` |

## Extending SentinelScan

To add a new module:

1. Create `sentinelscan/core/<name>.py` with a class exposing a single
   entry method that returns a dataclass or list of dataclasses.
2. Wire it into `cli.py` behind a new flag.
3. Add a `_render_<name>()` method to `ReportGenerator` if you want it
   represented in the HTML report.
4. Add unit tests under `tests/`.

## Out of scope by design

SentinelScan deliberately does **not** include exploit modules, payload
generation, or automated attack execution. It is a reconnaissance /
audit toolkit intended to surface findings for a human analyst to
verify and remediate — not an autonomous attack framework.
