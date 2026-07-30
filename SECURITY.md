# Security Policy & Acceptable Use

## Acceptable use

SentinelScan is a reconnaissance and configuration-auditing toolkit
built for:

- Authorized penetration tests and red-team engagements
- Security research on infrastructure you own or control
- Educational lab environments (e.g. HackTheBox, TryHackMe, DVWA,
  local VM labs)
- Internal security audits with sign-off from asset owners

**Do not** use SentinelScan against any system without explicit,
documented authorization from its owner. Unauthorized scanning may
violate computer-crime laws in your jurisdiction (e.g. the U.S. CFAA,
UK Computer Misuse Act) even when no data is modified or exfiltrated.
The CLI's authorization prompt exists to make this an explicit,
logged decision — do not script around it against systems you are
not authorized to test.

## Reporting a vulnerability in SentinelScan

If you find a security issue in this codebase itself (not in a target
you scanned with it), please report it privately rather than opening
a public GitHub issue:

- Email: security@example.com (placeholder — replace with your contact)
- Please include: affected version, reproduction steps, and impact

We aim to acknowledge reports within 5 business days.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | ✅ |
| < 1.0 | ❌ |
