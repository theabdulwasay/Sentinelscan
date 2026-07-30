# Contributing to SentinelScan

Thanks for considering a contribution! This project favors small,
well-tested, single-purpose modules over large changes.

## Getting set up

```bash
git clone https://github.com/your-org/sentinelscan.git
cd sentinelscan
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
```

## Before opening a PR

```bash
black sentinelscan tests
flake8 sentinelscan tests
pytest --cov=sentinelscan
```

## Guidelines

- New scan techniques go in `sentinelscan/core/<name>.py` as a class
  with a single clear entry point, returning dataclasses (see
  `docs/architecture.md`).
- No exploit code, payload generation, or attack-automation modules —
  this project stays scoped to reconnaissance and configuration
  auditing. PRs that add exploitation capability will be declined.
- Add unit tests for new validators/parsers; network-calling code
  should be structured so the network boundary is easy to mock.
- Keep the authorization gate (`validators.confirm_authorization`) in
  the request path for any new CLI entry point.

## Reporting a security issue in SentinelScan itself

Please do not open a public issue. Email the maintainers listed in
`SECURITY.md` instead.
