# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch.

## Reporting a Vulnerability

Please do not open public issues, pull requests, or discussions for suspected security vulnerabilities.

Use GitHub Private Vulnerability Reporting to submit a confidential report directly to the maintainer:

- https://github.com/JPili/idempotent-webhook-ledger/security/advisories/new

Include a clear description of the affected component (raw-body HMAC verification, timestamp replay window, SQLite deduplication, integer-cent ledger checks, or outbound reconciliation), reproduction steps using the local unittest harness, and the observed security impact.

## Scope & Safe Testing

- Test locally with Python 3 stdlib (`PYTHONPATH=src python3 -m unittest discover -s tests -v`).
- Do not include real production webhook secrets, customer records, or live payment payloads in reports.

## Response Targets

- Initial acknowledgement: within 3 business days.
- Triage and remediation plan: within 7 business days for confirmed issues.
