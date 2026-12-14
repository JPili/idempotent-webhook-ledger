# Idempotent Billing Webhook & Integer-Cent Ledger Engine (Python 3)

[![Python CI](https://github.com/JPili/idempotent-webhook-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/JPili/idempotent-webhook-ledger/actions/workflows/ci.yml)

Clean-room reference implementation of production reliability controls for billing webhooks, financial ledgers, and external API writes.

- **Engineering Note:** [jpili.github.io/notes/idempotent-webhooks.html](https://jpili.github.io/notes/idempotent-webhooks.html)

## Reliability Invariants Enforced

1. **Raw-Body Constant-Time HMAC Verification & Replay Window:** Rejects empty or non-bytes secrets, validates canonical 64-character lowercase ASCII hex digests (`hmac.compare_digest`) against exact raw request bytes *before* JSON parsing or database writes, and authenticates the HMAC before checking the signed-timestamp replay window (`sign_timestamped_body` / `verify_timestamped_signature` via `require_timestamp=True` on `handle_webhook()`).

2. **Strict Payload & 64-Bit Integer-Cent Balance Guards:** Rejects invalid UTF-8, malformed JSON, non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`), duplicate JSON keys, non-object payloads, missing or non-string `id`/`type` keys (`PayloadValidationError`), and Python `bool`/float/empty-sequence bypasses (`BalanceError`) before any write. All amounts and ledger aggregates are validated in integer minor units (cents) within SQLite 64-bit signed integer bounds (`-2**63` to `2**63 - 1`) alongside double-entry (`debits == credits`) and settlement-batch reconciliation checks.

3. **Transactional Database-Layer Idempotency & SQLite Integrity:** Uses `BEGIN IMMEDIATE` transactions (with `SAVEPOINT` nesting), `UNIQUE(event_id)` + `INSERT OR IGNORE` (equivalent to PostgreSQL `INSERT ... ON CONFLICT DO NOTHING`), SQLite `CHECK` constraints, and `PRAGMA` hardening (`foreign_keys=ON`, `busy_timeout=5000`, `journal_mode=WAL` for file-backed databases, `synchronous=FULL`) so concurrent provider retries never double-book settled, staged, or dead-lettered events (`DUPLICATE_SKIPPED`).

4. **Explicit Allowlist, Staging Isolation & Dead-Letter Hygiene:** Only settled money-movement events (`invoice.settled`, `credit_note.issued`) mutate ledger balances; unsettled states (`invoice.open`) are staged separately and unrecognized event types route idempotently to `dead_letter_events` (`dead_letter_entries()`).

5. **Failure-Safe Outbound Reconciliation & Lifecycle Management:** Claims new outbound writes atomically as `IN_FLIGHT`, transitions `IN_FLIGHT` rows cleanly to `NEEDS_RECONCILIATION` on timeouts, non-timeout exceptions (`ConnectionError`, `OSError`, `RuntimeError`), or invalid remote IDs so no row stays orphaned in `IN_FLIGHT`, enforces monotonic terminal `COMPLETED` state under concurrent races, and raises deterministic `RuntimeError` on any post-`close()` operation (`close()` and `with IdempotentWebhookLedger(...) as ledger:`).

## Run Tests

Zero third-party dependencies are required; all 24 unit tests run on Python 3.10-3.13 stdlib (verified in GitHub Actions CI):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Related Repositories

- [JPili/ecom-agent-orchestrator](https://github.com/JPili/ecom-agent-orchestrator) - Cloudflare Workers multi-store AI supervisor with single-use `HMAC-SHA256` human write approvals
- [JPili/ai-lead-ops-agent](https://github.com/JPili/ai-lead-ops-agent) - Cloudflare Workers multi-channel lead qualification agent with pre-LLM TCPA and prompt-injection gates
- [JPili/ecom-ai-triage-agent](https://github.com/JPili/ecom-ai-triage-agent) - Cloudflare Workers e-commerce support triage desk with anti-leakage retrieval and structured webhooks

## License

MIT - Built by [Joshua Pili](https://github.com/JPili). Portfolio & engineering notes: [jpili.github.io](https://jpili.github.io/).
