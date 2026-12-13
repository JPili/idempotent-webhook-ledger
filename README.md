# Idempotent Billing Webhook & Integer-Cent Ledger Engine (Python 3)

Clean-room reference implementation of production reliability controls for billing webhooks, financial ledgers, and external API writes.

- **Engineering Note:** [jpili.github.io/notes/idempotent-webhooks.html](https://jpili.github.io/notes/idempotent-webhooks.html)

## Reliability Invariants Enforced

1. **Raw-Body Constant-Time HMAC Verification & Replay Window:** Validates `HMAC-SHA256` against exact raw request bytes (`hmac.compare_digest`) *before* parsing JSON or writing to the database. Supports raw-hex verification (`verify_raw_signature`) and optional signed-timestamp replay tolerance (`sign_timestamped_body` / `verify_timestamped_signature` via `require_timestamp=True` on `handle_webhook()`).

2. **Strict Payload & Integer-Cent Balance Guards:** Rejects invalid UTF-8, malformed JSON, non-object payloads, missing or non-string `id`/`type` keys (`PayloadValidationError`), and Python `bool`-as-`int` bypasses (`BalanceError`) before any write. All amounts are stored and validated in integer minor units (cents) with double-entry (`debits == credits`) and settlement-batch reconciliation checks.

3. **Transactional Database-Layer Idempotency:** Uses `UNIQUE(event_id)` with `INSERT OR IGNORE` (equivalent to PostgreSQL `INSERT ... ON CONFLICT DO NOTHING`) inside a transaction so provider retries never double-book settled or staged events (`DUPLICATE_SKIPPED`).

4. **Explicit Allowlist & Staging Isolation:** Only settled money-movement events (`invoice.settled`, `credit_note.issued`) mutate ledger balances; unsettled states (`invoice.open`) are staged separately and unrecognized event types route to a dead-letter table.

5. **Timeout Reconciliation State Machine & Lifecycle Management:** Claims new outbound writes atomically as `IN_FLIGHT`, reconciles `IN_FLIGHT` and `NEEDS_RECONCILIATION` entries via `lookup_fn` before any retry, safely handles lookup timeouts or invalid remote IDs, and supports deterministic resource cleanup via `close()` and `with IdempotentWebhookLedger(...) as ledger:`.

## Run Tests

Zero third-party dependencies are required; all 15 unit tests run on Python 3.10-3.13 stdlib (verified in GitHub Actions CI):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
