# Idempotent Billing Webhook & Integer-Cent Ledger Engine (Python 3)

Clean-room reference implementation of production reliability controls for billing webhooks, financial ledgers, and external API writes.

## Reliability Invariants Enforced

1. **Raw-Body Constant-Time HMAC Verification:** Validates `HMAC-SHA256` against exact raw request bytes (`hmac.compare_digest`) *before* parsing JSON or writing to the database.
2. **Transactional Database-Layer Idempotency:** Uses `UNIQUE(event_id)` with `INSERT OR IGNORE` (equivalent to PostgreSQL `INSERT ... ON CONFLICT DO NOTHING`) inside a transaction so provider retries never double-book settled invoices or credit notes.
3. **Explicit Allowlist & Staging Isolation:** Only settled money-movement events (`invoice.settled`, `credit_note.issued`) mutate ledger balances; unsettled states (`invoice.open`) are staged separately and unrecognized event types route to a dead-letter table.
4. **Integer-Cent Balance Guards:** All amounts are stored and validated in integer minor units (cents) with double-entry (`debits == credits`) and settlement-batch reconciliation checks.
5. **Timeout Reconciliation State Machine:** When an outbound API write times out, the operation transitions to `NEEDS_RECONCILIATION` and queries remote state by idempotency key before allowing any retry.

## Run Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
