"""Production-grade idempotent billing webhook and integer-cent ledger engine.

Demonstrates core reliability invariants for payment webhooks and external API writes:
1. Constant-time HMAC-SHA256 verification against raw request bytes BEFORE JSON parsing.
2. Explicit allowlist of settled money-movement event types (open/unsettled invoices staged,
   unknown event types dead-lettered).
3. Transactional database-layer idempotency (UNIQUE event_id + INSERT OR IGNORE /
   ON CONFLICT DO NOTHING) preventing double entries on provider retries.
4. Integer-cent double-entry journal balance validation (zero floating-point drift).
5. Timeout reconciliation state machine preventing duplicate external API creates.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional


class SignatureError(ValueError):
    """Raised when a webhook fails raw-body HMAC verification."""


class BalanceError(ValueError):
    """Raised when a journal entry or settlement batch violates integer-cent invariants."""


class EventDisposition(str, Enum):
    RECORDED = "recorded"
    DUPLICATE_SKIPPED = "duplicate_skipped"
    UNSETTLED_STAGED = "unsettled_staged"
    DEAD_LETTERED = "dead_lettered"


class SyncState(str, Enum):
    IN_FLIGHT = "in_flight"
    NEEDS_RECONCILIATION = "needs_reconciliation"
    COMPLETED = "completed"


SETTLED_EVENT_SIGNS: dict[str, int] = {
    "invoice.settled": +1,
    "credit_note.issued": -1,
}

STAGED_EVENT_TYPES: set[str] = {
    "invoice.open",
}


@dataclass(frozen=True)
class WebhookOutcome:
    event_id: str
    event_type: str
    disposition: EventDisposition
    signed_amount_cents: Optional[int] = None
    reason: str = ""


def sign_raw_body(secret: bytes, raw_body: bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 digest over exact raw payload bytes."""
    return hmac.new(secret, raw_body, hashlib.sha256).hexdigest()


def verify_raw_signature(secret: bytes, raw_body: bytes, header_sig: str) -> None:
    """Verify HMAC-SHA256 over raw request bytes using constant-time comparison."""
    if not header_sig:
        raise SignatureError("Missing webhook signature header")
    expected = sign_raw_body(secret, raw_body)
    if not hmac.compare_digest(header_sig.strip(), expected):
        raise SignatureError("Invalid webhook signature")


def validate_double_entry(debits_cents: list[int], credits_cents: list[int]) -> int:
    """Validate that integer-cent debits equal credits; returns balanced total."""
    if any(not isinstance(v, int) or v < 0 for v in debits_cents + credits_cents):
        raise BalanceError("Journal amounts must be non-negative integer cents")
    total_debits = sum(debits_cents)
    total_credits = sum(credits_cents)
    if total_debits != total_credits:
        raise BalanceError(
            f"Unbalanced journal entry: debits={total_debits} != credits={total_credits}"
        )
    return total_debits


def validate_batch_total(line_amounts_cents: list[int], stated_total_cents: int) -> None:
    """Ensure a settlement batch's stated integer-cent total matches the sum of its lines."""
    if not isinstance(stated_total_cents, int) or any(
        not isinstance(v, int) for v in line_amounts_cents
    ):
        raise BalanceError("Batch amounts must be integer cents")
    computed = sum(line_amounts_cents)
    if computed != stated_total_cents:
        raise BalanceError(
            f"Batch total mismatch: computed={computed} != stated={stated_total_cents}"
        )


class IdempotentWebhookLedger:
    """SQLite-backed transactional webhook processor (PostgreSQL ON CONFLICT compatible)."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ledger_entries (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS staged_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dead_letter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    raw_payload TEXT NOT NULL,
                    reason TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS outbound_writes (
                    idem_key TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    remote_id TEXT
                );
                """
            )

    def handle_webhook(
        self, secret: bytes, raw_body: bytes, signature_header: str
    ) -> WebhookOutcome:
        """Verify raw signature first, then apply transactional allowlist & idempotency."""
        verify_raw_signature(secret, raw_body, signature_header)

        payload = json.loads(raw_body.decode("utf-8"))
        event_id = str(payload["id"]).strip()
        event_type = str(payload["type"]).strip()
        amount_cents = payload.get("amount_cents")

        if not event_id:
            raise ValueError("Webhook payload missing non-empty id")

        with self.conn:
            if event_type in SETTLED_EVENT_SIGNS:
                if not isinstance(amount_cents, int) or amount_cents < 0:
                    raise BalanceError("amount_cents must be a non-negative integer")
                signed_amount = SETTLED_EVENT_SIGNS[event_type] * amount_cents
                cur = self.conn.execute(
                    """
                    INSERT OR IGNORE INTO ledger_entries (event_id, event_type, amount_cents)
                    VALUES (?, ?, ?)
                    """,
                    (event_id, event_type, signed_amount),
                )
                if cur.rowcount == 0:
                    return WebhookOutcome(
                        event_id=event_id,
                        event_type=event_type,
                        disposition=EventDisposition.DUPLICATE_SKIPPED,
                        reason="Duplicate event_id ignored by UNIQUE constraint",
                    )
                return WebhookOutcome(
                    event_id=event_id,
                    event_type=event_type,
                    disposition=EventDisposition.RECORDED,
                    signed_amount_cents=signed_amount,
                )

            if event_type in STAGED_EVENT_TYPES:
                if not isinstance(amount_cents, int) or amount_cents < 0:
                    raise BalanceError("amount_cents must be a non-negative integer")
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO staged_events (event_id, event_type, amount_cents)
                    VALUES (?, ?, ?)
                    """,
                    (event_id, event_type, amount_cents),
                )
                return WebhookOutcome(
                    event_id=event_id,
                    event_type=event_type,
                    disposition=EventDisposition.UNSETTLED_STAGED,
                    reason="Unsettled invoice held in staging table",
                )

            self.conn.execute(
                """
                INSERT INTO dead_letter_events (event_id, event_type, raw_payload, reason)
                VALUES (?, ?, ?, ?)
                """,
                (event_id, event_type, raw_body.decode("utf-8"), "Unrecognized event type"),
            )
            return WebhookOutcome(
                event_id=event_id,
                event_type=event_type,
                disposition=EventDisposition.DEAD_LETTERED,
                reason="Event type not on settled allowlist",
            )

    def net_total_cents(self) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(SUM(amount_cents), 0) AS total FROM ledger_entries"
        ).fetchone()
        return int(row["total"])

    def recorded_entries(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT event_id, event_type, amount_cents FROM ledger_entries ORDER BY rowid ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def execute_idempotent_remote_write(
        self,
        idem_key: str,
        create_fn: Callable[[str], str],
        lookup_fn: Callable[[str], Optional[str]],
    ) -> tuple[SyncState, Optional[str]]:
        """Prevent duplicate creates after timeouts by querying remote state before retrying."""
        row = self.conn.execute(
            "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
            (idem_key,),
        ).fetchone()

        if row and row["state"] == SyncState.COMPLETED.value:
            return SyncState.COMPLETED, row["remote_id"]

        if row and row["state"] == SyncState.NEEDS_RECONCILIATION.value:
            existing_id = lookup_fn(idem_key)
            if existing_id:
                with self.conn:
                    self.conn.execute(
                        "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                        (SyncState.COMPLETED.value, existing_id, idem_key),
                    )
                return SyncState.COMPLETED, existing_id

        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                (idem_key, SyncState.IN_FLIGHT.value),
            )

        try:
            created_id = create_fn(idem_key)
        except TimeoutError:
            with self.conn:
                self.conn.execute(
                    "UPDATE outbound_writes SET state = ? WHERE idem_key = ?",
                    (SyncState.NEEDS_RECONCILIATION.value, idem_key),
                )
            reconciled_id = lookup_fn(idem_key)
            if reconciled_id:
                with self.conn:
                    self.conn.execute(
                        "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                        (SyncState.COMPLETED.value, reconciled_id, idem_key),
                    )
                return SyncState.COMPLETED, reconciled_id
            return SyncState.NEEDS_RECONCILIATION, None

        with self.conn:
            self.conn.execute(
                "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                (SyncState.COMPLETED.value, created_id, idem_key),
            )
        return SyncState.COMPLETED, created_id
