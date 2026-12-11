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

from collections.abc import Sequence
import hashlib
import hmac
import json
import sqlite3
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional


class SignatureError(ValueError):
    """Raised when a webhook fails raw-body HMAC verification."""


class ReplayWindowError(SignatureError):
    """Raised when a timestamped webhook signature falls outside the replay window."""


class PayloadValidationError(ValueError):
    """Raised when a verified webhook payload fails UTF-8, JSON, or schema validation."""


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
    if not isinstance(header_sig, str) or not header_sig.strip():
        raise SignatureError("Missing webhook signature header")
    expected = sign_raw_body(secret, raw_body)
    if not hmac.compare_digest(header_sig.strip(), expected):
        raise SignatureError("Invalid webhook signature")


def sign_timestamped_body(secret: bytes, raw_body: bytes, timestamp: int) -> str:
    """Compute t=<ts>,v1=<hex> HMAC-SHA256 header over '{timestamp}.' + raw_body."""
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("timestamp must be a non-negative integer")
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    digest = sign_raw_body(secret, signed_payload)
    return f"t={timestamp},v1={digest}"


def verify_timestamped_signature(
    secret: bytes,
    raw_body: bytes,
    header_sig: str,
    *,
    tolerance_seconds: int = 300,
    now: Optional[int] = None,
) -> int:
    """Verify timestamped HMAC-SHA256 header (t=<ts>,v1=<hex>) within replay tolerance."""
    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < 0
    ):
        raise ValueError("tolerance_seconds must be a non-negative integer")
    if now is not None and (isinstance(now, bool) or not isinstance(now, int) or now < 0):
        raise ValueError("now must be a non-negative integer")
    if not isinstance(header_sig, str) or not header_sig.strip():
        raise SignatureError("Missing webhook signature header")

    parts = [p.strip() for p in header_sig.split(",")]
    if len(parts) != 2 or any(not p or "=" not in p for p in parts):
        raise SignatureError("Malformed timestamped signature header")

    parsed: dict[str, str] = {}
    for part in parts:
        key, value = part.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value or key in parsed:
            raise SignatureError("Malformed timestamped signature header")
        parsed[key] = value

    if set(parsed.keys()) != {"t", "v1"}:
        raise SignatureError("Malformed timestamped signature header")

    raw_ts = parsed["t"]
    v1_sig = parsed["v1"]
    if not (raw_ts.isascii() and raw_ts.isdigit()):
        raise SignatureError("Malformed timestamped signature header")

    ts = int(raw_ts)
    current_ts = int(time.time()) if now is None else now
    if abs(current_ts - ts) > tolerance_seconds:
        raise ReplayWindowError(
            f"Webhook timestamp {ts} outside +/-{tolerance_seconds}s replay window"
        )

    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected = sign_raw_body(secret, signed_payload)
    if not hmac.compare_digest(v1_sig, expected):
        raise SignatureError("Invalid webhook signature")
    return ts


def _is_int_sequence(values: object) -> bool:
    return isinstance(values, Sequence) and not isinstance(values, (str, bytes, bytearray))


def _is_valid_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_double_entry(debits_cents: list[int], credits_cents: list[int]) -> int:
    """Validate that integer-cent debits equal credits; returns balanced total."""
    if not _is_int_sequence(debits_cents) or not _is_int_sequence(credits_cents):
        raise BalanceError("Journal debits and credits must be integer sequences")
    debits = list(debits_cents)
    credits = list(credits_cents)
    if any(not _is_valid_int(v) or v < 0 for v in debits + credits):
        raise BalanceError("Journal amounts must be non-negative integer cents")
    total_debits = sum(debits)
    total_credits = sum(credits)
    if total_debits != total_credits:
        raise BalanceError(
            f"Unbalanced journal entry: debits={total_debits} != credits={total_credits}"
        )
    return total_debits


def validate_batch_total(line_amounts_cents: list[int], stated_total_cents: int) -> None:
    """Ensure a settlement batch's stated integer-cent total matches the sum of its lines."""
    if not _is_int_sequence(line_amounts_cents):
        raise BalanceError("Batch line amounts must be an integer sequence")
    lines = list(line_amounts_cents)
    if not _is_valid_int(stated_total_cents) or any(
        not _is_valid_int(v) for v in lines
    ):
        raise BalanceError("Batch amounts must be integer cents")
    computed = sum(lines)
    if computed != stated_total_cents:
        raise BalanceError(
            f"Batch total mismatch: computed={computed} != stated={stated_total_cents}"
        )


class IdempotentWebhookLedger:
    """SQLite-backed transactional webhook processor (PostgreSQL ON CONFLICT compatible)."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._closed: bool = False
        self._init_schema()

    def close(self) -> None:
        """Close the underlying SQLite connection idempotently."""
        if not self._closed:
            self.conn.close()
            self._closed = True

    def __enter__(self) -> IdempotentWebhookLedger:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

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
        self,
        secret: bytes,
        raw_body: bytes,
        signature_header: str,
        *,
        require_timestamp: bool = False,
        tolerance_seconds: int = 300,
        now: Optional[int] = None,
    ) -> WebhookOutcome:
        """Verify raw signature first, then apply transactional allowlist & idempotency."""
        if require_timestamp:
            verify_timestamped_signature(
                secret,
                raw_body,
                signature_header,
                tolerance_seconds=tolerance_seconds,
                now=now,
            )
        else:
            verify_raw_signature(secret, raw_body, signature_header)

        try:
            raw_text = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PayloadValidationError("Webhook payload must be valid UTF-8") from exc

        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise PayloadValidationError("Webhook payload must be valid JSON") from exc

        if not isinstance(payload, dict):
            raise PayloadValidationError("Webhook payload must be a JSON object")

        raw_id = payload.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise PayloadValidationError("Webhook payload missing non-empty string 'id'")

        raw_type = payload.get("type")
        if not isinstance(raw_type, str) or not raw_type.strip():
            raise PayloadValidationError("Webhook payload missing non-empty string 'type'")

        event_id = raw_id.strip()
        event_type = raw_type.strip()
        amount_cents = payload.get("amount_cents")

        with self.conn:
            if event_type in SETTLED_EVENT_SIGNS:
                if not _is_valid_int(amount_cents) or amount_cents < 0:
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
                if not _is_valid_int(amount_cents) or amount_cents < 0:
                    raise BalanceError("amount_cents must be a non-negative integer")
                cur = self.conn.execute(
                    """
                    INSERT OR IGNORE INTO staged_events (event_id, event_type, amount_cents)
                    VALUES (?, ?, ?)
                    """,
                    (event_id, event_type, amount_cents),
                )
                if cur.rowcount == 0:
                    return WebhookOutcome(
                        event_id=event_id,
                        event_type=event_type,
                        disposition=EventDisposition.DUPLICATE_SKIPPED,
                        reason="Duplicate staged event_id ignored by UNIQUE constraint",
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
                (event_id, event_type, raw_text, "Unrecognized event type"),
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

    def _reconcile_outbound_write(
        self,
        idem_key: str,
        lookup_fn: Callable[[str], Optional[str]],
    ) -> tuple[SyncState, Optional[str]]:
        try:
            existing_id = lookup_fn(idem_key)
        except Exception:
            existing_id = None

        if isinstance(existing_id, str) and existing_id.strip():
            clean_id = existing_id.strip()
            with self.conn:
                self.conn.execute(
                    "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                    (SyncState.COMPLETED.value, clean_id, idem_key),
                )
            return SyncState.COMPLETED, clean_id

        with self.conn:
            self.conn.execute(
                "UPDATE outbound_writes SET state = ?, remote_id = NULL WHERE idem_key = ?",
                (SyncState.NEEDS_RECONCILIATION.value, idem_key),
            )
        return SyncState.NEEDS_RECONCILIATION, None

    def execute_idempotent_remote_write(
        self,
        idem_key: str,
        create_fn: Callable[[str], str],
        lookup_fn: Callable[[str], Optional[str]],
    ) -> tuple[SyncState, Optional[str]]:
        """Prevent duplicate creates after timeouts by querying remote state before retrying."""
        if not isinstance(idem_key, str) or not idem_key.strip():
            raise ValueError("idem_key must be a non-empty string")

        row = self.conn.execute(
            "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
            (idem_key,),
        ).fetchone()

        if row:
            if row["state"] == SyncState.COMPLETED.value:
                return SyncState.COMPLETED, row["remote_id"]
            return self._reconcile_outbound_write(idem_key, lookup_fn)

        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                (idem_key, SyncState.IN_FLIGHT.value),
            )

        if cur.rowcount == 0:
            row = self.conn.execute(
                "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
                (idem_key,),
            ).fetchone()
            if row and row["state"] == SyncState.COMPLETED.value:
                return SyncState.COMPLETED, row["remote_id"]
            return self._reconcile_outbound_write(idem_key, lookup_fn)

        try:
            created_id = create_fn(idem_key)
        except TimeoutError:
            with self.conn:
                self.conn.execute(
                    "UPDATE outbound_writes SET state = ?, remote_id = NULL WHERE idem_key = ?",
                    (SyncState.NEEDS_RECONCILIATION.value, idem_key),
                )
            return self._reconcile_outbound_write(idem_key, lookup_fn)

        if not isinstance(created_id, str) or not created_id.strip():
            with self.conn:
                self.conn.execute(
                    "UPDATE outbound_writes SET state = ?, remote_id = NULL WHERE idem_key = ?",
                    (SyncState.NEEDS_RECONCILIATION.value, idem_key),
                )
            raise ValueError("create_fn must return a non-empty remote_id")

        clean_created_id = created_id.strip()
        with self.conn:
            self.conn.execute(
                "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                (SyncState.COMPLETED.value, clean_created_id, idem_key),
            )
        return SyncState.COMPLETED, clean_created_id
