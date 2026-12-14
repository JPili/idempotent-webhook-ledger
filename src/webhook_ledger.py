"""Production-grade idempotent billing webhook and integer-cent ledger engine.

Demonstrates core reliability invariants for payment webhooks and external API writes:
1. Constant-time HMAC-SHA256 verification against raw request bytes BEFORE JSON parsing.
2. Explicit allowlist of settled money-movement event types (open/unsettled invoices staged,
   unknown event types dead-lettered idempotently).
3. Transactional database-layer idempotency (UNIQUE event_id + INSERT OR IGNORE /
   ON CONFLICT DO NOTHING) preventing double entries on provider retries.
4. Integer-cent double-entry journal balance and 64-bit signed integer bounds validation
   (zero floating-point drift, zero SQLite integer overflow).
5. Timeout and failure reconciliation state machine preventing orphaned IN_FLIGHT rows
   and duplicate external API creates.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import os
import sqlite3
import time
from typing import Callable, Optional


MIN_INT64 = -(1 << 63)
MAX_INT64 = (1 << 63) - 1

_LOWER_HEX_CHARS = frozenset("0123456789abcdef")
_HEADER_FORBIDDEN_CHARS = ("\r", "\n", "\x00", "\v", "\f")
_MAX_RAW_HEADER_LEN = 256
_MAX_TIMESTAMPED_HEADER_LEN = 512
_SQLITE_BUSY_TIMEOUT_MS = 5000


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


def _validate_secret_and_body(secret: bytes, raw_body: bytes) -> None:
    if not isinstance(secret, bytes) or len(secret) == 0:
        raise ValueError("secret must be non-empty bytes")
    if not isinstance(raw_body, bytes):
        raise ValueError("raw_body must be bytes")


def _is_valid_sha256_hex(candidate: str) -> bool:
    return (
        len(candidate) == 64
        and candidate.isascii()
        and all(ch in _LOWER_HEX_CHARS for ch in candidate)
    )


def _is_int_sequence(values: object) -> bool:
    return isinstance(values, Sequence) and not isinstance(
        values, (str, bytes, bytearray, memoryview)
    )


def _is_valid_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_int64(value: int) -> bool:
    return MIN_INT64 <= value <= MAX_INT64


def _reject_json_constant(constant: str) -> None:
    raise PayloadValidationError(f"Invalid JSON constant: {constant}")


def _no_duplicate_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise PayloadValidationError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _clean_non_empty_identifier(value: object) -> Optional[str]:
    if not isinstance(value, str) or "\x00" in value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return cleaned


def sign_raw_body(secret: bytes, raw_body: bytes) -> str:
    """Compute hex-encoded HMAC-SHA256 digest over exact raw payload bytes."""
    _validate_secret_and_body(secret, raw_body)
    return hmac.new(secret, raw_body, hashlib.sha256).hexdigest()


def verify_raw_signature(secret: bytes, raw_body: bytes, header_sig: str) -> None:
    """Verify HMAC-SHA256 over raw request bytes using constant-time comparison."""
    _validate_secret_and_body(secret, raw_body)
    if not isinstance(header_sig, str):
        raise SignatureError("Missing webhook signature header")
    if (
        len(header_sig) > _MAX_RAW_HEADER_LEN
        or not header_sig.isascii()
        or any(ch in header_sig for ch in _HEADER_FORBIDDEN_CHARS)
    ):
        raise SignatureError("Malformed webhook signature header")
    if not header_sig.strip(" \t"):
        raise SignatureError("Missing webhook signature header")

    candidate = header_sig.strip(" \t")
    if not _is_valid_sha256_hex(candidate):
        raise SignatureError("Invalid webhook signature")

    expected = sign_raw_body(secret, raw_body)
    if not hmac.compare_digest(candidate.encode("ascii"), expected.encode("ascii")):
        raise SignatureError("Invalid webhook signature")


def sign_timestamped_body(secret: bytes, raw_body: bytes, timestamp: int) -> str:
    """Compute t=<ts>,v1=<hex> HMAC-SHA256 header over '{timestamp}.' + raw_body."""
    _validate_secret_and_body(secret, raw_body)
    if not _is_valid_int(timestamp) or timestamp < 0 or timestamp > MAX_INT64:
        raise ValueError("timestamp must be a non-negative 64-bit integer")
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
    _validate_secret_and_body(secret, raw_body)
    if (
        not _is_valid_int(tolerance_seconds)
        or tolerance_seconds < 0
        or tolerance_seconds > MAX_INT64
    ):
        raise ValueError("tolerance_seconds must be a non-negative 64-bit integer")
    if now is not None and (not _is_valid_int(now) or now < 0 or now > MAX_INT64):
        raise ValueError("now must be a non-negative 64-bit integer")
    if not isinstance(header_sig, str):
        raise SignatureError("Missing webhook signature header")
    if (
        len(header_sig) > _MAX_TIMESTAMPED_HEADER_LEN
        or not header_sig.isascii()
        or any(ch in header_sig for ch in _HEADER_FORBIDDEN_CHARS)
    ):
        raise SignatureError("Malformed timestamped signature header")
    if not header_sig.strip(" \t"):
        raise SignatureError("Missing webhook signature header")

    parts = [p.strip(" \t") for p in header_sig.split(",")]
    if len(parts) != 2 or any(not p or "=" not in p for p in parts):
        raise SignatureError("Malformed timestamped signature header")

    parsed: dict[str, str] = {}
    for part in parts:
        key, value = part.split("=", 1)
        key = key.strip(" \t")
        value = value.strip(" \t")
        if not key or not value or key in parsed:
            raise SignatureError("Malformed timestamped signature header")
        parsed[key] = value

    if set(parsed.keys()) != {"t", "v1"}:
        raise SignatureError("Malformed timestamped signature header")

    raw_ts = parsed["t"]
    v1_sig = parsed["v1"]
    if not (1 <= len(raw_ts) <= 19 and raw_ts.isascii() and raw_ts.isdigit()):
        raise SignatureError("Malformed timestamped signature header")
    if len(raw_ts) > 1 and raw_ts[0] == "0":
        raise SignatureError("Malformed timestamped signature header")

    ts = int(raw_ts)
    if ts > MAX_INT64:
        raise SignatureError("Malformed timestamped signature header")

    if not _is_valid_sha256_hex(v1_sig):
        raise SignatureError("Invalid webhook signature")

    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected = sign_raw_body(secret, signed_payload)
    if not hmac.compare_digest(v1_sig.encode("ascii"), expected.encode("ascii")):
        raise SignatureError("Invalid webhook signature")

    current_ts = int(time.time()) if now is None else now
    if abs(current_ts - ts) > tolerance_seconds:
        raise ReplayWindowError(
            f"Webhook timestamp {ts} outside +/-{tolerance_seconds}s replay window"
        )
    return ts


def validate_double_entry(debits_cents: list[int], credits_cents: list[int]) -> int:
    """Validate non-empty integer-cent debits equal credits within 64-bit signed bounds."""
    if not _is_int_sequence(debits_cents) or not _is_int_sequence(credits_cents):
        raise BalanceError("Journal debits and credits must be integer sequences")
    debits = list(debits_cents)
    credits = list(credits_cents)
    if not debits or not credits:
        raise BalanceError("Journal debits and credits must be non-empty")
    for v in debits + credits:
        if not _is_valid_int(v) or v < 0:
            raise BalanceError("Journal amounts must be non-negative integer cents")
        if v > MAX_INT64:
            raise BalanceError("Journal amount exceeds 64-bit signed integer bounds")
    total_debits = sum(debits)
    total_credits = sum(credits)
    if total_debits > MAX_INT64 or total_credits > MAX_INT64:
        raise BalanceError("Journal total exceeds 64-bit signed integer bounds")
    if total_debits != total_credits:
        raise BalanceError(
            f"Unbalanced journal entry: debits={total_debits} != credits={total_credits}"
        )
    return total_debits


def validate_batch_total(line_amounts_cents: list[int], stated_total_cents: int) -> None:
    """Ensure a non-empty settlement batch's stated 64-bit integer-cent total matches its lines."""
    if not _is_int_sequence(line_amounts_cents):
        raise BalanceError("Batch line amounts must be an integer sequence")
    lines = list(line_amounts_cents)
    if not lines:
        raise BalanceError("Batch line amounts must be non-empty")
    if not _is_valid_int(stated_total_cents) or any(
        not _is_valid_int(v) for v in lines
    ):
        raise BalanceError("Batch amounts must be integer cents")
    if not _is_int64(stated_total_cents) or any(not _is_int64(v) for v in lines):
        raise BalanceError("Batch amounts must fit within 64-bit signed integer bounds")
    computed = sum(lines)
    if not _is_int64(computed):
        raise BalanceError("Batch total exceeds 64-bit signed integer bounds")
    if computed != stated_total_cents:
        raise BalanceError(
            f"Batch total mismatch: computed={computed} != stated={stated_total_cents}"
        )


class IdempotentWebhookLedger:
    """SQLite-backed transactional webhook processor (PostgreSQL ON CONFLICT compatible)."""

    def __init__(self, db_path: str = ":memory:") -> None:
        resolved_path = os.fspath(db_path) if isinstance(db_path, os.PathLike) else db_path
        if (
            not isinstance(resolved_path, str)
            or not resolved_path.strip()
            or "\x00" in resolved_path
        ):
            raise ValueError("db_path must be a non-empty string or PathLike")
        self.conn = sqlite3.connect(
            resolved_path,
            timeout=_SQLITE_BUSY_TIMEOUT_MS / 1000.0,
        )
        self.conn.row_factory = sqlite3.Row
        self._closed: bool = False
        self._savepoint_seq: int = 0
        try:
            self._configure_connection(resolved_path)
            self._init_schema()
        except BaseException:
            self.close()
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("IdempotentWebhookLedger is closed")
        try:
            _ = self.conn.total_changes
        except sqlite3.ProgrammingError as exc:
            self._closed = True
            raise RuntimeError("IdempotentWebhookLedger is closed") from exc

    def _configure_connection(self, db_path: str) -> None:
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute(f"PRAGMA busy_timeout = {_SQLITE_BUSY_TIMEOUT_MS}")
        if db_path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = FULL")

    @contextmanager
    def _write_transaction(self) -> Iterator[None]:
        self._ensure_open()
        if self.conn.in_transaction:
            self._savepoint_seq += 1
            sp_name = f"sp_{self._savepoint_seq}"
            self.conn.execute(f"SAVEPOINT {sp_name}")
            try:
                yield
            except BaseException:
                if not self._closed:
                    try:
                        self.conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                        self.conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                    except sqlite3.ProgrammingError:
                        self._closed = True
                raise
            else:
                self.conn.execute(f"RELEASE SAVEPOINT {sp_name}")
        else:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                if not self._closed:
                    try:
                        self.conn.rollback()
                    except sqlite3.ProgrammingError:
                        self._closed = True
                raise
            else:
                self.conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection idempotently."""
        if not self._closed:
            try:
                self.conn.close()
            finally:
                self._closed = True

    def __enter__(self) -> IdempotentWebhookLedger:
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _init_schema(self) -> None:
        with self._write_transaction():
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_entries (
                    event_id TEXT PRIMARY KEY CHECK (length(trim(event_id)) > 0),
                    event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
                    amount_cents INTEGER NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS staged_events (
                    event_id TEXT PRIMARY KEY CHECK (length(trim(event_id)) > 0),
                    event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
                    amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0)
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dead_letter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE CHECK (length(trim(event_id)) > 0),
                    event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
                    raw_payload TEXT NOT NULL,
                    reason TEXT NOT NULL CHECK (length(trim(reason)) > 0)
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbound_writes (
                    idem_key TEXT PRIMARY KEY CHECK (length(trim(idem_key)) > 0),
                    state TEXT NOT NULL CHECK (
                        state IN ('in_flight', 'needs_reconciliation', 'completed')
                    ),
                    remote_id TEXT,
                    CHECK (
                        state != 'completed'
                        OR (remote_id IS NOT NULL AND length(trim(remote_id)) > 0)
                    )
                )
                """
            )

    def _checked_net_total(self) -> int:
        try:
            row = self.conn.execute(
                "SELECT COALESCE(SUM(amount_cents), 0) AS total FROM ledger_entries"
            ).fetchone()
        except sqlite3.OperationalError as exc:
            if "integer overflow" in str(exc).lower():
                raise BalanceError(
                    "Ledger net total exceeds 64-bit signed integer bounds"
                ) from exc
            raise
        total = int(row["total"])
        if not _is_int64(total):
            raise BalanceError("Ledger net total exceeds 64-bit signed integer bounds")
        return total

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
        self._ensure_open()
        if not isinstance(require_timestamp, bool):
            raise ValueError("require_timestamp must be a bool")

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
            payload = json.loads(
                raw_text,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_no_duplicate_object_pairs,
            )
        except PayloadValidationError:
            raise
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise PayloadValidationError("Webhook payload must be valid JSON") from exc

        if not isinstance(payload, dict):
            raise PayloadValidationError("Webhook payload must be a JSON object")

        event_id = _clean_non_empty_identifier(payload.get("id"))
        if event_id is None:
            raise PayloadValidationError("Webhook payload missing non-empty string 'id'")

        event_type = _clean_non_empty_identifier(payload.get("type"))
        if event_type is None:
            raise PayloadValidationError("Webhook payload missing non-empty string 'type'")

        amount_cents = payload.get("amount_cents")

        if event_type in SETTLED_EVENT_SIGNS:
            if not _is_valid_int(amount_cents) or amount_cents < 0:
                raise BalanceError("amount_cents must be a non-negative integer")
            if amount_cents > MAX_INT64:
                raise BalanceError("amount_cents exceeds 64-bit signed integer bounds")
            signed_amount = SETTLED_EVENT_SIGNS[event_type] * amount_cents
            with self._write_transaction():
                existing = self.conn.execute(
                    "SELECT 1 FROM ledger_entries WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if existing is not None:
                    return WebhookOutcome(
                        event_id=event_id,
                        event_type=event_type,
                        disposition=EventDisposition.DUPLICATE_SKIPPED,
                        reason="Duplicate event_id ignored by UNIQUE constraint",
                    )

                projected_total = self._checked_net_total() + signed_amount
                if not _is_int64(projected_total):
                    raise BalanceError(
                        "Ledger net total exceeds 64-bit signed integer bounds"
                    )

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
            if amount_cents > MAX_INT64:
                raise BalanceError("amount_cents exceeds 64-bit signed integer bounds")
            with self._write_transaction():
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

        with self._write_transaction():
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO dead_letter_events (event_id, event_type, raw_payload, reason)
                VALUES (?, ?, ?, ?)
                """,
                (event_id, event_type, raw_text, "Event type not on settled allowlist"),
            )
            if cur.rowcount == 0:
                return WebhookOutcome(
                    event_id=event_id,
                    event_type=event_type,
                    disposition=EventDisposition.DUPLICATE_SKIPPED,
                    reason="Duplicate dead-letter event_id ignored by UNIQUE constraint",
                )
            return WebhookOutcome(
                event_id=event_id,
                event_type=event_type,
                disposition=EventDisposition.DEAD_LETTERED,
                reason="Event type not on settled allowlist",
            )

    def net_total_cents(self) -> int:
        self._ensure_open()
        return self._checked_net_total()

    def recorded_entries(self) -> list[dict]:
        self._ensure_open()
        rows = self.conn.execute(
            "SELECT event_id, event_type, amount_cents FROM ledger_entries ORDER BY rowid ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def dead_letter_entries(self) -> list[dict]:
        self._ensure_open()
        rows = self.conn.execute(
            "SELECT id, event_id, event_type, raw_payload, reason "
            "FROM dead_letter_events ORDER BY id ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def _transition_to_reconciliation(self, idem_key: str) -> None:
        with self._write_transaction():
            self.conn.execute(
                """
                UPDATE outbound_writes
                SET state = ?, remote_id = NULL
                WHERE idem_key = ? AND state != ?
                """,
                (
                    SyncState.NEEDS_RECONCILIATION.value,
                    idem_key,
                    SyncState.COMPLETED.value,
                ),
            )

    def _complete_outbound_write(
        self,
        idem_key: str,
        remote_id: str,
    ) -> tuple[SyncState, str]:
        with self._write_transaction():
            cur = self.conn.execute(
                """
                UPDATE outbound_writes
                SET state = ?, remote_id = ?
                WHERE idem_key = ? AND state != ?
                """,
                (
                    SyncState.COMPLETED.value,
                    remote_id,
                    idem_key,
                    SyncState.COMPLETED.value,
                ),
            )
            if cur.rowcount > 0:
                return SyncState.COMPLETED, remote_id
            existing = self.conn.execute(
                "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
                (idem_key,),
            ).fetchone()
            if existing is None:
                raise RuntimeError(
                    f"Outbound write record for {idem_key!r} disappeared during completion"
                )
            existing_remote = _clean_non_empty_identifier(existing["remote_id"])
            if existing["state"] == SyncState.COMPLETED.value and existing_remote is not None:
                return SyncState.COMPLETED, existing_remote
            raise RuntimeError(
                f"Outbound write record for {idem_key!r} is in an invalid completed state"
            )

    def _reconcile_outbound_write(
        self,
        idem_key: str,
        lookup_fn: Callable[[str], Optional[str]],
    ) -> tuple[SyncState, Optional[str]]:
        try:
            existing_id = lookup_fn(idem_key)
        except Exception:
            existing_id = None

        clean_id = _clean_non_empty_identifier(existing_id)
        if clean_id is not None:
            return self._complete_outbound_write(idem_key, clean_id)

        with self._write_transaction():
            cur = self.conn.execute(
                """
                UPDATE outbound_writes
                SET state = ?, remote_id = NULL
                WHERE idem_key = ? AND state != ?
                """,
                (
                    SyncState.NEEDS_RECONCILIATION.value,
                    idem_key,
                    SyncState.COMPLETED.value,
                ),
            )
            if cur.rowcount == 0:
                existing = self.conn.execute(
                    "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
                    (idem_key,),
                ).fetchone()
                if existing is not None:
                    existing_remote = _clean_non_empty_identifier(existing["remote_id"])
                    if (
                        existing["state"] == SyncState.COMPLETED.value
                        and existing_remote is not None
                    ):
                        return SyncState.COMPLETED, existing_remote
        return SyncState.NEEDS_RECONCILIATION, None

    def execute_idempotent_remote_write(
        self,
        idem_key: str,
        create_fn: Callable[[str], str],
        lookup_fn: Callable[[str], Optional[str]],
    ) -> tuple[SyncState, Optional[str]]:
        """Prevent duplicate creates after timeouts or failures by reconciling remote state."""
        self._ensure_open()
        clean_key = _clean_non_empty_identifier(idem_key)
        if clean_key is None:
            raise ValueError("idem_key must be a non-empty string")
        if not callable(create_fn):
            raise TypeError("create_fn must be callable")
        if not callable(lookup_fn):
            raise TypeError("lookup_fn must be callable")

        existing_row: Optional[sqlite3.Row] = None
        with self._write_transaction():
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO outbound_writes (idem_key, state, remote_id)
                VALUES (?, ?, NULL)
                """,
                (clean_key, SyncState.IN_FLIGHT.value),
            )
            claimed = cur.rowcount == 1
            if not claimed:
                existing_row = self.conn.execute(
                    "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
                    (clean_key,),
                ).fetchone()

        if not claimed:
            if existing_row is not None and existing_row["state"] == SyncState.COMPLETED.value:
                existing_remote = _clean_non_empty_identifier(existing_row["remote_id"])
                if existing_remote is not None:
                    return SyncState.COMPLETED, existing_remote
            return self._reconcile_outbound_write(clean_key, lookup_fn)

        try:
            created_id = create_fn(clean_key)
        except TimeoutError:
            self._transition_to_reconciliation(clean_key)
            return self._reconcile_outbound_write(clean_key, lookup_fn)
        except BaseException:
            if not self._closed:
                try:
                    self._transition_to_reconciliation(clean_key)
                except RuntimeError:
                    pass
            raise

        clean_created_id = _clean_non_empty_identifier(created_id)
        if clean_created_id is None:
            self._transition_to_reconciliation(clean_key)
            raise ValueError("create_fn must return a non-empty remote_id")

        return self._complete_outbound_write(clean_key, clean_created_id)
