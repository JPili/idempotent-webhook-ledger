import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from typing import Optional

from webhook_ledger import (
    BalanceError,
    EventDisposition,
    IdempotentWebhookLedger,
    MAX_INT64,
    MIN_INT64,
    PayloadValidationError,
    ReplayWindowError,
    SignatureError,
    SyncState,
    sign_raw_body,
    sign_timestamped_body,
    validate_batch_total,
    validate_double_entry,
    verify_raw_signature,
    verify_timestamped_signature,
)

SECRET = b"whsec_demo_7a2c9e1f4b80"


def _signed(payload: dict, secret: bytes = SECRET) -> tuple[bytes, str]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return raw, sign_raw_body(secret, raw)


def _signed_raw(raw: bytes, secret: bytes = SECRET) -> tuple[bytes, str]:
    return raw, sign_raw_body(secret, raw)


def _mixed_case_hex(hex_digest: str) -> str:
    for idx, ch in enumerate(hex_digest):
        if "a" <= ch <= "f":
            return hex_digest[:idx] + ch.upper() + hex_digest[idx + 1 :]
    raise AssertionError("Expected at least one alphabetic hex character")


class TestIdempotentWebhookLedger(unittest.TestCase):
    def test_rejects_missing_or_tampered_signature_before_writing(self):
        with IdempotentWebhookLedger() as ledger:
            raw = b'{"id":"wh_001","type":"invoice.settled","amount_cents":8400}'

            with self.assertRaises(SignatureError):
                ledger.handle_webhook(SECRET, raw, "")

            with self.assertRaises(SignatureError):
                ledger.handle_webhook(SECRET, raw, "0" * 64)

            self.assertEqual(ledger.recorded_entries(), [])
            self.assertEqual(ledger.net_total_cents(), 0)

    def test_signature_checked_over_exact_raw_bytes_not_reserialized_json(self):
        with IdempotentWebhookLedger() as ledger:
            raw = b'{  "id": "wh_raw_1", "type": "invoice.settled", "amount_cents": 3200 }'
            sig = sign_raw_body(SECRET, raw)

            outcome = ledger.handle_webhook(SECRET, raw, sig)
            self.assertEqual(outcome.disposition, EventDisposition.RECORDED)
            self.assertEqual(ledger.net_total_cents(), 3200)

    def test_records_settled_invoices_and_credits_and_ignores_duplicates_and_open(self):
        with IdempotentWebhookLedger() as ledger:
            events = [
                {"id": "wh_201", "type": "invoice.settled", "amount_cents": 15000},
                {"id": "wh_202", "type": "invoice.settled", "amount_cents": 6200},
                {"id": "wh_203", "type": "credit_note.issued", "amount_cents": 2200},
                {"id": "wh_204", "type": "invoice.open", "amount_cents": 9500},
                {"id": "wh_201", "type": "invoice.settled", "amount_cents": 15000},
            ]

            outcomes = []
            for ev in events:
                raw, sig = _signed(ev)
                outcomes.append(ledger.handle_webhook(SECRET, raw, sig))

            self.assertEqual(
                [o.disposition for o in outcomes],
                [
                    EventDisposition.RECORDED,
                    EventDisposition.RECORDED,
                    EventDisposition.RECORDED,
                    EventDisposition.UNSETTLED_STAGED,
                    EventDisposition.DUPLICATE_SKIPPED,
                ],
            )
            self.assertEqual(ledger.net_total_cents(), 19000)
            self.assertEqual(len(ledger.recorded_entries()), 3)

    def test_unknown_event_types_routed_to_dead_letter_without_altering_balance(self):
        with IdempotentWebhookLedger() as ledger:
            raw, sig = _signed(
                {"id": "wh_unk", "type": "customer.metadata.updated", "amount_cents": 5000}
            )

            outcome = ledger.handle_webhook(SECRET, raw, sig)
            self.assertEqual(outcome.disposition, EventDisposition.DEAD_LETTERED)
            self.assertEqual(ledger.net_total_cents(), 0)
            self.assertEqual(len(ledger.dead_letter_entries()), 1)

    def test_double_entry_and_batch_total_invariants(self):
        self.assertEqual(validate_double_entry([25000], [21000, 4000]), 25000)
        with self.assertRaises(BalanceError):
            validate_double_entry([25000], [21000, 3500])

        validate_batch_total([10000, 4500, 3500], 18000)
        with self.assertRaises(BalanceError):
            validate_batch_total([10000, 4500, 3500], 18500)

    def test_timeout_write_reconciles_remote_state_instead_of_blind_retry(self):
        with IdempotentWebhookLedger() as ledger:
            create_calls = 0

            def flaky_create(key: str) -> str:
                nonlocal create_calls
                create_calls += 1
                raise TimeoutError("Upstream API timed out")

            def lookup_found(key: str) -> str:
                return f"ext_rec_{key}"

            state, remote_id = ledger.execute_idempotent_remote_write(
                "idem_sync_504", flaky_create, lookup_found
            )
            self.assertEqual(state, SyncState.COMPLETED)
            self.assertEqual(remote_id, "ext_rec_idem_sync_504")
            self.assertEqual(create_calls, 1)

            state2, remote_id2 = ledger.execute_idempotent_remote_write(
                "idem_sync_504", flaky_create, lookup_found
            )
            self.assertEqual(state2, SyncState.COMPLETED)
            self.assertEqual(remote_id2, "ext_rec_idem_sync_504")
            self.assertEqual(create_calls, 1)

    def test_timeout_write_awaits_reconciliation_when_remote_not_found_yet(self):
        with IdempotentWebhookLedger() as ledger:
            def timeout_create(_: str) -> str:
                raise TimeoutError("Network drop")

            state, remote_id = ledger.execute_idempotent_remote_write(
                "idem_sync_902", timeout_create, lambda _: None
            )
            self.assertEqual(state, SyncState.NEEDS_RECONCILIATION)
            self.assertIsNone(remote_id)

    def test_rejects_bool_as_int_and_invalid_amounts_everywhere(self):
        with self.assertRaises(BalanceError):
            validate_double_entry([True], [1])
        with self.assertRaises(BalanceError):
            validate_double_entry([0], [False])
        with self.assertRaises(BalanceError):
            validate_double_entry([-1], [-1])
        with self.assertRaises(BalanceError):
            validate_double_entry("100", [100])  # type: ignore[arg-type]
        with self.assertRaises(BalanceError):
            validate_double_entry([100], None)  # type: ignore[arg-type]

        with self.assertRaises(BalanceError):
            validate_batch_total([True, 100], 101)
        with self.assertRaises(BalanceError):
            validate_batch_total([1], True)
        with self.assertRaises(BalanceError):
            validate_batch_total([False], 0)
        with self.assertRaises(BalanceError):
            validate_batch_total("100", 100)  # type: ignore[arg-type]

        with IdempotentWebhookLedger() as ledger:
            for bad_payload in (
                {"id": "wh_bool_t", "type": "invoice.settled", "amount_cents": True},
                {"id": "wh_bool_f", "type": "invoice.settled", "amount_cents": False},
                {"id": "wh_neg", "type": "invoice.settled", "amount_cents": -1},
                {"id": "wh_float", "type": "invoice.settled", "amount_cents": 10.5},
                {"id": "wh_missing_amt", "type": "invoice.settled"},
                {"id": "wh_open_bool", "type": "invoice.open", "amount_cents": True},
                {"id": "wh_open_neg", "type": "invoice.open", "amount_cents": -1},
                {"id": "wh_open_float", "type": "invoice.open", "amount_cents": 2.0},
            ):
                raw, sig = _signed(bad_payload)
                with self.assertRaises(BalanceError):
                    ledger.handle_webhook(SECRET, raw, sig)

            self.assertEqual(ledger.recorded_entries(), [])
            self.assertEqual(ledger.net_total_cents(), 0)
            staged_count = ledger.conn.execute(
                "SELECT COUNT(*) AS c FROM staged_events"
            ).fetchone()["c"]
            self.assertEqual(staged_count, 0)

    def test_rejects_malformed_non_utf8_and_invalid_schema_payloads(self):
        with IdempotentWebhookLedger() as ledger:
            bad_sig_raw = b"{not-json"
            with self.assertRaises(SignatureError):
                ledger.handle_webhook(SECRET, bad_sig_raw, "0" * 64)

            malformed_cases = [
                b"\xff\xfe\xfd",
                b"{not-valid-json",
                b"[1,2,3]",
                b'"just-a-string"',
                b"null",
                json.dumps({"type": "invoice.settled", "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": None, "type": "invoice.settled", "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": 123, "type": "invoice.settled", "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": "   ", "type": "invoice.settled", "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": "wh_missing_type", "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": "wh_null_type", "type": None, "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": "wh_int_type", "type": 42, "amount_cents": 100}).encode("utf-8"),
                json.dumps({"id": "wh_blank_type", "type": " \t ", "amount_cents": 100}).encode("utf-8"),
            ]

            for raw in malformed_cases:
                signed_raw, sig = _signed_raw(raw)
                with self.assertRaises(PayloadValidationError) as ctx:
                    ledger.handle_webhook(SECRET, signed_raw, sig)
                self.assertIsInstance(ctx.exception, ValueError)

            self.assertEqual(ledger.recorded_entries(), [])
            self.assertEqual(ledger.net_total_cents(), 0)
            dead_count = ledger.conn.execute(
                "SELECT COUNT(*) AS c FROM dead_letter_events"
            ).fetchone()["c"]
            self.assertEqual(dead_count, 0)

    def test_duplicate_staged_invoice_open_reports_duplicate_skipped(self):
        with IdempotentWebhookLedger() as ledger:
            raw, sig = _signed({"id": "wh_open_1", "type": "invoice.open", "amount_cents": 4500})
            first = ledger.handle_webhook(SECRET, raw, sig)
            second = ledger.handle_webhook(SECRET, raw, sig)

            self.assertEqual(first.disposition, EventDisposition.UNSETTLED_STAGED)
            self.assertEqual(second.disposition, EventDisposition.DUPLICATE_SKIPPED)
            staged_count = ledger.conn.execute(
                "SELECT COUNT(*) AS c FROM staged_events"
            ).fetchone()["c"]
            self.assertEqual(staged_count, 1)

    def test_remote_write_reconciles_in_flight_and_needs_reconciliation_without_recreating(self):
        for seeded_state in (SyncState.IN_FLIGHT.value, SyncState.NEEDS_RECONCILIATION.value):
            with self.subTest(seeded_state=seeded_state):
                with IdempotentWebhookLedger() as ledger:
                    with ledger.conn:
                        ledger.conn.execute(
                            "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                            ("key_found", seeded_state),
                        )
                        ledger.conn.execute(
                            "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                            ("key_missing", seeded_state),
                        )
                        ledger.conn.execute(
                            "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                            ("key_timeout", seeded_state),
                        )

                    create_calls = 0

                    def fail_if_called(_: str) -> str:
                        nonlocal create_calls
                        create_calls += 1
                        raise AssertionError("create_fn must not be called during reconciliation")

                    def raise_timeout(_: str) -> Optional[str]:
                        raise TimeoutError("Lookup timed out")

                    s1, r1 = ledger.execute_idempotent_remote_write(
                        "key_found", fail_if_called, lambda k: f"remote_{k}"
                    )
                    self.assertEqual((s1, r1), (SyncState.COMPLETED, "remote_key_found"))

                    s2, r2 = ledger.execute_idempotent_remote_write(
                        "key_missing", fail_if_called, lambda _: None
                    )
                    self.assertEqual((s2, r2), (SyncState.NEEDS_RECONCILIATION, None))

                    s3, r3 = ledger.execute_idempotent_remote_write(
                        "key_timeout", fail_if_called, raise_timeout
                    )
                    self.assertEqual((s3, r3), (SyncState.NEEDS_RECONCILIATION, None))
                    self.assertEqual(create_calls, 0)

                    row_missing = ledger.conn.execute(
                        "SELECT state, remote_id FROM outbound_writes WHERE idem_key = 'key_missing'"
                    ).fetchone()
                    self.assertEqual(row_missing["state"], SyncState.NEEDS_RECONCILIATION.value)
                    self.assertIsNone(row_missing["remote_id"])

                    row_timeout = ledger.conn.execute(
                        "SELECT state, remote_id FROM outbound_writes WHERE idem_key = 'key_timeout'"
                    ).fetchone()
                    self.assertEqual(row_timeout["state"], SyncState.NEEDS_RECONCILIATION.value)
                    self.assertIsNone(row_timeout["remote_id"])

    def test_remote_write_timeout_with_failing_lookup_and_invalid_created_id(self):
        with IdempotentWebhookLedger() as ledger:
            with self.assertRaises(ValueError):
                ledger.execute_idempotent_remote_write("", lambda k: k, lambda _: None)
            with self.assertRaises(ValueError):
                ledger.execute_idempotent_remote_write("   ", lambda k: k, lambda _: None)

            def timeout_create(_: str) -> str:
                raise TimeoutError("Create timed out")

            def timeout_lookup(_: str) -> Optional[str]:
                raise TimeoutError("Lookup timed out")

            state, remote_id = ledger.execute_idempotent_remote_write(
                "key_double_timeout", timeout_create, timeout_lookup
            )
            self.assertEqual(state, SyncState.NEEDS_RECONCILIATION)
            self.assertIsNone(remote_id)

            for bad_id in ("", "   ", None, 123, "bad\x00id"):
                key = f"key_bad_{repr(bad_id)}"
                with self.assertRaises(ValueError):
                    ledger.execute_idempotent_remote_write(
                        key,
                        lambda _, val=bad_id: val,  # type: ignore[arg-type,return-value]
                        lambda _: None,
                    )
                row = ledger.conn.execute(
                    "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
                    (key,),
                ).fetchone()
                self.assertEqual(row["state"], SyncState.NEEDS_RECONCILIATION.value)
                self.assertIsNone(row["remote_id"])

    def test_remote_write_concurrent_claim_reconciles_without_calling_create(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "ledger.db")
            with IdempotentWebhookLedger(db_path) as ledger_a, IdempotentWebhookLedger(db_path) as ledger_b:
                with ledger_a.conn:
                    ledger_a.conn.execute(
                        "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, ?)",
                        ("race_key", SyncState.IN_FLIGHT.value, None),
                    )
                create_calls = 0

                def fail_create(_: str) -> str:
                    nonlocal create_calls
                    create_calls += 1
                    return "should_not_run"

                state, remote_id = ledger_b.execute_idempotent_remote_write(
                    "race_key", fail_create, lambda k: f"existing_{k}"
                )
                self.assertEqual(state, SyncState.COMPLETED)
                self.assertEqual(remote_id, "existing_race_key")
                self.assertEqual(create_calls, 0)

    def test_context_manager_and_idempotent_close(self):
        ledger = IdempotentWebhookLedger()
        raw, sig = _signed({"id": "wh_ctx_1", "type": "invoice.settled", "amount_cents": 500})
        with ledger as active:
            self.assertIs(active, ledger)
            active.handle_webhook(SECRET, raw, sig)
            self.assertEqual(active.net_total_cents(), 500)

        ledger.close()
        ledger.close()

        with self.assertRaises(RuntimeError):
            ledger.net_total_cents()
        with self.assertRaises(RuntimeError):
            ledger.recorded_entries()
        with self.assertRaises(RuntimeError):
            ledger.dead_letter_entries()
        with self.assertRaises(RuntimeError):
            ledger.handle_webhook(SECRET, raw, sig)
        with self.assertRaises(RuntimeError):
            ledger.execute_idempotent_remote_write("k_closed", lambda k: k, lambda _: None)
        with self.assertRaises(RuntimeError):
            with ledger:
                pass

        # Externally closed underlying connection also yields deterministic RuntimeError.
        ext_ledger = IdempotentWebhookLedger()
        ext_ledger.conn.close()
        with self.assertRaises(RuntimeError):
            ext_ledger.net_total_cents()
        ext_ledger.close()

    def test_timestamped_signature_replay_window_and_handle_webhook_mode(self):
        raw = b'{"id":"wh_ts_1","type":"invoice.settled","amount_cents":1200}'
        base_now = 1_700_000_500
        header = sign_timestamped_body(SECRET, raw, base_now - 60)

        verified_ts = verify_timestamped_signature(
            SECRET, raw, header, tolerance_seconds=300, now=base_now
        )
        self.assertEqual(verified_ts, base_now - 60)

        spaced_header = header.replace(",", ", ")
        self.assertEqual(
            verify_timestamped_signature(
                SECRET, raw, spaced_header, tolerance_seconds=300, now=base_now
            ),
            base_now - 60,
        )

        with self.assertRaises(ReplayWindowError):
            verify_timestamped_signature(
                SECRET, raw, header, tolerance_seconds=30, now=base_now
            )

        future_header = sign_timestamped_body(SECRET, raw, base_now + 400)
        with self.assertRaises(ReplayWindowError):
            verify_timestamped_signature(
                SECRET, raw, future_header, tolerance_seconds=300, now=base_now
            )

        tampered = sign_timestamped_body(b"wrong_secret", raw, base_now)
        with self.assertRaises(SignatureError) as sig_ctx:
            verify_timestamped_signature(
                SECRET, raw, tampered, tolerance_seconds=300, now=base_now
            )
        self.assertNotIsInstance(sig_ctx.exception, ReplayWindowError)

        for bad_header in ("", "v1=abc", "t=-5,v1=abc", "t=abc,v1=123", "t=100,v1=abc,extra=1"):
            with self.assertRaises(SignatureError):
                verify_timestamped_signature(SECRET, raw, bad_header, now=100)

        with self.assertRaises(ValueError):
            sign_timestamped_body(SECRET, raw, True)
        with self.assertRaises(ValueError):
            sign_timestamped_body(SECRET, raw, -1)
        with self.assertRaises(ValueError):
            verify_timestamped_signature(SECRET, raw, header, tolerance_seconds=True, now=base_now)

        with IdempotentWebhookLedger() as ledger:
            with self.assertRaises(SignatureError):
                ledger.handle_webhook(SECRET, raw, header, require_timestamp=False)

            outcome = ledger.handle_webhook(
                SECRET,
                raw,
                header,
                require_timestamp=True,
                tolerance_seconds=300,
                now=base_now,
            )
            self.assertEqual(outcome.disposition, EventDisposition.RECORDED)
            self.assertEqual(ledger.net_total_cents(), 1200)

            raw2 = b'{"id":"wh_ts_2","type":"invoice.settled","amount_cents":500}'
            expired_header = sign_timestamped_body(SECRET, raw2, base_now - 301)
            with self.assertRaises(ReplayWindowError):
                ledger.handle_webhook(
                    SECRET,
                    raw2,
                    expired_header,
                    require_timestamp=True,
                    tolerance_seconds=300,
                    now=base_now,
                )
            self.assertEqual(ledger.net_total_cents(), 1200)

    def test_rejects_empty_or_non_bytes_secret_and_non_bytes_body(self):
        raw = b'{"id":"wh_sec_1","type":"invoice.settled","amount_cents":100}'
        valid_sig = sign_raw_body(SECRET, raw)
        valid_ts = sign_timestamped_body(SECRET, raw, 1000)

        for bad_secret in (b"", "whsec_str", None, 12345, bytearray(b"whsec_ba")):
            with self.subTest(bad_secret=bad_secret):
                with self.assertRaises(ValueError):
                    sign_raw_body(bad_secret, raw)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    verify_raw_signature(bad_secret, raw, valid_sig)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    sign_timestamped_body(bad_secret, raw, 1000)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    verify_timestamped_signature(
                        bad_secret, raw, valid_ts, now=1000  # type: ignore[arg-type]
                    )
                with IdempotentWebhookLedger() as ledger:
                    with self.assertRaises(ValueError):
                        ledger.handle_webhook(bad_secret, raw, valid_sig)  # type: ignore[arg-type]

        for bad_body in (None, "{}", bytearray(b"{}"), 42):
            with self.subTest(bad_body=bad_body):
                with self.assertRaises(ValueError):
                    sign_raw_body(SECRET, bad_body)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    verify_raw_signature(SECRET, bad_body, valid_sig)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    sign_timestamped_body(SECRET, bad_body, 1000)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    verify_timestamped_signature(
                        SECRET, bad_body, valid_ts, now=1000  # type: ignore[arg-type]
                    )

    def test_signature_verifiers_reject_malformed_non_ascii_mixed_case_and_length_attacks(self):
        raw = b'{"id":"wh_sig_hard","type":"invoice.settled","amount_cents":250}'
        valid_raw = sign_raw_body(SECRET, raw)
        base_now = 1_700_000_500
        valid_ts = sign_timestamped_body(SECRET, raw, base_now)
        valid_v1 = valid_ts.split("v1=", 1)[1]

        # Valid ASCII OWS around raw signature succeeds.
        verify_raw_signature(SECRET, raw, f"  {valid_raw}\t")

        raw_attacks = [
            None,
            123,
            "",
            "   ",
            "é" * 64,
            "a" * 63 + "é",
            valid_raw + "\u00a0",
            valid_raw.upper(),
            _mixed_case_hex(valid_raw),
            valid_raw[:63],
            valid_raw[:32],
            valid_raw + "0",
            "a" * 10000,
            valid_raw + "\n",
            valid_raw + "\r\n",
            valid_raw + "\x00",
            f"sha256={valid_raw}",
            "g" * 64,
        ]
        for bad in raw_attacks:
            with self.subTest(raw_attack=repr(bad)[:40]):
                with self.assertRaises(SignatureError):
                    verify_raw_signature(SECRET, raw, bad)  # type: ignore[arg-type]

        # Reversed t/v1 order and exact boundary tolerance succeed.
        self.assertEqual(
            verify_timestamped_signature(
                SECRET, raw, f"v1={valid_v1}, t={base_now}", tolerance_seconds=300, now=base_now
            ),
            base_now,
        )
        edge_past = sign_timestamped_body(SECRET, raw, base_now - 300)
        edge_future = sign_timestamped_body(SECRET, raw, base_now + 300)
        self.assertEqual(
            verify_timestamped_signature(SECRET, raw, edge_past, tolerance_seconds=300, now=base_now),
            base_now - 300,
        )
        self.assertEqual(
            verify_timestamped_signature(SECRET, raw, edge_future, tolerance_seconds=300, now=base_now),
            base_now + 300,
        )
        # Default now=None uses wall-clock time cleanly.
        wall_now = int(time.time())
        wall_header = sign_timestamped_body(SECRET, raw, wall_now)
        self.assertEqual(
            verify_timestamped_signature(SECRET, raw, wall_header, tolerance_seconds=60),
            wall_now,
        )

        # Forged signature with expired timestamp raises base SignatureError (HMAC checked first).
        forged_expired = sign_timestamped_body(b"wrong_secret", raw, base_now - 1000)
        with self.assertRaises(SignatureError) as forged_ctx:
            verify_timestamped_signature(
                SECRET, raw, forged_expired, tolerance_seconds=300, now=base_now
            )
        self.assertNotIsInstance(forged_ctx.exception, ReplayWindowError)

        ts_attacks = [
            None,
            123,
            "",
            "   ",
            f"t={base_now},v1={'é' * 64}",
            f"t=١٧٠٠٠٠٠٥٠٠,v1={valid_v1}",
            f"t={base_now},v1={valid_v1.upper()}",
            f"t={base_now},v1={_mixed_case_hex(valid_v1)}",
            f"t={base_now},v1={valid_v1[:63]}",
            f"t={base_now},v1={valid_v1}0",
            f"t={base_now},v1={'a' * 1000}",
            f"t={'9' * 5000},v1={valid_v1}",
            f"t={MAX_INT64 + 1},v1={valid_v1}",
            f"t=0{base_now},v1={valid_v1}",
            f"t=+100,v1={valid_v1}",
            f"t=1_000,v1={valid_v1}",
            f"t={base_now},v1={valid_v1}\r\n",
            f"t={base_now},v1={valid_v1}\x00",
            f"t={base_now},v1={valid_v1}\u00a0",
            f"t={base_now},t={base_now}",
            f"t={base_now},v1={valid_v1},",
            f"t={base_now},v1={valid_v1},v1={valid_v1}",
        ]
        for bad in ts_attacks:
            with self.subTest(ts_attack=repr(bad)[:45]):
                with self.assertRaises(SignatureError) as ctx:
                    verify_timestamped_signature(
                        SECRET, raw, bad, tolerance_seconds=300, now=base_now  # type: ignore[arg-type]
                    )
                self.assertNotIsInstance(ctx.exception, ReplayWindowError)

        # Invalid numeric/boolean options raise ValueError cleanly.
        with self.assertRaises(ValueError):
            sign_timestamped_body(SECRET, raw, MAX_INT64 + 1)
        with self.assertRaises(ValueError):
            verify_timestamped_signature(SECRET, raw, valid_ts, tolerance_seconds=-1, now=base_now)
        with self.assertRaises(ValueError):
            verify_timestamped_signature(SECRET, raw, valid_ts, now=-1)
        with self.assertRaises(ValueError):
            verify_timestamped_signature(SECRET, raw, valid_ts, now=True)
        with IdempotentWebhookLedger() as ledger:
            with self.assertRaises(ValueError):
                ledger.handle_webhook(
                    SECRET, raw, valid_ts, require_timestamp="false"  # type: ignore[arg-type]
                )

    def test_rejects_json_nan_infinity_duplicate_keys_and_deep_nesting(self):
        with IdempotentWebhookLedger() as ledger:
            adversarial_payloads = [
                b'{"id":"wh_nan","type":"invoice.settled","amount_cents":NaN}',
                b'{"id":"wh_inf","type":"invoice.settled","amount_cents":Infinity}',
                b'{"id":"wh_ninf","type":"invoice.settled","amount_cents":-Infinity}',
                b'{"id":"wh_unk_nan","type":"unknown.event","meta":{"score":NaN}}',
                b'{"id":"wh_dup","type":"invoice.settled","amount_cents":100,"amount_cents":999}',
                b'{"id":"wh_nul\x00","type":"invoice.settled","amount_cents":100}',
                b'{"id":"wh_nul2","type":"invoice.settled\\u0000","amount_cents":100}',
                b'{"id":"wh_big","type":"invoice.settled","amount_cents":' + b"9" * 5000 + b"}",
                b"{" * 1500 + b"}" * 1500,
            ]
            for raw in adversarial_payloads:
                with self.subTest(payload=raw[:60]):
                    signed_raw, sig = _signed_raw(raw)
                    with self.assertRaises(PayloadValidationError):
                        ledger.handle_webhook(SECRET, signed_raw, sig)

            self.assertEqual(ledger.recorded_entries(), [])
            self.assertEqual(ledger.dead_letter_entries(), [])
            self.assertEqual(ledger.net_total_cents(), 0)

    def test_enforces_int64_bounds_on_webhook_amounts_and_ledger_aggregates(self):
        with IdempotentWebhookLedger() as ledger:
            for ev_type in ("invoice.settled", "credit_note.issued", "invoice.open"):
                raw, sig = _signed(
                    {"id": f"wh_over_{ev_type}", "type": ev_type, "amount_cents": MAX_INT64 + 1}
                )
                with self.assertRaises(BalanceError):
                    ledger.handle_webhook(SECRET, raw, sig)

            # Max positive int64 records cleanly; retrying same id returns DUPLICATE_SKIPPED.
            raw_max, sig_max = _signed(
                {"id": "wh_max_1", "type": "invoice.settled", "amount_cents": MAX_INT64}
            )
            first = ledger.handle_webhook(SECRET, raw_max, sig_max)
            self.assertEqual(first.disposition, EventDisposition.RECORDED)
            self.assertEqual(ledger.net_total_cents(), MAX_INT64)

            retry = ledger.handle_webhook(SECRET, raw_max, sig_max)
            self.assertEqual(retry.disposition, EventDisposition.DUPLICATE_SKIPPED)
            self.assertEqual(ledger.net_total_cents(), MAX_INT64)

            # Adding +1 cent would overflow SQLite int64 aggregate -> rejected & rolled back.
            raw_plus1, sig_plus1 = _signed(
                {"id": "wh_max_over", "type": "invoice.settled", "amount_cents": 1}
            )
            with self.assertRaises(BalanceError):
                ledger.handle_webhook(SECRET, raw_plus1, sig_plus1)
            self.assertEqual(ledger.net_total_cents(), MAX_INT64)
            self.assertEqual(len(ledger.recorded_entries()), 1)

            # Credit note bringing total back down succeeds.
            raw_credit, sig_credit = _signed(
                {"id": "wh_credit_100", "type": "credit_note.issued", "amount_cents": 100}
            )
            self.assertEqual(
                ledger.handle_webhook(SECRET, raw_credit, sig_credit).disposition,
                EventDisposition.RECORDED,
            )
            self.assertEqual(ledger.net_total_cents(), MAX_INT64 - 100)

        # Negative aggregate boundary (MIN_INT64 exact succeeds; MIN_INT64 - 1 rejected).
        with IdempotentWebhookLedger() as neg_ledger:
            r1, s1 = _signed(
                {"id": "wh_neg_1", "type": "credit_note.issued", "amount_cents": MAX_INT64}
            )
            r2, s2 = _signed(
                {"id": "wh_neg_2", "type": "credit_note.issued", "amount_cents": 1}
            )
            r3, s3 = _signed(
                {"id": "wh_neg_over", "type": "credit_note.issued", "amount_cents": 1}
            )
            self.assertEqual(
                neg_ledger.handle_webhook(SECRET, r1, s1).disposition,
                EventDisposition.RECORDED,
            )
            self.assertEqual(
                neg_ledger.handle_webhook(SECRET, r2, s2).disposition,
                EventDisposition.RECORDED,
            )
            self.assertEqual(neg_ledger.net_total_cents(), MIN_INT64)
            with self.assertRaises(BalanceError):
                neg_ledger.handle_webhook(SECRET, r3, s3)
            self.assertEqual(neg_ledger.net_total_cents(), MIN_INT64)

        # Out-of-band SQLite aggregate overflow raises BalanceError instead of OperationalError.
        with IdempotentWebhookLedger() as oob_ledger:
            with oob_ledger.conn:
                oob_ledger.conn.execute(
                    "INSERT INTO ledger_entries (event_id, event_type, amount_cents) VALUES (?, ?, ?)",
                    ("oob_1", "invoice.settled", MAX_INT64),
                )
                oob_ledger.conn.execute(
                    "INSERT INTO ledger_entries (event_id, event_type, amount_cents) VALUES (?, ?, ?)",
                    ("oob_2", "invoice.settled", 1),
                )
            with self.assertRaises(BalanceError):
                oob_ledger.net_total_cents()

    def test_validate_double_entry_and_batch_total_boundary_edge_cases(self):
        # Exact int64 boundaries, tuples, and zero-value balanced entry succeed.
        self.assertEqual(validate_double_entry([0], [0]), 0)
        self.assertEqual(validate_double_entry((100, 200), (300,)), 300)
        self.assertEqual(validate_double_entry([MAX_INT64], [MAX_INT64]), MAX_INT64)
        validate_batch_total([15000, 6200, -2200], 19000)
        validate_batch_total([-5000, 2000], -3000)
        validate_batch_total([MAX_INT64], MAX_INT64)
        validate_batch_total([MIN_INT64], MIN_INT64)

        # Empty sequences rejected on both validators.
        for debits, credits in (([], []), ([], [0]), ([0], [])):
            with self.assertRaises(BalanceError):
                validate_double_entry(debits, credits)
        for stated in (0, 100):
            with self.assertRaises(BalanceError):
                validate_batch_total([], stated)

        # Floats, binary views, sets, and generators rejected.
        for bad_seq in (
            [100.0],
            [float("nan")],
            [float("inf")],
            b"abc",
            bytearray(b"abc"),
            memoryview(b"abc"),
            {100},
            (x for x in [100]),
        ):
            with self.assertRaises(BalanceError):
                validate_double_entry(bad_seq, [100])  # type: ignore[arg-type]
            with self.assertRaises(BalanceError):
                validate_batch_total(bad_seq, 100)  # type: ignore[arg-type]
        with self.assertRaises(BalanceError):
            validate_batch_total([100], 100.0)  # type: ignore[arg-type]

        # 64-bit integer bounds enforced on items and aggregates.
        with self.assertRaises(BalanceError):
            validate_double_entry([MAX_INT64 + 1], [MAX_INT64 + 1])
        with self.assertRaises(BalanceError):
            validate_double_entry([MAX_INT64, 1], [MAX_INT64, 1])
        with self.assertRaises(BalanceError):
            validate_batch_total([MAX_INT64 + 1], MAX_INT64 + 1)
        with self.assertRaises(BalanceError):
            validate_batch_total([MIN_INT64 - 1], MIN_INT64 - 1)
        with self.assertRaises(BalanceError):
            validate_batch_total([MAX_INT64, 1], MAX_INT64 + 1)
        with self.assertRaises(BalanceError):
            validate_batch_total([MAX_INT64, 1], 0)
        with self.assertRaises(BalanceError):
            validate_batch_total([MIN_INT64, -1], 0)

    def test_remote_write_non_timeout_exceptions_transition_out_of_in_flight_and_reconcile_on_retry(self):
        exc_cases = [
            ("conn_err", ConnectionError("Connection reset by peer")),
            ("os_err", OSError("Broken pipe")),
            ("rt_err", RuntimeError("Unexpected 502 gateway failure")),
        ]
        with IdempotentWebhookLedger() as ledger:
            for key, exc in exc_cases:
                with self.subTest(key=key, exc_type=type(exc).__name__):
                    create_calls = 0

                    def failing_create(_: str, err: BaseException = exc) -> str:
                        nonlocal create_calls
                        create_calls += 1
                        raise err

                    with self.assertRaises(type(exc)):
                        ledger.execute_idempotent_remote_write(
                            key, failing_create, lambda _: None
                        )

                    # Row must NOT remain orphaned in IN_FLIGHT.
                    row = ledger.conn.execute(
                        "SELECT state, remote_id FROM outbound_writes WHERE idem_key = ?",
                        (key,),
                    ).fetchone()
                    self.assertEqual(row["state"], SyncState.NEEDS_RECONCILIATION.value)
                    self.assertIsNone(row["remote_id"])
                    self.assertEqual(create_calls, 1)

                    # Retry reconciles via lookup_fn without invoking create_fn again.
                    state, remote_id = ledger.execute_idempotent_remote_write(
                        key, failing_create, lambda k: f"recovered_{k}"
                    )
                    self.assertEqual(state, SyncState.COMPLETED)
                    self.assertEqual(remote_id, f"recovered_{key}")
                    self.assertEqual(create_calls, 1)

    def test_remote_write_idem_key_normalization_callables_and_lookup_edge_cases(self):
        with IdempotentWebhookLedger() as ledger:
            for bad_key in ("", "   ", "\t\n", None, 123, "bad\x00key"):
                with self.assertRaises(ValueError):
                    ledger.execute_idempotent_remote_write(
                        bad_key, lambda k: k, lambda _: None  # type: ignore[arg-type]
                    )

            with self.assertRaises(TypeError):
                ledger.execute_idempotent_remote_write(
                    "k_bad_create", None, lambda _: None  # type: ignore[arg-type]
                )
            with self.assertRaises(TypeError):
                ledger.execute_idempotent_remote_write(
                    "k_bad_lookup", lambda k: k, None  # type: ignore[arg-type]
                )

            # None of the rejected calls should have created rows.
            count = ledger.conn.execute("SELECT COUNT(*) AS c FROM outbound_writes").fetchone()["c"]
            self.assertEqual(count, 0)

            # Whitespace-padded idem_key normalizes to the same row and stripped key.
            seen_keys: list[str] = []

            def record_create(k: str) -> str:
                seen_keys.append(k)
                return f"  ext_{k}  "

            s1, r1 = ledger.execute_idempotent_remote_write(
                "  idem_norm_1  ", record_create, lambda _: None
            )
            s2, r2 = ledger.execute_idempotent_remote_write(
                "idem_norm_1", record_create, lambda _: None
            )
            self.assertEqual((s1, r1), (SyncState.COMPLETED, "ext_idem_norm_1"))
            self.assertEqual((s2, r2), (SyncState.COMPLETED, "ext_idem_norm_1"))
            self.assertEqual(seen_keys, ["idem_norm_1"])

            # Lookup edge cases on NEEDS_RECONCILIATION row.
            with ledger.conn:
                ledger.conn.execute(
                    "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                    ("k_lookup_edges", SyncState.NEEDS_RECONCILIATION.value),
                )

            for bad_lookup_val in (None, "", "   ", 123, True, "bad\x00remote"):
                s, r = ledger.execute_idempotent_remote_write(
                    "k_lookup_edges",
                    lambda _: (_ for _ in ()).throw(AssertionError("must not create")),
                    lambda _, v=bad_lookup_val: v,  # type: ignore[arg-type,return-value]
                )
                self.assertEqual((s, r), (SyncState.NEEDS_RECONCILIATION, None))

            # Lookup returning spaced valid string trims and completes cleanly.
            s_ok, r_ok = ledger.execute_idempotent_remote_write(
                "k_lookup_edges",
                lambda _: (_ for _ in ()).throw(AssertionError("must not create")),
                lambda _: "  ext_trimmed_ok  ",
            )
            self.assertEqual((s_ok, r_ok), (SyncState.COMPLETED, "ext_trimmed_ok"))

    def test_remote_write_concurrent_threads_and_monotonic_completed_state(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "concurrent_ledger.db"

            # Part 1: Monotonicity - slow reconciler returning None or stale id cannot downgrade COMPLETED.
            with IdempotentWebhookLedger(db_path) as ledger_a, IdempotentWebhookLedger(db_path) as ledger_b:
                with ledger_a.conn:
                    ledger_a.conn.execute(
                        "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                        ("mono_key", SyncState.IN_FLIGHT.value),
                    )

                def racing_lookup_returns_none(_: str) -> Optional[str]:
                    with ledger_a.conn:
                        ledger_a.conn.execute(
                            "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                            (SyncState.COMPLETED.value, "ext_winner", "mono_key"),
                        )
                    return None

                state, remote_id = ledger_b.execute_idempotent_remote_write(
                    "mono_key",
                    lambda _: "must_not_run",
                    racing_lookup_returns_none,
                )
                self.assertEqual((state, remote_id), (SyncState.COMPLETED, "ext_winner"))

                row = ledger_a.conn.execute(
                    "SELECT state, remote_id FROM outbound_writes WHERE idem_key = 'mono_key'"
                ).fetchone()
                self.assertEqual(row["state"], SyncState.COMPLETED.value)
                self.assertEqual(row["remote_id"], "ext_winner")

                # Second monotonicity case: slow reconciler returns a different id after COMPLETED.
                with ledger_a.conn:
                    ledger_a.conn.execute(
                        "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                        ("mono_key_2", SyncState.IN_FLIGHT.value),
                    )

                def racing_lookup_returns_stale_id(_: str) -> Optional[str]:
                    with ledger_a.conn:
                        ledger_a.conn.execute(
                            "UPDATE outbound_writes SET state = ?, remote_id = ? WHERE idem_key = ?",
                            (SyncState.COMPLETED.value, "ext_first_winner", "mono_key_2"),
                        )
                    return "ext_stale_other"

                state2, remote_id2 = ledger_b.execute_idempotent_remote_write(
                    "mono_key_2",
                    lambda _: "must_not_run",
                    racing_lookup_returns_stale_id,
                )
                self.assertEqual((state2, remote_id2), (SyncState.COMPLETED, "ext_first_winner"))
                row2 = ledger_a.conn.execute(
                    "SELECT state, remote_id FROM outbound_writes WHERE idem_key = 'mono_key_2'"
                ).fetchone()
                self.assertEqual(row2["remote_id"], "ext_first_winner")

            # Part 2: 6 concurrent threads racing on the same idem_key across separate connections.
            workers = 6
            barrier = threading.Barrier(workers)
            create_lock = threading.Lock()
            remote_store: dict[str, str] = {}
            create_count = 0
            results: list[tuple[SyncState, Optional[str]]] = []
            errors: list[BaseException] = []
            results_lock = threading.Lock()

            def thread_create(k: str) -> str:
                nonlocal create_count
                with create_lock:
                    create_count += 1
                    rid = f"ext_thread_{k}"
                    remote_store[k] = rid
                    return rid

            def thread_lookup(k: str) -> Optional[str]:
                with create_lock:
                    return remote_store.get(k)

            def worker() -> None:
                try:
                    with IdempotentWebhookLedger(db_path) as local_ledger:
                        barrier.wait(timeout=5.0)
                        outcome = local_ledger.execute_idempotent_remote_write(
                            "thread_race_key", thread_create, thread_lookup
                        )
                        with results_lock:
                            results.append(outcome)
                except BaseException as exc:
                    with results_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(workers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(results), workers)
            self.assertEqual(create_count, 1)

            # Follow-up reconciliation converges deterministically to COMPLETED without recreating.
            with IdempotentWebhookLedger(db_path) as verifier_ledger:
                final_state, final_id = verifier_ledger.execute_idempotent_remote_write(
                    "thread_race_key", thread_create, thread_lookup
                )
                self.assertEqual((final_state, final_id), (SyncState.COMPLETED, "ext_thread_thread_race_key"))
                self.assertEqual(create_count, 1)

    def test_sqlite_pragmas_check_constraints_pathlike_and_dead_letter_hygiene(self):
        for bad_path in ("", "   ", "bad\x00.db", None, 123):
            with self.assertRaises(ValueError):
                IdempotentWebhookLedger(bad_path)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "integrity.db"
            with IdempotentWebhookLedger(db_path) as ledger:
                fk = ledger.conn.execute("PRAGMA foreign_keys").fetchone()[0]
                bt = ledger.conn.execute("PRAGMA busy_timeout").fetchone()[0]
                jm = str(ledger.conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                sync = ledger.conn.execute("PRAGMA synchronous").fetchone()[0]
                self.assertEqual(fk, 1)
                self.assertEqual(bt, 5000)
                self.assertEqual(jm, "wal")
                self.assertEqual(sync, 2)

                # CHECK constraints reject corrupt outbound states at DB layer.
                with self.assertRaises(sqlite3.IntegrityError):
                    with ledger.conn:
                        ledger.conn.execute(
                            "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                            ("bad_state", "bogus"),
                        )
                with self.assertRaises(sqlite3.IntegrityError):
                    with ledger.conn:
                        ledger.conn.execute(
                            "INSERT INTO outbound_writes (idem_key, state, remote_id) VALUES (?, ?, NULL)",
                            ("completed_no_id", SyncState.COMPLETED.value),
                        )

                # Dead-letter events are deduplicated by UNIQUE(event_id) on provider retries.
                raw_unk, sig_unk = _signed({"id": "wh_dlq_1", "type": "subscription.paused"})
                raw_unk_ws, sig_unk_ws = _signed({"id": "  wh_dlq_1  ", "type": "subscription.paused"})
                o1 = ledger.handle_webhook(SECRET, raw_unk, sig_unk)
                o2 = ledger.handle_webhook(SECRET, raw_unk_ws, sig_unk_ws)
                self.assertEqual(o1.disposition, EventDisposition.DEAD_LETTERED)
                self.assertEqual(o2.disposition, EventDisposition.DUPLICATE_SKIPPED)
                dlq = ledger.dead_letter_entries()
                self.assertEqual(len(dlq), 1)
                self.assertEqual(dlq[0]["event_id"], "wh_dlq_1")
                self.assertEqual(dlq[0]["event_type"], "subscription.paused")

                # Concurrent webhook deliveries on same event_id record exactly once.
                raw_conc, sig_conc = _signed(
                    {"id": "wh_conc_1", "type": "invoice.settled", "amount_cents": 5000}
                )
                conc_barrier = threading.Barrier(4)
                conc_outcomes: list[EventDisposition] = []
                conc_errors: list[BaseException] = []
                conc_lock = threading.Lock()

                def deliver() -> None:
                    try:
                        with IdempotentWebhookLedger(db_path) as worker_ledger:
                            conc_barrier.wait(timeout=5.0)
                            res = worker_ledger.handle_webhook(SECRET, raw_conc, sig_conc)
                            with conc_lock:
                                conc_outcomes.append(res.disposition)
                    except BaseException as exc:
                        with conc_lock:
                            conc_errors.append(exc)

                conc_threads = [threading.Thread(target=deliver) for _ in range(4)]
                for t in conc_threads:
                    t.start()
                for t in conc_threads:
                    t.join(timeout=10.0)
                self.assertEqual(conc_errors, [])
                self.assertEqual(conc_outcomes.count(EventDisposition.RECORDED), 1)
                self.assertEqual(conc_outcomes.count(EventDisposition.DUPLICATE_SKIPPED), 3)
                self.assertEqual(ledger.net_total_cents(), 5000)

                # Nested SAVEPOINT atomicity preserves caller's outer transaction on rollback.
                ledger.conn.execute("BEGIN")
                ledger.conn.execute(
                    "INSERT INTO ledger_entries (event_id, event_type, amount_cents) VALUES (?, ?, ?)",
                    ("outer_1", "invoice.settled", MAX_INT64 - 5000),
                )
                raw_over, sig_over = _signed(
                    {"id": "nested_over", "type": "invoice.settled", "amount_cents": 1}
                )
                with self.assertRaises(BalanceError):
                    ledger.handle_webhook(SECRET, raw_over, sig_over)
                ledger.conn.commit()
                self.assertEqual(ledger.net_total_cents(), MAX_INT64)
                self.assertEqual(len(ledger.recorded_entries()), 2)

            # Persistence across close/reopen preserves idempotency and balances.
            with IdempotentWebhookLedger(db_path) as reopened:
                self.assertEqual(reopened.net_total_cents(), MAX_INT64)
                self.assertEqual(len(reopened.recorded_entries()), 2)
                self.assertEqual(len(reopened.dead_letter_entries()), 1)
                dup = reopened.handle_webhook(SECRET, raw_conc, sig_conc)
                self.assertEqual(dup.disposition, EventDisposition.DUPLICATE_SKIPPED)


if __name__ == "__main__":
    unittest.main()
