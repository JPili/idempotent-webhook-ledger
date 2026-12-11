import json
import os
import sqlite3
import tempfile
import unittest
from typing import Optional

from webhook_ledger import (
    BalanceError,
    EventDisposition,
    IdempotentWebhookLedger,
    PayloadValidationError,
    ReplayWindowError,
    SignatureError,
    SyncState,
    sign_raw_body,
    sign_timestamped_body,
    validate_batch_total,
    validate_double_entry,
    verify_timestamped_signature,
)

SECRET = b"whsec_demo_7a2c9e1f4b80"


def _signed(payload: dict, secret: bytes = SECRET) -> tuple[bytes, str]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return raw, sign_raw_body(secret, raw)


def _signed_raw(raw: bytes, secret: bytes = SECRET) -> tuple[bytes, str]:
    return raw, sign_raw_body(secret, raw)


class TestIdempotentWebhookLedger(unittest.TestCase):
    def test_rejects_missing_or_tampered_signature_before_writing(self):
        ledger = IdempotentWebhookLedger()
        raw = b'{"id":"wh_001","type":"invoice.settled","amount_cents":8400}'

        with self.assertRaises(SignatureError):
            ledger.handle_webhook(SECRET, raw, "")

        with self.assertRaises(SignatureError):
            ledger.handle_webhook(SECRET, raw, "0" * 64)

        self.assertEqual(ledger.recorded_entries(), [])
        self.assertEqual(ledger.net_total_cents(), 0)

    def test_signature_checked_over_exact_raw_bytes_not_reserialized_json(self):
        ledger = IdempotentWebhookLedger()
        raw = b'{  "id": "wh_raw_1", "type": "invoice.settled", "amount_cents": 3200 }'
        sig = sign_raw_body(SECRET, raw)

        outcome = ledger.handle_webhook(SECRET, raw, sig)
        self.assertEqual(outcome.disposition, EventDisposition.RECORDED)
        self.assertEqual(ledger.net_total_cents(), 3200)

    def test_records_settled_invoices_and_credits_and_ignores_duplicates_and_open(self):
        ledger = IdempotentWebhookLedger()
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
        ledger = IdempotentWebhookLedger()
        raw, sig = _signed(
            {"id": "wh_unk", "type": "customer.metadata.updated", "amount_cents": 5000}
        )

        outcome = ledger.handle_webhook(SECRET, raw, sig)
        self.assertEqual(outcome.disposition, EventDisposition.DEAD_LETTERED)
        self.assertEqual(ledger.net_total_cents(), 0)

    def test_double_entry_and_batch_total_invariants(self):
        self.assertEqual(validate_double_entry([25000], [21000, 4000]), 25000)
        with self.assertRaises(BalanceError):
            validate_double_entry([25000], [21000, 3500])

        validate_batch_total([10000, 4500, 3500], 18000)
        with self.assertRaises(BalanceError):
            validate_batch_total([10000, 4500, 3500], 18500)

    def test_timeout_write_reconciles_remote_state_instead_of_blind_retry(self):
        ledger = IdempotentWebhookLedger()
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
        ledger = IdempotentWebhookLedger()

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
                {"id": "wh_open_bool", "type": "invoice.open", "amount_cents": True},
                {"id": "wh_open_neg", "type": "invoice.open", "amount_cents": -1},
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

            for bad_id in ("", "   ", None):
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
        with ledger as active:
            self.assertIs(active, ledger)
            raw, sig = _signed({"id": "wh_ctx_1", "type": "invoice.settled", "amount_cents": 500})
            active.handle_webhook(SECRET, raw, sig)
            self.assertEqual(active.net_total_cents(), 500)

        ledger.close()
        with self.assertRaises(sqlite3.ProgrammingError):
            ledger.net_total_cents()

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


if __name__ == "__main__":
    unittest.main()
