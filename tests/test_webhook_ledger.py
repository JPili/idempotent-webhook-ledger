import json
import unittest

from webhook_ledger import (
    BalanceError,
    EventDisposition,
    IdempotentWebhookLedger,
    SignatureError,
    SyncState,
    sign_raw_body,
    validate_batch_total,
    validate_double_entry,
)

SECRET = b"whsec_demo_7a2c9e1f4b80"


def _signed(payload: dict, secret: bytes = SECRET) -> tuple[bytes, str]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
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


if __name__ == "__main__":
    unittest.main()
