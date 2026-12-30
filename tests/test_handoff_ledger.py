"""stdlib unittest suite for handoff_ledger."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from handoff_ledger import (
    LedgerIntegrityError,
    append_entry,
    decide_from_dict,
    expire_stale,
    read_ledger,
    resolve_active,
    validate_input,
    verify_chain,
)
from handoff_ledger.cli import (
    EXIT_FIXTURE_MISMATCH,
    EXIT_INTEGRITY,
    EXIT_OK,
    EXIT_UNSAFE,
    EXIT_USAGE,
    main as cli_main,
)

FIXTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "matrix_v1.json"


class TestMatrixFixture(unittest.TestCase):
    def test_all_matrix_v1_cases(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(fixture["cases"]), 14)
        for case in fixture["cases"]:
            with self.subTest(case_id=case["id"]):
                got = decide_from_dict(case["input"]).to_dict()
                for key, expected_val in case["expected"].items():
                    self.assertEqual(got.get(key), expected_val, f"{case['id']} mismatch on {key}")


class TestValidation(unittest.TestCase):
    def test_rejects_unknown_key(self) -> None:
        with self.assertRaises(ValueError):
            validate_input(
                {
                    "handoff_id": "x",
                    "earlier_execution": "unknown",
                    "effect_exists": "unknown",
                    "evidence_grade": "partial_or_timeout",
                    "unexpected": 1,
                }
            )

    def test_rejects_naive_expires_at(self) -> None:
        with self.assertRaises(ValueError):
            validate_input(
                {
                    "handoff_id": "x",
                    "earlier_execution": "unknown",
                    "effect_exists": "unknown",
                    "evidence_grade": "partial_or_timeout",
                    "expires_at": "2026-12-30T12:00:00",
                }
            )

    def test_rejects_bool_http_status(self) -> None:
        with self.assertRaises(ValueError):
            validate_input(
                {
                    "handoff_id": "x",
                    "earlier_execution": "unknown",
                    "effect_exists": "unknown",
                    "evidence_grade": "partial_or_timeout",
                    "http_status": True,
                }
            )

    def test_inconsistent_no_auth_with_effect_true_fails_closed(self) -> None:
        d = decide_from_dict(
            {
                "handoff_id": "bad-combo",
                "idempotency_key": "k1",
                "recovery_action": "read_only",
                "earlier_execution": "no_authoritative",
                "effect_exists": "true",
                "evidence_grade": "authoritative_complete",
                "approval_status": "valid",
            }
        )
        self.assertFalse(d.safe_to_retry)
        self.assertEqual(d.rule_id, "GATE-CONSISTENCY")


class TestLedgerAndExpiry(unittest.TestCase):
    def test_append_chain_supersedes_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            inp1 = validate_input(
                {
                    "handoff_id": "mod-1",
                    "idempotency_key": "k-mod-1",
                    "recovery_action": "read_only",
                    "earlier_execution": "unknown",
                    "effect_exists": "unknown",
                    "evidence_grade": "invisible_not_absent",
                    "owner": "wized2",
                    "expires_at": "2026-12-30T00:00:00Z",
                }
            )
            r1 = append_entry(path, inp1, now=datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc))
            self.assertIsNotNone(r1.entry_sha256)

            inp2 = validate_input(
                {
                    "handoff_id": "mod-1",
                    "idempotency_key": "k-mod-1",
                    "recovery_action": "read_only",
                    "earlier_execution": "yes",
                    "effect_exists": "true",
                    "effect_state": "sent",
                    "evidence_grade": "authoritative_complete",
                    "payload_match": "verified",
                    "wanted_or_approved": "approved",
                    "approval_status": "spent",
                }
            )
            r2 = append_entry(path, inp2, supersedes=r1.entry_id, now=datetime(2026, 12, 29, 2, 0, tzinfo=timezone.utc))

            records = read_ledger(path, verify=True)
            self.assertEqual(len(records), 2)
            self.assertEqual(verify_chain(records, strict=True), [])
            active = resolve_active(records)
            self.assertEqual([r.entry_id for r in active], [r2.entry_id])

            # Reject forked supersedes
            with self.assertRaises(LedgerIntegrityError):
                append_entry(path, inp2, supersedes=r1.entry_id)

            # Tampering breaks hash chain
            tampered = path.read_text(encoding="utf-8").replace("mod-1", "mod-X", 1)
            path.write_text(tampered, encoding="utf-8")
            with self.assertRaises(LedgerIntegrityError):
                read_ledger(path, verify=True)

    def test_truncated_line_fails_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            inp = validate_input(
                {
                    "handoff_id": "h1",
                    "earlier_execution": "unknown",
                    "effect_exists": "unknown",
                    "evidence_grade": "partial_or_timeout",
                }
            )
            append_entry(path, inp)
            path.write_bytes(path.read_bytes()[:-1])  # drop trailing newline
            with self.assertRaises(LedgerIntegrityError):
                read_ledger(path, verify=True)

    def test_expire_preserves_unknown_and_contradictory_skips_terminal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            past = datetime(2026, 12, 28, 0, 0, tzinfo=timezone.utc)
            now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)

            append_entry(
                path,
                validate_input(
                    {
                        "handoff_id": "u1",
                        "earlier_execution": "unknown",
                        "effect_exists": "unknown",
                        "evidence_grade": "invisible_not_absent",
                        "owner": "wized2",
                        "expires_at": "2026-12-29T00:00:00Z",
                    }
                ),
                now=past,
            )
            append_entry(
                path,
                validate_input(
                    {
                        "handoff_id": "c1",
                        "earlier_execution": "contradictory",
                        "effect_exists": "unknown",
                        "evidence_grade": "conflicting",
                        "owner": "ops",
                        "expires_at": "2026-12-29T00:00:00Z",
                    }
                ),
                now=past,
            )
            append_entry(
                path,
                validate_input(
                    {
                        "handoff_id": "t1",
                        "earlier_execution": "yes",
                        "effect_exists": "true",
                        "effect_state": "sent",
                        "evidence_grade": "authoritative_complete",
                        "expires_at": "2026-12-29T00:00:00Z",
                    }
                ),
                now=past,
            )

            emitted = expire_stale(path, now=now)
            self.assertEqual(len(emitted), 2)
            by_id = {r.handoff_id: r for r in emitted}
            self.assertEqual(by_id["u1"].decision["checkpoint_state"], "unknown")
            self.assertFalse(by_id["u1"].decision["safe_to_retry"])
            self.assertEqual(by_id["u1"].decision["decision_source"], "expiry_default")
            self.assertIsNotNone(by_id["u1"].defaulted_at_utc)
            self.assertEqual(by_id["c1"].decision["checkpoint_state"], "contradictory")

            # Idempotent: running expire again produces 0 new tombstones
            self.assertEqual(expire_stale(path, now=now), [])


class TestCLI(unittest.TestCase):
    def test_verify_fixture_cli_ok(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["verify-fixture", "--fixture", str(FIXTURE_PATH)])
        self.assertEqual(code, EXIT_OK)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["failed"], 0)

    def test_decide_fail_on_unsafe_returns_5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inp_path = Path(tmp) / "in.json"
            inp_path.write_text(
                json.dumps(
                    {
                        "handoff_id": "tls",
                        "earlier_execution": "unknown",
                        "effect_exists": "unknown",
                        "evidence_grade": "transport_opaque",
                        "http_status": 525,
                    }
                ),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                code = cli_main(["decide", "--input", str(inp_path), "--fail-on-unsafe"])
            self.assertEqual(code, EXIT_UNSAFE)

    def test_bad_fixture_mismatch_returns_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = Path(tmp) / "bad.json"
            fx.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "id": "BAD",
                                "input": {
                                    "handoff_id": "x",
                                    "earlier_execution": "unknown",
                                    "effect_exists": "unknown",
                                    "evidence_grade": "partial_or_timeout",
                                },
                                "expected": {"safe_to_retry": True},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                code = cli_main(["verify-fixture", "--fixture", str(fx)])
            self.assertEqual(code, EXIT_FIXTURE_MISMATCH)

    def test_validation_and_integrity_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"handoff_id":"x"}', encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(cli_main(["decide", "--input", str(bad)]), EXIT_USAGE)

            ledger = Path(tmp) / "corrupt.jsonl"
            ledger.write_text("{not json}\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(cli_main(["--ledger", str(ledger), "list"]), EXIT_INTEGRITY)


if __name__ == "__main__":
    unittest.main()


class TestCitationReceiptFixture(unittest.TestCase):
    def test_citation_receipt_v1_valid(self) -> None:
        from handoff_ledger.schema import parse_utc_iso

        path = Path(__file__).resolve().parent.parent / "fixtures" / "citation_receipt_v1.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(data["receipts"]), 1)
        required = {
            "id",
            "permalink",
            "author",
            "quoted_line",
            "created_at",
            "observed_updated_at",
            "observed_at",
            "edited_as_of_observation",
        }
        for rec in data["receipts"]:
            with self.subTest(receipt_id=rec.get("id")):
                self.assertTrue(required.issubset(rec.keys()))
                self.assertTrue(rec["permalink"].startswith("https://"))
                self.assertTrue(rec["quoted_line"].strip())
                created = parse_utc_iso(rec["created_at"], "created_at")
                updated = parse_utc_iso(rec["observed_updated_at"], "observed_updated_at")
                observed = parse_utc_iso(rec["observed_at"], "observed_at")
                self.assertLessEqual(created, updated)
                self.assertLessEqual(updated, observed)
                self.assertEqual(rec["edited_as_of_observation"], updated != created)
