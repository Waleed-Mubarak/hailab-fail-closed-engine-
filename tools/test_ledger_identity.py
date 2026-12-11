from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from tools.ledger_identity import (
    FileIdentity,
    LedgerIdentityError,
    MonotonicLedgerGuard,
)


def _fake_hash(seq: int, tag: str = "r") -> str:
    return hashlib.sha256(f"{seq}:{tag}".encode("utf-8")).hexdigest()


class TestLedgerIdentity(unittest.TestCase):
    def test_pin_and_advance_monotonic_watermark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            h1 = _fake_hash(1)
            guard.verify_and_pin(observed_seq=1, observed_hash=h1)
            self.assertEqual(guard.high_watermark_seq, 1)
            self.assertIsNotNone(guard.pinned_identity)

            h2 = _fake_hash(2)
            ledger_path.write_text('{"seq":1}\n{"seq":2}\n', encoding="utf-8")
            guard.advance_watermark(new_seq=2, new_receipt_hash=h2, strict_step=True)
            self.assertEqual(guard.high_watermark_seq, 2)

            # Re-open with a fresh guard instance against the same file
            reloaded = MonotonicLedgerGuard(ledger_path)
            reloaded.verify_and_pin(observed_seq=2, observed_hash=h2)
            self.assertEqual(reloaded.high_watermark_seq, 2)
            self.assertEqual(reloaded.pinned_identity, guard.pinned_identity)

    def test_atomic_swap_different_inode_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger_path = tmp_path / "refusal_ledger.jsonl"
            replacement_path = tmp_path / "replacement.jsonl"

            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")
            replacement_path.write_text('{"seq":1}\n', encoding="utf-8")

            h1 = _fake_hash(1)
            guard = MonotonicLedgerGuard(ledger_path)
            guard.verify_and_pin(observed_seq=1, observed_hash=h1)

            # Replace ledger atomically with another file (new inode)
            os.replace(replacement_path, ledger_path)

            with self.assertRaises(LedgerIdentityError) as ctx:
                guard.verify_and_pin(observed_seq=1, observed_hash=h1)

            self.assertIn(
                ctx.exception.code,
                {"FAIL_CLOSED_LEDGER_INODE_CHANGED", "FAIL_CLOSED_LEDGER_SWAP_DETECTED"},
            )

    def test_atomic_swap_with_open_ledger_fd_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger_path = tmp_path / "refusal_ledger.jsonl"
            replacement_path = tmp_path / "replacement.jsonl"

            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")
            replacement_path.write_text('{"seq":1}\n', encoding="utf-8")

            h1 = _fake_hash(1)
            guard = MonotonicLedgerGuard(ledger_path)
            guard.verify_and_pin(observed_seq=1, observed_hash=h1)

            fd = os.open(ledger_path, os.O_RDONLY)
            try:
                os.replace(replacement_path, ledger_path)
                with self.assertRaises(LedgerIdentityError) as ctx:
                    guard.verify_and_pin(ledger_fd=fd, observed_seq=1, observed_hash=h1)
            finally:
                os.close(fd)

            self.assertIn(
                ctx.exception.code,
                {"FAIL_CLOSED_LEDGER_SWAP_DETECTED", "FAIL_CLOSED_LEDGER_INODE_CHANGED"},
            )

    def test_rollback_to_lower_seq_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            h1 = _fake_hash(1)
            h2 = _fake_hash(2)
            guard.verify_and_pin(observed_seq=1, observed_hash=h1)
            guard.advance_watermark(new_seq=2, new_receipt_hash=h2, strict_step=True)

            # Simulate rollback to seq=1 on the same file
            with self.assertRaises(LedgerIdentityError) as ctx:
                guard.verify_and_pin(observed_seq=1, observed_hash=h1)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_LEDGER_ROLLBACK_DETECTED")

    def test_reloaded_guard_rejects_rollback_after_watermark_advance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            h1 = _fake_hash(1)
            h2 = _fake_hash(2)

            guard = MonotonicLedgerGuard(ledger_path)
            guard.verify_and_pin(observed_seq=1, observed_hash=h1)
            guard.advance_watermark(new_seq=2, new_receipt_hash=h2, strict_step=True)

            reloaded = MonotonicLedgerGuard(ledger_path)
            with self.assertRaises(LedgerIdentityError) as ctx:
                reloaded.verify_and_pin(observed_seq=1, observed_hash=h1)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_LEDGER_ROLLBACK_DETECTED")

    def test_sequence_gap_with_strict_step_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            guard.verify_and_pin(observed_seq=1, observed_hash=_fake_hash(1))

            with self.assertRaises(LedgerIdentityError) as ctx:
                guard.advance_watermark(new_seq=3, new_receipt_hash=_fake_hash(3), strict_step=True)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_LEDGER_SEQ_GAP")

    def test_tampered_watermark_digest_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            h1 = _fake_hash(1)
            guard.advance_watermark(new_seq=1, new_receipt_hash=h1, strict_step=True)

            raw_data = json.loads(guard.watermark_path.read_text(encoding="utf-8"))
            raw_data["high_watermark_seq"] = 42
            guard.watermark_path.write_text(json.dumps(raw_data), encoding="utf-8")

            reloaded = MonotonicLedgerGuard(ledger_path)
            with self.assertRaises(LedgerIdentityError) as ctx:
                reloaded.verify_and_pin(observed_seq=1, observed_hash=h1)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_WATERMARK_DIGEST_MISMATCH")

    def test_symlink_watermark_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger_path = tmp_path / "refusal_ledger.jsonl"
            target_file = tmp_path / "outside.json"
            target_file.write_text("{}", encoding="utf-8")
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            os.symlink(target_file, guard.watermark_path)

            with self.assertRaises(LedgerIdentityError) as ctx:
                guard.verify_and_pin(observed_seq=1, observed_hash=_fake_hash(1))

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_UNSAFE_WATERMARK_FILE")

    def test_advance_watermark_rejects_symlink_target_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger_path = tmp_path / "refusal_ledger.jsonl"
            outside_file = tmp_path / "outside_target.json"
            outside_file.write_text("{}", encoding="utf-8")
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            guard.advance_watermark(new_seq=1, new_receipt_hash=_fake_hash(1), strict_step=True)
            self.assertTrue(guard.watermark_path.exists())

            # Replace persisted watermark file with a symlink before advancing
            guard.watermark_path.unlink()
            os.symlink(outside_file, guard.watermark_path)

            with self.assertRaises(LedgerIdentityError) as ctx:
                guard.advance_watermark(new_seq=2, new_receipt_hash=_fake_hash(2), strict_step=True)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_UNSAFE_WATERMARK_FILE")

    def test_symlink_ledger_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            real_ledger = tmp_path / "real_ledger.jsonl"
            symlink_ledger = tmp_path / "refusal_ledger.jsonl"
            real_ledger.write_text('{"seq":1}\n', encoding="utf-8")
            os.symlink(real_ledger, symlink_ledger)

            guard = MonotonicLedgerGuard(symlink_ledger)
            with self.assertRaises(LedgerIdentityError) as ctx:
                guard.verify_and_pin(observed_seq=1, observed_hash=_fake_hash(1))

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_UNSAFE_LEDGER_FILE")

    def test_hash_mismatch_at_same_watermark_seq_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            h1 = _fake_hash(1, "original")
            h1_tampered = _fake_hash(1, "tampered")
            guard.advance_watermark(new_seq=1, new_receipt_hash=h1, strict_step=True)

            reloaded = MonotonicLedgerGuard(ledger_path)
            with self.assertRaises(LedgerIdentityError) as ctx:
                reloaded.verify_and_pin(observed_seq=1, observed_hash=h1_tampered)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_LEDGER_HASH_MISMATCH")

    def test_boolean_watermark_seq_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text('{"seq":1}\n', encoding="utf-8")

            guard = MonotonicLedgerGuard(ledger_path)
            h1 = _fake_hash(1)
            guard.advance_watermark(new_seq=1, new_receipt_hash=h1, strict_step=True)

            raw_data = json.loads(guard.watermark_path.read_text(encoding="utf-8"))
            raw_data["high_watermark_seq"] = True
            guard.watermark_path.write_text(json.dumps(raw_data), encoding="utf-8")

            reloaded = MonotonicLedgerGuard(ledger_path)
            with self.assertRaises(LedgerIdentityError) as ctx:
                reloaded.verify_and_pin(observed_seq=1, observed_hash=h1)

            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_WATERMARK_CORRUPTED")

    def test_from_fd_matches_path_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "refusal_ledger.jsonl"
            ledger_path.write_text("ok\n", encoding="utf-8")

            fd = os.open(ledger_path, os.O_RDONLY)
            try:
                by_fd = FileIdentity.from_fd(fd)
            finally:
                os.close(fd)

            by_path = FileIdentity.from_path_nofollow(ledger_path)
            self.assertEqual(by_fd, by_path)


if __name__ == "__main__":
    unittest.main()
