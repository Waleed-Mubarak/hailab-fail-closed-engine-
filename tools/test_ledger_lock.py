from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from tools.ledger_lock import LedgerLockError, exclusive_ledger_lock
from tools.mcp_fail_closed_gate import FailClosedMCPGate, PersistentRefusalLedger


class TestExclusiveLedgerLock(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.ledger_path = self.root / "ledger.jsonl"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_lock_timeout_raises_ledger_lock_error(self) -> None:
        with exclusive_ledger_lock(self.ledger_path, timeout_sec=1.0):
            start = time.monotonic()
            with self.assertRaises(LedgerLockError) as ctx:
                with exclusive_ledger_lock(
                    self.ledger_path,
                    timeout_sec=0.1,
                    poll_interval_sec=0.02,
                ):
                    pass
            elapsed = time.monotonic() - start

        self.assertIn("FAIL_CLOSED_LEDGER_LOCK_TIMEOUT", str(ctx.exception))
        self.assertGreaterEqual(elapsed, 0.09)

    def test_symlink_lock_file_is_rejected(self) -> None:
        outside_target = self.root / "outside_lock_target"
        outside_target.write_text("bait", encoding="utf-8")

        sidecar_lock = self.root / f".{self.ledger_path.name}.lock"
        os.symlink(outside_target, sidecar_lock)

        with self.assertRaises(LedgerLockError) as ctx:
            with exclusive_ledger_lock(self.ledger_path, timeout_sec=0.5):
                pass

        self.assertIn("FAIL_CLOSED_LEDGER_LOCK_UNSAFE_FILE", str(ctx.exception))

    def test_symlink_lock_dir_is_rejected(self) -> None:
        real_dir = self.root / "real_locks"
        real_dir.mkdir()
        symlink_dir = self.root / "sym_locks"
        os.symlink(real_dir, symlink_dir)

        with self.assertRaises(LedgerLockError) as ctx:
            with exclusive_ledger_lock(
                self.ledger_path,
                timeout_sec=0.5,
                lock_dir=symlink_dir,
            ):
                pass

        self.assertIn("FAIL_CLOSED_LEDGER_LOCK_UNSAFE_DIR", str(ctx.exception))

    def test_lock_released_after_exception_and_permissions_set(self) -> None:
        with self.assertRaises(RuntimeError):
            with exclusive_ledger_lock(self.ledger_path, timeout_sec=0.5):
                raise RuntimeError("boom inside locked section")

        with exclusive_ledger_lock(self.ledger_path, timeout_sec=0.2):
            pass

        sidecar_lock = self.root / f".{self.ledger_path.name}.lock"
        mode = os.stat(sidecar_lock).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_persistent_ledger_append_fails_closed_when_locked(self) -> None:
        ledger = PersistentRefusalLedger(self.ledger_path, lock_timeout_sec=0.1)

        with exclusive_ledger_lock(self.ledger_path, timeout_sec=1.0):
            with self.assertRaises(LedgerLockError):
                ledger.append_refusal(
                    tool_name="read_repo_file",
                    arguments={"path": "../secret"},
                    reasons=["FORBIDDEN_PATTERN:.."],
                )

        self.assertEqual(len(ledger.records), 0)
        self.assertFalse(self.ledger_path.exists())

    def test_gate_locks_corrupted_state_on_lock_timeout(self) -> None:
        passport_out = self.root / "passport.json"
        witness_key = bytes.fromhex("00" * 32)

        with exclusive_ledger_lock(self.ledger_path, timeout_sec=1.0):
            gate = FailClosedMCPGate(
                repo_root=self.root,
                ledger_path=self.ledger_path,
                passport_out=passport_out,
                witness_key=witness_key,
                lock_timeout_sec=0.05,
            )

        self.assertTrue(gate.ledger_corrupted)
        self.assertIsNone(gate.ledger)
        self.assertIn("FAIL_CLOSED_LEDGER_LOCK_TIMEOUT", str(gate.ledger_error))


if __name__ == "__main__":
    unittest.main()
