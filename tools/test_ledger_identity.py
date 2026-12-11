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
