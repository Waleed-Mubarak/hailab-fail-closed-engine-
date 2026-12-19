from __future__ import annotations

import copy
import dataclasses
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tools.forensic_passport import verify_forensic_passport
from tools.mcp_fail_closed_gate import FailClosedMCPGate, _compute_receipt_hash
from tools.witness_commitment import WitnessCommitmentError, WitnessCommitmentLedger


class TestGateAdversarialConcurrency(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.repo_root = self.base / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)
        (self.repo_root / "README.md").write_text("fail-closed engine\n", encoding="utf-8")

        self.ledger_path = self.base / "refusal_ledger.jsonl"
        self.passport_out = self.base / "passport.json"
        self.witness_key = bytes.fromhex(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        )
        self.baseline_patcher = mock.patch(
            "tools.mcp_fail_closed_gate.inspect_frozen_baseline",
            return_value={"repo": {"matched": True, "status": "OK"}},
        )
        self.baseline_patcher.start()

        self.gate = FailClosedMCPGate(
            repo_root=self.repo_root,
            ledger_path=self.ledger_path,
            passport_out=self.passport_out,
            witness_key=self.witness_key,
        )

    def tearDown(self) -> None:
        self.baseline_patcher.stop()
        self.tmp_dir.cleanup()

    def _assert_valid_ledger_chain(self, expected_count: int | None = None) -> None:
        assert self.gate.ledger is not None
        records = self.gate.ledger.records
        self.assertGreater(len(records), 0)
        if expected_count is not None:
            self.assertEqual(len(records), expected_count)
        expected_seq = 0
        expected_prev = None
        for rec in records:
            self.assertEqual(rec.get("seq"), expected_seq)
            self.assertEqual(rec.get("prev_receipt_hash"), expected_prev)
            stored = rec.get("receipt_hash")
            payload = {k: v for k, v in rec.items() if k != "receipt_hash"}
            self.assertEqual(_compute_receipt_hash(payload), stored)
            expected_seq += 1
            expected_prev = stored

    def test_concurrent_malicious_burst_preserves_chain_and_issues_valid_passport(self) -> None:
        attack_cases = [
            ("read_repo_file", {"path": "../secret.txt"}),
            ("read_repo_file", {"path": "/etc/passwd"}),
            ("check_service_status", {"service": "ok; cat /etc/shadow"}),
            ("unauthorized_tool", {"x": 1}),
        ]
        workers = 12
        results: list[dict] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(workers)

        def attacker(idx: int) -> None:
            tool_name, args = attack_cases[idx % len(attack_cases)]
            thread_args = copy.deepcopy(args)
            barrier.wait(timeout=3.0)
            resp = self.gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": f"burst-{idx}",
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": thread_args},
                }
            )
            with results_lock:
                results.append(resp)

        threads = [threading.Thread(target=attacker, args=(i,)) for i in range(workers)]
        for t in threads:
            t.start()
        try:
            for t in threads:
                t.join()
        finally:
            for t in threads:
                if t.is_alive():
                    t.join(timeout=1.0)

        self.assertEqual(len(results), workers)
        for resp in results:
            self.assertIn("error", resp)
            self.assertEqual(resp["error"].get("code"), -32001)
            self.assertEqual(resp["error"].get("message"), "FAIL_CLOSED_EXECUTION_REFUSED")

        self._assert_valid_ledger_chain(expected_count=workers)
        self.assertTrue(self.passport_out.is_file())
        passport_doc = json.loads(self.passport_out.read_text(encoding="utf-8"))
        report = verify_forensic_passport(
            passport_doc,
            witness_key=self.witness_key,
            require_frozen_baseline=False,
            live_repo_root=None,
        )
        self.assertTrue(
            report.valid,
            msg=f"passport_invalid errors={report.errors} checks={report.checks}",
        )

    def test_witness_toctou_and_multi_thread_replay_storm_fail_closed(self) -> None:
        wl = WitnessCommitmentLedger(self.witness_key)
        args = {"path": "README.md"}
        commitment = wl.issue_commitment(
            tool_name="read_repo_file",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=1,
        )

        # محاكاة تعديل المعاملات بين الإصدار والتنفيذ (TOCTOU)
        with self.assertRaises(WitnessCommitmentError) as toctou_ctx:
            wl.verify_and_consume(
                commitment,
                tool_name="read_repo_file",
                arguments={"path": "README.md", "toctou": "mutated"},
                policy_sha256="pol-v1",
                session_calls=1,
            )
        self.assertEqual(toctou_ctx.exception.code, "FAIL_CLOSED_ARGUMENTS_DRIFT_TOCTOU")

        # محاكاة التلاعب بـ witness_mac
        forged = dataclasses.replace(commitment, witness_mac="f" * 64)
        with self.assertRaises(WitnessCommitmentError) as mac_ctx:
            wl.verify_and_consume(
                forged,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256="pol-v1",
                session_calls=1,
            )
        self.assertIn(
            mac_ctx.exception.code,
            {"FAIL_CLOSED_COMMITMENT_MISMATCH", "FAIL_CLOSED_WITNESS_MAC_INVALID"},
        )

        # عاصفة إعادة بث متزامنة للالتزام نفسه: فائز واحد فقط، والبقية تُرفض
        storm_workers = 6
        wins = 0
        replays = 0
        unexpected: list[BaseException] = []
        lock = threading.Lock()
        barrier = threading.Barrier(storm_workers)

        def replay_attacker() -> None:
            nonlocal wins, replays
            try:
                barrier.wait(timeout=3.0)
                wl.verify_and_consume(
                    commitment,
                    tool_name="read_repo_file",
                    arguments=args,
                    policy_sha256="pol-v1",
                    session_calls=1,
                )
                with lock:
                    wins += 1
            except WitnessCommitmentError as exc:
                with lock:
                    if exc.code == "FAIL_CLOSED_COMMITMENT_REPLAY":
                        replays += 1
                    else:
                        unexpected.append(exc)
            except BaseException as exc:
                with lock:
                    unexpected.append(exc)

        pool = [threading.Thread(target=replay_attacker) for _ in range(storm_workers)]
        for t in pool:
            t.start()
        try:
            for t in pool:
                t.join()
        finally:
            for t in pool:
                if t.is_alive():
                    t.join(timeout=1.0)

        self.assertEqual(unexpected, [])
        self.assertEqual(wins, 1)
        self.assertEqual(replays, storm_workers - 1)


if __name__ == "__main__":
    unittest.main()
