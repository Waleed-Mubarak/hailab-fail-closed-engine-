from __future__ import annotations

import dataclasses
import threading
import unittest

from tools.witness_commitment import (
    WitnessCommitmentError,
    WitnessCommitmentLedger,
)


class TestWitnessCommitment(unittest.TestCase):
    def setUp(self) -> None:
        self.key = bytes.fromhex(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        )
        self.ledger = WitnessCommitmentLedger(self.key)

    def test_weak_witness_key_rejected(self) -> None:
        with self.assertRaises(WitnessCommitmentError) as ctx:
            WitnessCommitmentLedger(b"short-key")
        self.assertEqual(ctx.exception.code, "FAIL_CLOSED_INVALID_WITNESS_KEY")

    def test_issue_and_consume_valid_commitment(self) -> None:
        args = {"service": "fail-closed-engine"}
        c1 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="abc123",
            session_calls=1,
        )
        self.assertEqual(c1.seq, 0)
        self.assertIsNone(c1.prev_commitment_hash)
        self.assertEqual(self.ledger.count, 1)
        self.assertEqual(self.ledger.last_hash, c1.commitment_hash)

        self.ledger.verify_and_consume(
            c1,
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="abc123",
            session_calls=1,
        )

    def test_replay_same_commitment_fails_closed(self) -> None:
        args = {"service": "fail-closed-engine"}
        c1 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
        )
        self.ledger.verify_and_consume(
            c1,
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
        )

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.verify_and_consume(
                c1,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=None,
                session_calls=1,
            )
        self.assertEqual(ctx.exception.code, "FAIL_CLOSED_COMMITMENT_REPLAY")

    def test_duplicate_commitment_id_rejected(self) -> None:
        args = {"service": "fail-closed-engine"}
        self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
            commitment_id="fixed-cid-001",
        )

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.issue_commitment(
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=None,
                session_calls=2,
                commitment_id="fixed-cid-001",
            )
        self.assertEqual(ctx.exception.code, "FAIL_CLOSED_DUPLICATE_COMMITMENT_ID")

    def test_argument_mutation_toctou_fails_closed(self) -> None:
        c1 = self.ledger.issue_commitment(
            tool_name="read_repo_file",
            arguments={"path": "README.md"},
            policy_sha256="pol1",
            session_calls=1,
        )

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.verify_and_consume(
                c1,
                tool_name="read_repo_file",
                arguments={"path": "README.md", "extra": "tampered"},
                policy_sha256="pol1",
                session_calls=1,
            )
        self.assertEqual(ctx.exception.code, "FAIL_CLOSED_ARGUMENTS_DRIFT_TOCTOU")

    def test_tampered_witness_mac_fails_closed(self) -> None:
        args = {"service": "fail-closed-engine"}
        c1 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
        )
        forged = dataclasses.replace(c1, witness_mac="0" * 64)

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.verify_and_consume(
                forged,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=None,
                session_calls=1,
            )
        self.assertIn(
            ctx.exception.code,
            {"FAIL_CLOSED_COMMITMENT_MISMATCH", "FAIL_CLOSED_WITNESS_MAC_INVALID"},
        )

    def test_tampered_commitment_hash_fails_closed(self) -> None:
        args = {"service": "fail-closed-engine"}
        c1 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
        )
        forged = dataclasses.replace(c1, commitment_hash="f" * 64)

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.verify_and_consume(
                forged,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=None,
                session_calls=1,
            )
        self.assertIn(
            ctx.exception.code,
            {"FAIL_CLOSED_COMMITMENT_MISMATCH", "FAIL_CLOSED_COMMITMENT_HASH_TAMPERED"},
        )

    def test_chained_commitments_preserve_prev_hash(self) -> None:
        c1 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments={"service": "s1"},
            policy_sha256=None,
            session_calls=1,
        )
        c2 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments={"service": "s2"},
            policy_sha256=None,
            session_calls=2,
        )
        self.assertEqual(c2.seq, 1)
        self.assertEqual(c2.prev_commitment_hash, c1.commitment_hash)

    def test_concurrent_issuance_is_thread_safe_and_monotonic(self) -> None:
        total = 25
        errors: list[BaseException] = []
        issued_ids: list[str] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                c = self.ledger.issue_commitment(
                    tool_name="check_service_status",
                    arguments={"idx": idx},
                    policy_sha256="thread-test",
                    session_calls=idx + 1,
                )
                with lock:
                    issued_ids.append(c.commitment_id)
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(total)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(self.ledger.count, total)
        self.assertEqual(len(set(issued_ids)), total)

    def test_concurrent_consume_allows_single_winner_and_rejects_replay(self) -> None:
        args = {"service": "fail-closed-engine"}
        commitment = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-sync",
            session_calls=1,
        )

        successes = 0
        replay_errors = 0
        other_errors: list[BaseException] = []
        result_lock = threading.Lock()
        barrier = threading.Barrier(2)

        def consume_worker() -> None:
            nonlocal successes, replay_errors
            try:
                barrier.wait(timeout=2.0)
                self.ledger.verify_and_consume(
                    commitment,
                    tool_name="check_service_status",
                    arguments=args,
                    policy_sha256="pol-sync",
                    session_calls=1,
                )
                with result_lock:
                    successes += 1
            except WitnessCommitmentError as exc:
                with result_lock:
                    if exc.code == "FAIL_CLOSED_COMMITMENT_REPLAY":
                        replay_errors += 1
                    else:
                        other_errors.append(exc)
            except BaseException as exc:
                with result_lock:
                    other_errors.append(exc)

        t1 = threading.Thread(target=consume_worker)
        t2 = threading.Thread(target=consume_worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(other_errors, [])
        self.assertEqual(successes, 1)
        self.assertEqual(replay_errors, 1)

    def test_tool_policy_and_session_call_drift_fail_closed(self) -> None:
        args = {"service": "fail-closed-engine"}

        c_tool = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=1,
        )
        with self.assertRaises(WitnessCommitmentError) as tool_ctx:
            self.ledger.verify_and_consume(
                c_tool,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256="pol-v1",
                session_calls=1,
            )
        self.assertEqual(tool_ctx.exception.code, "FAIL_CLOSED_TOOL_DRIFT")

        c_pol = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=2,
        )
        with self.assertRaises(WitnessCommitmentError) as pol_ctx:
            self.ledger.verify_and_consume(
                c_pol,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256="pol-v2",
                session_calls=2,
            )
        self.assertEqual(pol_ctx.exception.code, "FAIL_CLOSED_POLICY_DRIFT")

        c_call = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256="pol-v1",
            session_calls=3,
        )
        with self.assertRaises(WitnessCommitmentError) as call_ctx:
            self.ledger.verify_and_consume(
                c_call,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256="pol-v1",
                session_calls=99,
            )
        self.assertEqual(call_ctx.exception.code, "FAIL_CLOSED_SESSION_CALL_DRIFT")

    def test_broken_prev_commitment_hash_fails_closed(self) -> None:
        args = {"service": "fail-closed-engine"}
        self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=1,
        )
        c2 = self.ledger.issue_commitment(
            tool_name="check_service_status",
            arguments=args,
            policy_sha256=None,
            session_calls=2,
        )
        broken = dataclasses.replace(c2, prev_commitment_hash="0" * 64)

        with self.assertRaises(WitnessCommitmentError) as ctx:
            self.ledger.verify_and_consume(
                broken,
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=None,
                session_calls=2,
            )
        self.assertIn(
            ctx.exception.code,
            {"FAIL_CLOSED_COMMITMENT_MISMATCH", "FAIL_CLOSED_COMMITMENT_CHAIN_BROKEN"},
        )


if __name__ == "__main__":
    unittest.main()
