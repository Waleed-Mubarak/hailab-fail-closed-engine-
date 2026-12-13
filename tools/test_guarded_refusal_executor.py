import concurrent.futures
import copy
import json
import unittest

from tools.guarded_refusal_executor import (
    GENESIS_REFUSAL_PROOF,
    GuardedToolExecutor,
    RefusalProofChain,
    SingleUseCommitment,
    digest_obj,
)

TEST_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


class TestGuardedRefusalExecutor(unittest.TestCase):
    def setUp(self) -> None:
        self.chain = RefusalProofChain(witness_key=TEST_KEY, gate_id="test-gate")
        self.executor = GuardedToolExecutor(
            witness_key=TEST_KEY,
            policy={"allowed_tools": ["ping", "deploy"]},
            refusal_chain=self.chain,
        )
        self.executor.register_tool("ping", lambda args: {"pong": args.get("target")})
        self.executor.register_tool("deploy", lambda args: {"deployed": args})

    def test_rejects_weak_key_in_chain_and_executor(self):
        with self.assertRaises(ValueError):
            RefusalProofChain(witness_key=b"too-short")
        with self.assertRaises(ValueError):
            GuardedToolExecutor(
                witness_key=b"too-short",
                policy={"allowed_tools": ["ping"]},
                refusal_chain=self.chain,
            )

    def test_valid_single_use_execution_and_replay_refusal(self):
        args = {"target": "node-a"}
        c1 = self.executor.issue_commitment(
            commitment_id="c-1",
            session_id="sess-1",
            tool_name="ping",
            expected_session_call=1,
            args=args,
        )
        r1 = self.executor.execute(commitment=c1, runtime_args=args)
        self.assertTrue(r1.allowed)
        self.assertEqual(r1.reason_code, "EXECUTED_WITH_SINGLE_USE_COMMITMENT")
        self.assertEqual(r1.result, {"pong": "node-a"})

        r2 = self.executor.execute(commitment=c1, runtime_args=args)
        self.assertFalse(r2.allowed)
        self.assertEqual(r2.reason_code, "COMMITMENT_ALREADY_CONSUMED")
        self.assertIsNotNone(r2.refusal_record)
        self.assertEqual(r2.refusal_record.prev_proof_hash, GENESIS_REFUSAL_PROOF)

    def test_toctou_drift_is_rejected_and_caller_args_preserved(self):
        c1 = self.executor.issue_commitment(
            commitment_id="c-toctou",
            session_id="sess-toctou",
            tool_name="deploy",
            expected_session_call=1,
            args={"env": "staging"},
        )
        caller_args = {"env": "prod", "force": True}
        snapshot_before = copy.deepcopy(caller_args)

        receipt = self.executor.execute(commitment=c1, runtime_args=caller_args)
        self.assertFalse(receipt.allowed)
        self.assertEqual(receipt.reason_code, "ARGS_DIGEST_MISMATCH")
        self.assertEqual(caller_args, snapshot_before)
        self.assertIsNotNone(receipt.refusal_record)
        self.assertEqual(
            receipt.refusal_record.observed_context_digest,
            digest_obj(
                {
                    "tool_name": "deploy",
                    "expected_session_call": 1,
                    "policy_digest": self.executor.policy_digest,
                    "args_digest": digest_obj(snapshot_before),
                    "args": snapshot_before,
                }
            ),
        )

    def test_policy_drift_is_rejected(self):
        args = {"target": "node-policy"}
        c1 = self.executor.issue_commitment(
            commitment_id="c-policy",
            session_id="sess-policy",
            tool_name="ping",
            expected_session_call=1,
            args=args,
        )
        self.executor.policy_digest = "0" * 64
        receipt = self.executor.execute(commitment=c1, runtime_args=args)
        self.assertFalse(receipt.allowed)
        self.assertEqual(receipt.reason_code, "POLICY_DIGEST_MISMATCH")

    def test_session_sequence_drift_is_rejected(self):
        args = {"target": "node-seq"}
        wrong_seq_c = self.executor.issue_commitment(
            commitment_id="c-seq-wrong",
            session_id="sess-seq",
            tool_name="ping",
            expected_session_call=2,
            args=args,
        )
        receipt = self.executor.execute(commitment=wrong_seq_c, runtime_args=args)
        self.assertFalse(receipt.allowed)
        self.assertEqual(receipt.reason_code, "UNEXPECTED_SESSION_CALL_COUNT")

    def test_forged_commitment_mac_is_rejected(self):
        args = {"target": "node-b"}
        valid_c = self.executor.issue_commitment(
            commitment_id="c-forged",
            session_id="sess-forged",
            tool_name="ping",
            expected_session_call=1,
            args=args,
        )
        forged_c = SingleUseCommitment(
            commitment_id=valid_c.commitment_id,
            session_id=valid_c.session_id,
            tool_name=valid_c.tool_name,
            expected_session_call=valid_c.expected_session_call,
            policy_digest=valid_c.policy_digest,
            args_digest=valid_c.args_digest,
            commitment_mac="0" * 64,
        )
        receipt = self.executor.execute(commitment=forged_c, runtime_args=args)
        self.assertFalse(receipt.allowed)
        self.assertEqual(receipt.reason_code, "INVALID_COMMITMENT_MAC")

    def test_concurrency_race_allows_only_one_winner(self):
        runs = {"count": 0}

        def counter_tool(args: dict) -> dict:
            runs["count"] += 1
            return {"count": runs["count"], "item": args["item"]}

        self.executor.register_tool("counter", counter_tool)
        self.executor.policy["allowed_tools"].append("counter")
        self.executor.policy_digest = digest_obj(self.executor.policy)

        commitment = self.executor.issue_commitment(
            commitment_id="c-race",
            session_id="sess-race",
            tool_name="counter",
            expected_session_call=1,
            args={"item": "x"},
        )

        def attempt(_: int):
            return self.executor.execute(commitment=commitment, runtime_args={"item": "x"})

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(8)))

        winners = [r for r in results if r.allowed]
        refusals = [r for r in results if not r.allowed]
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(refusals), 7)
        self.assertEqual(runs["count"], 1)

    def test_exported_payload_verification_and_tamper_detection(self):
        c1 = self.executor.issue_commitment(
            commitment_id="c-exp",
            session_id="sess-exp",
            tool_name="ping",
            expected_session_call=1,
            args={"target": "node-c"},
        )
        self.executor.execute(commitment=c1, runtime_args={"target": "node-c"})
        self.executor.execute(commitment=c1, runtime_args={"target": "node-c"})

        payload = json.loads(self.chain.export_json())
        ok = RefusalProofChain.verify_exported_payload(
            payload, TEST_KEY, expected_gate_id="test-gate"
        )
        self.assertEqual(ok["status"], "VALID")
        self.assertEqual(ok["entries"], 1)

        payload["records"][0]["reason_code"] = "TAMPERED_REASON"
        tampered = RefusalProofChain.verify_exported_payload(
            payload, TEST_KEY, expected_gate_id="test-gate"
        )
        self.assertEqual(tampered["status"], "INVALID")
        self.assertIn("REFUSAL_PROOF_MAC_MISMATCH_LINE_1", tampered["errors"])


if __name__ == "__main__":
    unittest.main()
