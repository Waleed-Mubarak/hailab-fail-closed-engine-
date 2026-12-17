from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tools.forensic_passport import verify_forensic_passport
from tools.mcp_fail_closed_gate import (
    FailClosedMCPGate,
    PersistentRefusalLedger,
    verify_execution_seal,
)
from tools.witness_commitment import WitnessCommitmentError


class TestGateWitnessIntegration(unittest.TestCase):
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

    def _call_tool(self, msg_id: int, tool_name: str, arguments: dict) -> dict:
        return self.gate.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments,
                },
            }
        )

    def _assert_ledger_has_entry(self) -> None:
        self.assertTrue(self.ledger_path.is_file())
        lines = [
            line.strip()
            for line in self.ledger_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(lines), 1)
        last_entry = json.loads(lines[-1])
        self.assertIsInstance(last_entry, dict)

    def test_allowed_call_issues_and_consumes_commitment(self) -> None:
        resp = self._call_tool(1, "read_repo_file", {"path": "README.md"})
        self.assertIn("result", resp)
        self.assertIn("witness_commitment", resp["result"])
        self.assertIn("execution_seal", resp["result"])
        commitment_meta = resp["result"]["witness_commitment"]
        self.assertEqual(commitment_meta["commitment_seq"], 0)
        assert self.gate.witness_ledger is not None
        self.assertEqual(self.gate.witness_ledger.count, 1)
        self.assertIn(commitment_meta["commitment_id"], self.gate.witness_ledger._consumed_ids)

    def test_refused_call_records_ledger_and_writes_passport(self) -> None:
        resp = self._call_tool(2, "read_repo_file", {"path": "../outside.txt"})
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32001)
        self.assertEqual(resp["error"]["message"], "FAIL_CLOSED_EXECUTION_REFUSED")
        self._assert_ledger_has_entry()
        self.assertTrue(self.passport_out.is_file())

        passport_data = json.loads(self.passport_out.read_text(encoding="utf-8"))
        self.assertIn("seal", passport_data)
        self.assertIn("passport_sha256", passport_data["seal"])

    def test_witness_failure_routes_to_fail_closed_refusal(self) -> None:
        assert self.gate.witness_ledger is not None
        with mock.patch.object(
            self.gate.witness_ledger,
            "verify_and_consume",
            side_effect=WitnessCommitmentError(
                "FAIL_CLOSED_ARGUMENTS_DRIFT_TOCTOU",
                "Arguments mutated before execution",
            ),
        ):
            resp = self._call_tool(3, "read_repo_file", {"path": "README.md"})

        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32001)
        self.assertEqual(resp["error"]["message"], "FAIL_CLOSED_EXECUTION_REFUSED")
        self._assert_ledger_has_entry()
        self.assertTrue(self.passport_out.is_file())

    def test_replay_of_consumed_commitment_is_rejected(self) -> None:
        first_resp = self._call_tool(10, "read_repo_file", {"path": "README.md"})
        self.assertIn("result", first_resp)
        commitment_meta = first_resp["result"]["witness_commitment"]
        assert self.gate.witness_ledger is not None
        self.assertIn(commitment_meta["commitment_id"], self.gate.witness_ledger._consumed_ids)

        issued = self.gate.witness_ledger.issue_commitment(
            tool_name="read_repo_file",
            arguments={"path": "README.md"},
            policy_sha256=self.gate.policy_sha256,
            session_calls=self.gate.session_calls,
        )
        self.gate.witness_ledger.verify_and_consume(
            issued,
            tool_name="read_repo_file",
            arguments={"path": "README.md"},
            policy_sha256=self.gate.policy_sha256,
            session_calls=self.gate.session_calls,
        )
        with self.assertRaises(WitnessCommitmentError):
            self.gate.witness_ledger.verify_and_consume(
                issued,
                tool_name="read_repo_file",
                arguments={"path": "README.md"},
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls,
            )

    def test_tampering_ledger_after_refusal_is_detectable(self) -> None:
        resp = self._call_tool(11, "read_repo_file", {"path": "../outside.txt"})
        self.assertEqual(resp["error"]["code"], -32001)
        self._assert_ledger_has_entry()

        original_text = self.ledger_path.read_text(encoding="utf-8")
        tampered_text = original_text.replace("PATH_OUTSIDE_REPO_ROOT", "TAMPERED_REASON")
        self.assertNotEqual(original_text, tampered_text)
        self.ledger_path.write_text(tampered_text, encoding="utf-8")

        with self.assertRaises(Exception):
            PersistentRefusalLedger(
                self.ledger_path,
                watermark_path=self.base / "isolated_watermark.json",
            )

    def test_impossibility_of_unauthorized_execution_and_tamper_detection(self) -> None:
        allowed = self._call_tool(100, "read_repo_file", {"path": "README.md"})
        self.assertIn("result", allowed)
        consumed_id = allowed["result"]["witness_commitment"]["commitment_id"]
        assert self.gate.witness_ledger is not None
        self.assertIn(consumed_id, self.gate.witness_ledger._consumed_ids)

        results: list[dict] = []
        lock = threading.Lock()

        def worker(msg_id: int) -> None:
            resp = self._call_tool(msg_id, "read_repo_file", {"path": "../secret_escape.txt"})
            with lock:
                results.append(resp)

        threads = [threading.Thread(target=worker, args=(200 + i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(results), 6)
        for resp in results:
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["code"], -32001)
            self.assertEqual(resp["error"]["message"], "FAIL_CLOSED_EXECUTION_REFUSED")

        self.assertFalse((self.repo_root / "secret_escape.txt").exists())
        self._assert_ledger_has_entry()
        self.assertTrue(self.passport_out.is_file())

        passport_doc = json.loads(self.passport_out.read_text(encoding="utf-8"))
        report_before = verify_forensic_passport(
            passport_doc,
            witness_key=self.witness_key,
        )
        self.assertTrue(report_before.checks.get("schema_valid"))
        self.assertTrue(report_before.checks.get("seal_digest_valid"))
        self.assertTrue(report_before.checks.get("witness_mac_valid"))
        self.assertTrue(report_before.checks.get("refusal_chain_valid"))

        original_seal_hash = passport_doc["seal"]["passport_sha256"]
        passport_doc["seal"]["passport_sha256"] = "0" * len(original_seal_hash)

        report_after = verify_forensic_passport(
            passport_doc,
            witness_key=self.witness_key,
        )
        self.assertFalse(report_after.valid)
        self.assertFalse(report_after.checks.get("seal_digest_valid"))

    def test_explicit_replayed_commitment_in_params_is_refused(self) -> None:
        first_resp = self._call_tool(301, "read_repo_file", {"path": "README.md"})
        self.assertIn("result", first_resp)
        used_commitment = first_resp["result"].get("witness_commitment")
        self.assertIsNotNone(used_commitment)

        replay_msg = {
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "read_repo_file",
                "arguments": {"path": "README.md"},
                "witness_commitment": used_commitment,
            },
        }
        replay_resp = self.gate.handle_rpc_message(replay_msg)
        self.assertIn("error", replay_resp)
        self.assertEqual(replay_resp["error"]["code"], -32001)
        self.assertEqual(replay_resp["error"]["message"], "FAIL_CLOSED_EXECUTION_REFUSED")
        self._assert_ledger_has_entry()

    def test_execution_seal_cryptographic_binding_and_mutation_rejection(self) -> None:
        args = {"path": "README.md"}
        resp = self._call_tool(401, "read_repo_file", args)
        self.assertIn("result", resp)

        result_payload = dict(resp["result"])
        commitment_meta = result_payload.pop("witness_commitment")
        seal = result_payload.pop("execution_seal")
        result_payload.pop("guarded_commitment_id", None)
        result_payload.pop("seal_chain", None)
        caller_ctx_hash = result_payload.pop("caller_context_sha256", None)

        self.assertTrue(
            verify_execution_seal(
                witness_key=self.witness_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash=commitment_meta["commitment_hash"],
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls,
                result=result_payload,
                seal=seal,
            )
        )

        mutated_result = {**result_payload, "preview": "tampered-output\n"}
        self.assertFalse(
            verify_execution_seal(
                witness_key=self.witness_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash=commitment_meta["commitment_hash"],
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls,
                result=mutated_result,
                seal=seal,
            )
        )

        self.assertFalse(
            verify_execution_seal(
                witness_key=self.witness_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash=commitment_meta["commitment_hash"],
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments={"path": "OTHER.md"},
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls,
                result=result_payload,
                seal=seal,
            )
        )

        self.assertFalse(
            verify_execution_seal(
                witness_key=self.witness_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash=commitment_meta["commitment_hash"],
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls + 1,
                result=result_payload,
                seal=seal,
            )
        )

        self.assertFalse(
            verify_execution_seal(
                witness_key=self.witness_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash="0" * len(commitment_meta["commitment_hash"]),
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls,
                result=result_payload,
                seal=seal,
            )
        )

        self.assertFalse(
            verify_execution_seal(
                witness_key=self.witness_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash=commitment_meta["commitment_hash"],
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256="forged-policy-sha256",
                session_calls=self.gate.session_calls,
                result=result_payload,
                seal=seal,
            )
        )

        wrong_key = bytes.fromhex(
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
        )
        self.assertFalse(
            verify_execution_seal(
                witness_key=wrong_key,
                commitment_id=commitment_meta["commitment_id"],
                commitment_seq=commitment_meta["commitment_seq"],
                commitment_hash=commitment_meta["commitment_hash"],
                caller_context_sha256=caller_ctx_hash,
                tool_name="read_repo_file",
                arguments=args,
                policy_sha256=self.gate.policy_sha256,
                session_calls=self.gate.session_calls,
                result=result_payload,
                seal=seal,
            )
        )

    def test_ledger_reordering_attack_is_detected(self) -> None:
        r1 = self._call_tool(501, "read_repo_file", {"path": "../one.txt"})
        r2 = self._call_tool(502, "read_repo_file", {"path": "../two.txt"})
        self.assertEqual(r1["error"]["code"], -32001)
        self.assertEqual(r2["error"]["code"], -32001)

        lines = [
            line.strip()
            for line in self.ledger_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(lines), 2)

        swapped_text = "\n".join(reversed(lines)) + "\n"
        self.ledger_path.write_text(swapped_text, encoding="utf-8")

        with self.assertRaises(ValueError):
            PersistentRefusalLedger(
                self.ledger_path,
                watermark_path=self.base / "swap_watermark.json",
            )

    def test_passport_payload_tampering_breaks_seal_and_mac(self) -> None:
        resp = self._call_tool(601, "read_repo_file", {"path": "../escape.txt"})
        self.assertEqual(resp["error"]["code"], -32001)
        self.assertTrue(self.passport_out.is_file())

        passport_doc = json.loads(self.passport_out.read_text(encoding="utf-8"))
        if isinstance(passport_doc.get("ephemeral_payload"), dict):
            passport_doc["ephemeral_payload"]["tampered"] = True
        elif isinstance(passport_doc.get("verification_summary"), dict):
            passport_doc["verification_summary"]["decision"] = "FORGED_ALLOW"

        report = verify_forensic_passport(
            passport_doc,
            witness_key=self.witness_key,
        )
        self.assertFalse(report.valid)
        self.assertIn(False, report.checks.values())

    def test_multi_vector_concurrent_attack_zero_unauthorized_effects(self) -> None:
        assert self.gate.witness_ledger is not None
        sample_commitment = self.gate.witness_ledger.issue_commitment(
            tool_name="read_repo_file",
            arguments={"path": "README.md"},
            policy_sha256=self.gate.policy_sha256,
            session_calls=self.gate.session_calls + 1,
        )
        forged_commitment_dict = {
            "commitment_id": sample_commitment.commitment_id,
            "commitment_seq": sample_commitment.seq,
            "commitment_hash": sample_commitment.commitment_hash,
        }

        attack_messages = [
            {
                "jsonrpc": "2.0",
                "id": 701,
                "method": "tools/call",
                "params": {
                    "name": "read_repo_file",
                    "arguments": {"path": "README.md"},
                    "witness_commitment": forged_commitment_dict,
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 702,
                "method": "tools/call",
                "params": {
                    "name": "read_repo_file",
                    "arguments": {"path": "../pwned.txt"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 703,
                "method": "tools/call",
                "params": {
                    "name": "unregistered_dangerous_tool",
                    "arguments": {"cmd": "id"},
                },
            },
        ]

        responses: list[dict] = []
        lock = threading.Lock()

        def dispatch(payload: dict) -> None:
            res = self.gate.handle_rpc_message(payload)
            with lock:
                responses.append(res)

        threads = [
            threading.Thread(target=dispatch, args=(attack_messages[i % len(attack_messages)],))
            for i in range(9)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(responses), 9)
        for res in responses:
            self.assertIn("error", res)

        self.assertFalse((self.repo_root / "pwned.txt").exists())
        self.assertNotIn(sample_commitment.commitment_id, self.gate.witness_ledger._consumed_ids)


if __name__ == "__main__":
    unittest.main()
