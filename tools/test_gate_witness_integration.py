from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tools.forensic_passport import verify_forensic_passport
from tools.mcp_fail_closed_gate import FailClosedMCPGate, PersistentRefusalLedger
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


if __name__ == "__main__":
    unittest.main()
