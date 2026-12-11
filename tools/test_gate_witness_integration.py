from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.mcp_fail_closed_gate import FailClosedMCPGate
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
        commitment_meta = resp["result"]["witness_commitment"]
        self.assertEqual(commitment_meta["commitment_seq"], 0)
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


if __name__ == "__main__":
    unittest.main()
