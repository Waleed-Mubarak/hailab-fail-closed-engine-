import tempfile
import unittest
from pathlib import Path

from tools.mcp_fail_closed_gate import (
    FailClosedMCPGate,
    UnboundExecutionError,
)

DEFAULT_TEST_WITNESS_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


class TestEnforcedGatewayRouting(unittest.TestCase):
    def _make_gate(self, tmp_path: Path) -> FailClosedMCPGate:
        repo_root = Path(__file__).resolve().parents[1]

        return FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=tmp_path / "refusal_ledger.jsonl",
            passport_out=tmp_path / "passport.json",
            witness_key=DEFAULT_TEST_WITNESS_KEY,
            watermark_path=tmp_path / "watermark.json",
        )

    def test_direct_execute_bound_tool_without_commitment_raises_unbound_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = self._make_gate(Path(tmp))
            with self.assertRaises(UnboundExecutionError) as ctx:
                gate._execute_bound_tool(
                    tool_name="check_service_status",
                    arguments={"service": "fail-closed-engine"},
                    commitment=None,
                )
            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_MISSING_COMMITMENT")

    def test_commitment_is_single_use_and_replay_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = self._make_gate(Path(tmp))
            assert gate.witness_ledger is not None

            args = {"service": "fail-closed-engine"}
            expected_call_idx = gate.session_calls
            commitment = gate.witness_ledger.issue_commitment(
                tool_name="check_service_status",
                arguments=args,
                policy_sha256=gate.policy_sha256,
                session_calls=expected_call_idx,
            )

            first = gate._execute_bound_tool(
                tool_name="check_service_status",
                arguments=args,
                commitment=commitment,
            )
            self.assertEqual(first.get("state"), "ACTIVE_GUARDED")
            self.assertIn(commitment.commitment_id, gate._consumed_commitment_ids)

            with self.assertRaises(UnboundExecutionError) as ctx:
                gate._execute_bound_tool(
                    tool_name="check_service_status",
                    arguments=args,
                    commitment=commitment,
                )
            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_COMMITMENT_ALREADY_CONSUMED")

    def test_external_witness_commitment_in_params_is_refused_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = self._make_gate(Path(tmp))
            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "fail-closed-engine"},
                        "witness_commitment": {"commitment_id": "forged-id"},
                    },
                }
            )
            self.assertIn("error", resp)
            reasons = resp["error"]["data"]["reasons"]
            self.assertIn("FORBIDDEN_EXTERNAL_WITNESS_COMMITMENT_IN_PARAMS", reasons)
            self.assertEqual(len(gate._consumed_commitment_ids), 0)


if __name__ == "__main__":
    unittest.main()
