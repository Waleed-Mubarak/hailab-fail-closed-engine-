import tempfile
import unittest
from pathlib import Path

from tools.mcp_fail_closed_gate import (
    FailClosedMCPGate,
    UnboundExecutionError,
    _tool_check_service_status,
)

DEFAULT_TEST_WITNESS_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


class TestEnforcedGatewayRouting(unittest.TestCase):
    def _make_gate(self, tmp_path: Path) -> FailClosedMCPGate:
        repo_root = tmp_path / "repo"
        repo_root.mkdir(parents=True, exist_ok=True)
        (repo_root / "README.md").write_text("test repo content\n", encoding="utf-8")

        return FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=tmp_path / "refusal_ledger.jsonl",
            passport_out=tmp_path / "passport.json",
            witness_key=DEFAULT_TEST_WITNESS_KEY,
            watermark_path=tmp_path / "watermark.json",
        )

    def test_direct_invoke_gated_handler_without_grant_raises_unbound_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = self._make_gate(Path(tmp))
            with self.assertRaises(UnboundExecutionError) as ctx:
                gate._invoke_gated_handler(
                    tool_name="check_service_status",
                    handler=_tool_check_service_status,
                    args={"service": "fail-closed-engine"},
                )
            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_GATE_BYPASS_BLOCKED")

    def test_grant_is_single_use_and_cleared_after_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gate = self._make_gate(Path(tmp))
            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "fail-closed-engine"},
                    },
                }
            )
            self.assertIn("result", resp)
            self.assertIsNone(gate._active_execution_grant)

            with self.assertRaises(UnboundExecutionError) as ctx:
                gate._invoke_gated_handler(
                    tool_name="check_service_status",
                    handler=_tool_check_service_status,
                    args={"service": "fail-closed-engine"},
                )
            self.assertEqual(ctx.exception.code, "FAIL_CLOSED_GATE_BYPASS_BLOCKED")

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
            self.assertIsNone(gate._active_execution_grant)


if __name__ == "__main__":
    unittest.main()
