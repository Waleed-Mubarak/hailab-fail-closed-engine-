import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.mcp_fail_closed_gate import TOOL_HANDLERS, FailClosedMCPGate


class TestGateExceptionRefusal(unittest.TestCase):
    def test_unexpected_exception_refuses_zeroizes_and_records_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            ledger_path = d / "ledger.jsonl"
            passport_out = d / "passport.json"

            gate = FailClosedMCPGate(
                repo_root=d,
                ledger_path=ledger_path,
                passport_out=passport_out,
                witness_key=b"test-witness-key-32-bytes-long!!",
            )

            args = {"secret": "sensitive-value", "service": "hailab-core"}

            def _boom_executor(*_args, **_kwargs):
                raise RuntimeError("boom")

            with patch.dict(TOOL_HANDLERS, {"demo_tool": lambda _args, _root: None}):
                with patch.object(gate, "_execute_bound_tool", side_effect=_boom_executor):
                    resp = gate.handle_rpc_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "demo_tool", "arguments": args},
                        }
                    )

            # 1. التحقق من الرفض الحتمي وتسجيل سبب الخطأ
            self.assertIn("error", resp)
            self.assertEqual(resp["error"].get("code"), -32001)
            self.assertIn("TOOL_EXECUTION_ERROR:boom", str(resp["error"]))

            # 2. التحقق من تصفير المعاملات الحساسة في الذاكرة
            self.assertEqual(args.get("secret"), "")

            # 3. التحقق من تسجيل أثر الحادثة في السجل دون تسريب القيمة الحساسة
            self.assertTrue(ledger_path.exists(), "Expected ledger.jsonl to be created")
            lines = [
                line
                for line in ledger_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertGreaterEqual(len(lines), 1, "Expected at least one ledger entry")

            entries = [json.loads(line) for line in lines]
            serialized = json.dumps(entries, ensure_ascii=False)
            self.assertIn("TOOL_EXECUTION_ERROR", serialized)
            self.assertNotIn("sensitive-value", serialized)


if __name__ == "__main__":
    unittest.main()
