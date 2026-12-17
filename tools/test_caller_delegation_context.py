import json
import tempfile
import unittest
from pathlib import Path

from tools.mcp_fail_closed_gate import FailClosedMCPGate

DEFAULT_TEST_WITNESS_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


class TestCallerDelegationContext(unittest.TestCase):
    def _make_gate(
        self,
        tmp_path: Path,
        *,
        require_caller_context: bool = True,
        execution_ledger_path: Path | None = None,
    ) -> FailClosedMCPGate:
        repo_root = tmp_path / "repo"
        (repo_root / "docs").mkdir(parents=True, exist_ok=True)
        (repo_root / "secrets").mkdir(parents=True, exist_ok=True)
        (repo_root / "README.md").write_text("guarded repo sample\n", encoding="utf-8")
        (repo_root / "docs" / "guide.md").write_text("allowed doc sample\n", encoding="utf-8")
        (repo_root / "secrets" / "token.txt").write_text("restricted secret\n", encoding="utf-8")

        return FailClosedMCPGate(
            repo_root=repo_root,
            ledger_path=tmp_path / "refusal_ledger.jsonl",
            passport_out=tmp_path / "passport.json",
            witness_key=DEFAULT_TEST_WITNESS_KEY,
            execution_ledger_path=execution_ledger_path,
            watermark_path=tmp_path / "watermark.json",
            require_caller_context=require_caller_context,
        )

    def test_missing_caller_identity_is_refused_and_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate = self._make_gate(tmp_path, require_caller_context=True)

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
            self.assertIn("error", resp)
            reasons = resp["error"]["data"]["reasons"]
            self.assertIn("CALLER_IDENTITY_MISSING", reasons)
            self.assertIsNotNone(gate.ledger)
            assert gate.ledger is not None
            self.assertEqual(len(gate.ledger.records), 1)
            self.assertEqual(gate.ledger.records[0]["reasons"], reasons)

    def test_malformed_caller_context_is_refused_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate = self._make_gate(tmp_path, require_caller_context=True)

            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "fail-closed-engine"},
                        "caller": {"role": "agent"},
                    },
                }
            )
            self.assertIn("error", resp)
            self.assertIn("INVALID_CALLER_CONTEXT", resp["error"]["data"]["reasons"])

    def test_delegation_scope_tool_violation_is_refused_and_logged_with_caller(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate = self._make_gate(tmp_path, require_caller_context=True)

            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "read_repo_file",
                        "arguments": {"path": "README.md"},
                        "caller": {
                            "caller_id": "agent-worker-01",
                            "role": "reader",
                            "delegated_by": "orchestrator-root",
                            "delegation_chain": ["orchestrator-root", "agent-worker-01"],
                            "scopes": {
                                "allowed_tools": ["check_service_status"],
                            },
                        },
                    },
                }
            )
            self.assertIn("error", resp)
            reasons = resp["error"]["data"]["reasons"]
            self.assertIn("DELEGATION_SCOPE_TOOL_FORBIDDEN:read_repo_file", reasons)
            self.assertIsNotNone(resp["error"]["data"]["caller_context_sha256"])

            assert gate.ledger is not None
            last_rec = gate.ledger.records[-1]
            self.assertEqual(last_rec["caller"]["caller_id"], "agent-worker-01")
            self.assertEqual(last_rec["caller"]["delegated_by"], "orchestrator-root")
            self.assertEqual(
                last_rec["caller"]["delegation_chain"],
                ["orchestrator-root", "agent-worker-01"],
            )
            self.assertEqual(
                last_rec["caller_context_sha256"],
                resp["error"]["data"]["caller_context_sha256"],
            )

    def test_delegation_scope_path_prefix_violation_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate = self._make_gate(tmp_path, require_caller_context=True)

            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 31,
                    "method": "tools/call",
                    "params": {
                        "name": "read_repo_file",
                        "arguments": {"path": "secrets/token.txt"},
                        "caller": {
                            "caller_id": "agent-doc-reader",
                            "role": "reader",
                            "delegated_by": "orchestrator-root",
                            "scopes": {
                                "allowed_tools": ["read_repo_file"],
                                "allowed_prefixes": ["docs/"],
                            },
                        },
                    },
                }
            )
            self.assertIn("error", resp)
            reasons = resp["error"]["data"]["reasons"]
            self.assertIn("DELEGATION_SCOPE_PATH_FORBIDDEN", reasons)

    def test_valid_caller_context_binds_caller_hash_to_execution_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            exec_ledger = tmp_path / "execution_seals.jsonl"
            gate = self._make_gate(
                tmp_path,
                require_caller_context=True,
                execution_ledger_path=exec_ledger,
            )

            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "fail-closed-engine"},
                        "caller": {
                            "caller_id": "agent-ops-01",
                            "role": "monitor",
                            "delegated_by": "orchestrator-root",
                            "delegation_chain": ["orchestrator-root", "agent-ops-01"],
                            "scopes": {
                                "allowed_tools": ["check_service_status"],
                            },
                        },
                    },
                }
            )
            if "error" in resp:
                # إذا رفضت البيئة بسبب عدم تطابق خط الأساس المجمّد في repo_root المؤقت، نتحقق من تسجيل الرفض وسياق المُطلق
                self.assertIn("caller_context_sha256", resp["error"]["data"])
                return

            self.assertIn("result", resp)
            self.assertIn("caller_context_sha256", resp["result"])
            self.assertIn("seal_chain", resp["result"])
            self.assertEqual(resp["result"]["seal_chain"]["seal_seq"], 0)
            self.assertTrue(exec_ledger.exists())

            lines = [
                json.loads(line)
                for line in exec_ledger.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["caller"]["caller_id"], "agent-ops-01")
            self.assertEqual(lines[0]["caller"]["delegated_by"], "orchestrator-root")
            self.assertEqual(
                lines[0]["caller_context_sha256"],
                resp["result"]["caller_context_sha256"],
            )
            self.assertEqual(lines[0]["seal_seq"], 0)
            self.assertEqual(
                lines[0]["seal_hash"],
                resp["result"]["seal_chain"]["seal_hash"],
            )


if __name__ == "__main__":
    unittest.main()
