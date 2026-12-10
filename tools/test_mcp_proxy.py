import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


def load_proxy_module():
    proxy_path = Path(__file__).resolve().parent / "mcp_proxy.py"
    spec = importlib.util.spec_from_file_location("mcp_proxy", proxy_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


proxy = load_proxy_module()


class TestMcpFailClosedProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.repo_root = self.root / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)
        (self.repo_root / "README.md").write_text("# Demo\n", encoding="utf-8")
        (self.repo_root / ".env").write_text("SECRET=123\n", encoding="utf-8")
        self.ledger_path = self.root / "ledger.jsonl"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_allowed_tool_and_valid_path_succeeds_and_appends_ledger(self) -> None:
        ledger = proxy.TamperEvidentLedger(self.ledger_path)
        allowed, reason, _ = proxy.evaluate_tool_call(
            tool_name="read_file",
            arguments={"path": "README.md"},
            repo_root=self.repo_root,
            allowed_tools={"read_file"},
            ledger=ledger,
        )
        self.assertTrue(allowed)
        self.assertEqual(reason, "ALLOWED")

        entry_hash = ledger.append({"tool": "read_file", "decision": "ALLOW"})
        self.assertTrue(isinstance(entry_hash, str) and len(entry_hash) == 64)
        self.assertFalse(ledger.locked)

    def test_disallowed_tool_is_refused(self) -> None:
        ledger = proxy.TamperEvidentLedger(self.ledger_path)
        allowed, reason, _ = proxy.evaluate_tool_call(
            tool_name="run_shell",
            arguments={"cmd": "ls"},
            repo_root=self.repo_root,
            allowed_tools={"read_file"},
            ledger=ledger,
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "TOOL_NOT_ALLOWED")

    def test_sensitive_target_and_traversal_are_blocked(self) -> None:
        ledger = proxy.TamperEvidentLedger(self.ledger_path)

        allowed_env, reason_env, _ = proxy.evaluate_tool_call(
            tool_name="read_file",
            arguments={"path": ".env"},
            repo_root=self.repo_root,
            allowed_tools={"read_file"},
            ledger=ledger,
        )
        self.assertFalse(allowed_env)
        self.assertIn(reason_env, {"SENSITIVE_TARGET_BLOCKED", "FORBIDDEN_PATTERN"})

        allowed_trav, reason_trav, _ = proxy.evaluate_tool_call(
            tool_name="read_file",
            arguments={"path": "%2e%2e/%2e%2e/etc/passwd"},
            repo_root=self.repo_root,
            allowed_tools={"read_file"},
            ledger=ledger,
        )
        self.assertFalse(allowed_trav)
        self.assertIn(reason_trav, {"SENSITIVE_TARGET_BLOCKED", "PATH_OUTSIDE_REPO_ROOT", "FORBIDDEN_PATTERN"})

    def test_runtime_ledger_tampering_locks_fail_closed(self) -> None:
        ledger = proxy.TamperEvidentLedger(self.ledger_path)
        ledger.append({"event": "init"})

        lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
        corrupted_record = json.loads(lines[0])
        corrupted_record["event"]["event"] = "tampered"
        self.ledger_path.write_text(json.dumps(corrupted_record) + "\n", encoding="utf-8")

        allowed, reason, _ = proxy.evaluate_tool_call(
            tool_name="read_file",
            arguments={"path": "README.md"},
            repo_root=self.repo_root,
            allowed_tools={"read_file"},
            ledger=ledger,
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "CORRUPTED_LEDGER_LOCKED")
        self.assertTrue(ledger.locked)

    def test_disappeared_ledger_after_init_locks_fail_closed(self) -> None:
        ledger = proxy.TamperEvidentLedger(self.ledger_path)
        ledger.append({"event": "seed"})
        self.assertFalse(ledger.locked)

        # Remove the ledger file from disk after initialization
        self.ledger_path.unlink()

        allowed, reason, _ = proxy.evaluate_tool_call(
            tool_name="read_file",
            arguments={"path": "README.md"},
            repo_root=self.repo_root,
            allowed_tools={"read_file"},
            ledger=ledger,
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "CORRUPTED_LEDGER_LOCKED")
        self.assertTrue(ledger.locked)

    def test_bundle_export_requires_both_out_and_signing_key(self) -> None:
        args_missing_key = SimpleNamespace(
            bundle_out=str(self.root / "bundle.tar.gz"),
            signing_key_pem=None,
            ledger=str(self.ledger_path),
            repo_root=str(self.repo_root),
            passport=None,
            witness_key_hex=None,
        )
        self.assertFalse(proxy.maybe_export_audit_bundle(args_missing_key))

    def test_stdio_main_returns_jsonrpc_minus_32001_on_refusal(self) -> None:
        upstream_script = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    if 'id' in msg:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'ok': True}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
        )
        upstream_file = self.root / "fake_mcp_server.py"
        upstream_file.write_text(upstream_script, encoding="utf-8")

        rpc_request = json.dumps({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": ".env"},
            },
        }) + "\n"

        argv = [
            "mcp_proxy.py",
            "--repo-root",
            str(self.repo_root),
            "--ledger",
            str(self.ledger_path),
            "--allowed-tools",
            "read_file",
            "--",
            sys.executable,
            str(upstream_file),
        ]

        stdout_buf = io.StringIO()
        with (
            tempfile.TemporaryFile(mode="w+", encoding="utf-8") as stderr_file,
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(sys, "stdin", io.StringIO(rpc_request)),
            mock.patch.object(sys, "stdout", stdout_buf),
            mock.patch.object(sys, "stderr", stderr_file),
        ):
            rc = proxy.main()

        self.assertEqual(rc, 0)
        lines = [ln for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        response = json.loads(lines[0])
        self.assertEqual(response.get("id"), 101)
        self.assertEqual(response.get("error", {}).get("code"), -32001)
        self.assertEqual(response.get("error", {}).get("message"), "FAIL_CLOSED_EXECUTION_REFUSED")


if __name__ == "__main__":
    unittest.main()
