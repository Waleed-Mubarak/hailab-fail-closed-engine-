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

    def test_stdio_main_returns_jsonrpc_minus_32001_on_refusal(self) -> None:
        import io
        import sys
        from unittest import mock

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
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(sys, "stdin", io.StringIO(rpc_request)),
            mock.patch.object(sys, "stdout", stdout_buf),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
            rc = proxy.main()

        self.assertEqual(rc, 0)
        lines = [ln for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        response = json.loads(lines[0])
        self.assertEqual(response.get("id"), 101)
        self.assertEqual(response.get("error", {}).get("code"), -32001)
        self.assertEqual(response.get("error", {}).get("message"), "FAIL_CLOSED_EXECUTION_REFUSED")
