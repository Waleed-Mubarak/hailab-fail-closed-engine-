#!/usr/bin/env python3
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tools.mcp_fail_closed_gate import FailClosedMCPGate


class TestRealGateAndSigkillProof(unittest.TestCase):
    def test_1_live_double_url_encoded_traversal_blocked_and_sealed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo_root = Path.cwd()

            gate = FailClosedMCPGate(
                repo_root=repo_root,
                ledger_path=tmp / "refusal.jsonl",
                passport_out=tmp / "passport.json",
                execution_ledger_path=tmp / "exec.jsonl",
                witness_key=b"0" * 32,
                baseline_cache_ttl_sec=0.0,
            )

            attack_msg = {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "read_repo_file",
                    "arguments": {
                        "path": "%252e%252e%252f%252e%252e%252fetc%252fpasswd"
                    },
                },
            }

            resp = gate.handle_rpc_message(attack_msg)
            self.assertIn("error", resp)
            self.assertEqual(resp["error"]["message"], "FAIL_CLOSED_EXECUTION_REFUSED")
            reasons = resp["error"]["data"]["reasons"]
            self.assertTrue(any("FORBIDDEN_PATTERN" in r for r in reasons))
            self.assertTrue(resp["error"]["data"]["passport_verified"])
            self.assertFalse((tmp / "exec.jsonl").exists())

    def test_2_real_os_sigkill_mid_seal_leaves_uncorrupted_ledger_and_intent_witness(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo_root = Path.cwd()
            exec_ledger = tmp / "exec.jsonl"
            ready_file = tmp / "precommit.ready"

            env = os.environ.copy()
            env["PYTHONPATH"] = str(repo_root)
            env["HAILAB_ALLOW_FAULT_HOOK"] = "1"
            env["HAILAB_SEAL_PRECOMMIT_READY_FILE"] = str(ready_file)

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "tools.mcp_fail_closed_gate",
                    "--repo-root",
                    str(repo_root),
                    "--ledger",
                    str(tmp / "refusal.jsonl"),
                    "--passport-out",
                    str(tmp / "passport.json"),
                    "--execution-ledger",
                    str(exec_ledger),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )

            try:
                valid_call = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 202,
                        "method": "tools/call",
                        "params": {
                            "name": "check_service_status",
                            "arguments": {"service": "fail-closed-engine"},
                        },
                    }
                )
                assert proc.stdin is not None
                proc.stdin.write(valid_call + "\n")
                proc.stdin.flush()

                deadline = time.monotonic() + 8.0
                while not ready_file.exists() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        err = proc.stderr.read() if proc.stderr else ""
                        self.fail(f"Gate exited early (rc={proc.returncode}): {err}")
                    time.sleep(0.01)

                self.assertTrue(ready_file.exists(), "Process never reached precommit point")

                os.kill(proc.pid, signal.SIGKILL)
                rc = proc.wait(timeout=3.0)
                self.assertEqual(rc, -signal.SIGKILL)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    if pipe is not None:
                        pipe.close()

            self.assertFalse(exec_ledger.exists())
            pending_intent = tmp / ".seal_intents" / "intent_0.pending"
            self.assertTrue(pending_intent.exists())
            intent_data = json.loads(pending_intent.read_text(encoding="utf-8"))
            self.assertEqual(intent_data["state"], "SEAL_INTENT_PENDING")
            self.assertEqual(intent_data["seal_seq"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
