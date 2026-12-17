#!/usr/bin/env python3
"""
Unit & forensic chain tests for Chained Execution Seals (seal_seq, prev_seal_hash, seal_hash)
across FailClosedMCPGate and tools.standalone_verifier.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import standalone_verifier
from tools.mcp_fail_closed_gate import GENESIS_SEAL_HASH, FailClosedMCPGate


class TestChainedExecutionSeals(unittest.TestCase):
    WITNESS_KEY_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    WITNESS_KEY = bytes.fromhex(WITNESS_KEY_HEX)

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.repo_root = self.root / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)
        (self.repo_root / "README.md").write_text("# HAI Lab Test Repo\n", encoding="utf-8")

        self.refusal_ledger = self.root / "refusal_ledger.jsonl"
        self.execution_ledger = self.root / "execution_seals.jsonl"
        self.passport_out = self.root / "gate_passport.json"
        self.witness_key = self.WITNESS_KEY
        self._baseline_patcher = mock.patch(
            "tools.mcp_fail_closed_gate.inspect_frozen_baseline", return_value={}
        )
        self._baseline_patcher.start()

    def tearDown(self) -> None:
        self._baseline_patcher.stop()
        self.tmp_dir.cleanup()

    def _make_gate(self) -> FailClosedMCPGate:
        return FailClosedMCPGate(
            repo_root=self.repo_root,
            ledger_path=self.refusal_ledger,
            passport_out=self.passport_out,
            witness_key=self.witness_key,
            execution_ledger_path=self.execution_ledger,
        )

    def _run_verifier(
        self,
        *,
        with_seals: bool = True,
        output_format: str = "json",
    ) -> tuple[int, str, str]:
        argv = [
            str(self.passport_out),
            "--witness-key-hex",
            self.WITNESS_KEY_HEX,
            "--ledger-jsonl",
            str(self.refusal_ledger),
            "--allow-unverified-baseline",
            "--output-format",
            output_format,
        ]
        if with_seals:
            argv.extend(["--execution-seals-jsonl", str(self.execution_ledger)])

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            exit_code = standalone_verifier.main(argv)
        return exit_code, stdout_buf.getvalue().strip(), stderr_buf.getvalue().strip()

    def _trigger_refusal_passport(self, gate: FailClosedMCPGate) -> None:
        resp = gate.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "execute_shell",
                    "arguments": {"cmd": "id"},
                },
            }
        )
        self.assertIn("error", resp)
        self.assertTrue(self.passport_out.exists())

    def _read_seal_lines(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.execution_ledger.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def _write_seal_lines(self, records: list[dict]) -> None:
        with self.execution_ledger.open("w", encoding="utf-8") as f:
            for rec in records:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def test_valid_chained_execution_seals_pass_verification(self) -> None:
        gate = self._make_gate()

        r1 = gate.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_service_status",
                    "arguments": {"service": "hailab-core"},
                },
            }
        )
        r2 = gate.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "check_service_status",
                    "arguments": {"service": "hailab-auditor"},
                },
            }
        )
        self.assertIn("result", r1)
        self.assertIn("result", r2)
        self._trigger_refusal_passport(gate)

        records = self._read_seal_lines()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["seal_seq"], 0)
        self.assertEqual(records[0]["prev_seal_hash"], GENESIS_SEAL_HASH)
        self.assertEqual(records[1]["seal_seq"], 1)
        self.assertEqual(records[1]["prev_seal_hash"], records[0]["seal_hash"])

        exit_code, out, err = self._run_verifier(with_seals=True, output_format="json")
        self.assertEqual(exit_code, 0, f"stdout={out}\nstderr={err}")
        report = json.loads(out)
        self.assertTrue(report["valid"])
        self.assertTrue(report["execution_seals_verification"]["valid"])
        self.assertTrue(report["execution_seals_verification"]["seal_chain_valid"])
        self.assertEqual(report["execution_seals_verification"]["seal_chain_entries"], 2)

        exit_text, text_out, text_err = self._run_verifier(with_seals=True, output_format="text")
        self.assertEqual(exit_text, 0, f"stdout={text_out}\nstderr={text_err}")
        self.assertIn("EXECUTION SEALS: PASS", text_out)
        self.assertIn("SEAL CHAIN     : PASS", text_out)

    def test_deleted_middle_seal_fails_closed(self) -> None:
        gate = self._make_gate()
        for idx in range(3):
            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": f"svc-{idx}"},
                    },
                }
            )
            self.assertIn("result", resp)
        self._trigger_refusal_passport(gate)

        records = self._read_seal_lines()
        self.assertEqual(len(records), 3)
        self._write_seal_lines([records[0], records[2]])

        exit_code, out, err = self._run_verifier(with_seals=True, output_format="json")
        self.assertEqual(exit_code, 2, f"stdout={out}\nstderr={err}")
        report = json.loads(out)
        self.assertFalse(report["valid"])
        self.assertFalse(report["execution_seals_verification"]["seal_chain_valid"])
        self.assertIn("EXECUTION_SEAL_SEQ_MISMATCH_LINE_2", report["errors"])
        self.assertIn("EXECUTION_SEAL_PREV_HASH_MISMATCH_LINE_2", report["errors"])

    def test_reordered_seals_fail_closed(self) -> None:
        gate = self._make_gate()
        for idx in range(2):
            resp = gate.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": f"svc-{idx}"},
                    },
                }
            )
            self.assertIn("result", resp)
        self._trigger_refusal_passport(gate)

        records = self._read_seal_lines()
        self._write_seal_lines([records[1], records[0]])

        exit_code, out, err = self._run_verifier(with_seals=True, output_format="json")
        self.assertEqual(exit_code, 2, f"stdout={out}\nstderr={err}")
        report = json.loads(out)
        self.assertFalse(report["valid"])
        self.assertFalse(report["execution_seals_verification"]["seal_chain_valid"])
        self.assertIn("EXECUTION_SEAL_SEQ_MISMATCH_LINE_1", report["errors"])
        self.assertIn("EXECUTION_SEAL_PREV_HASH_MISMATCH_LINE_1", report["errors"])

    def test_tampered_seal_hash_fails_closed(self) -> None:
        gate = self._make_gate()
        resp = gate.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_service_status",
                    "arguments": {"service": "hailab-core"},
                },
            }
        )
        self.assertIn("result", resp)
        self._trigger_refusal_passport(gate)

        records = self._read_seal_lines()
        records[0]["seal_hash"] = "f" * 64
        self._write_seal_lines(records)

        exit_code, out, err = self._run_verifier(with_seals=True, output_format="json")
        self.assertEqual(exit_code, 2, f"stdout={out}\nstderr={err}")
        report = json.loads(out)
        self.assertFalse(report["valid"])
        self.assertFalse(report["execution_seals_verification"]["seal_chain_valid"])
        self.assertIn("EXECUTION_SEAL_HASH_MISMATCH_LINE_1", report["errors"])

    def test_backward_compatibility_with_legacy_unchained_seals(self) -> None:
        gate = self._make_gate()
        resp = gate.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "check_service_status",
                    "arguments": {"service": "legacy-svc"},
                },
            }
        )
        self.assertIn("result", resp)
        self._trigger_refusal_passport(gate)

        records = self._read_seal_lines()
        legacy_rec = {
            k: v
            for k, v in records[0].items()
            if k not in {"seal_seq", "prev_seal_hash", "seal_hash"}
        }
        self._write_seal_lines([legacy_rec])

        exit_code, out, err = self._run_verifier(with_seals=True, output_format="json")
        self.assertEqual(exit_code, 0, f"stdout={out}\nstderr={err}")
        report = json.loads(out)
        self.assertTrue(report["valid"])
        self.assertTrue(report["execution_seals_verification"]["valid"])
        self.assertTrue(report["execution_seals_verification"]["seal_chain_valid"])
        self.assertEqual(report["execution_seals_verification"]["seal_chain_entries"], 0)

    def test_gate_continues_chain_across_restarts_with_mocked_baseline(self) -> None:
        with mock.patch("tools.mcp_fail_closed_gate.inspect_frozen_baseline", return_value={}):
            gate_run1 = self._make_gate()
            r1 = gate_run1.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "run-1"},
                    },
                }
            )
            self.assertIn("result", r1)

            gate_run2 = self._make_gate()
            r2 = gate_run2.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "check_service_status",
                        "arguments": {"service": "run-2"},
                    },
                }
            )
            self.assertIn("result", r2)

        records = self._read_seal_lines()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["seal_seq"], 1)
        self.assertEqual(records[1]["prev_seal_hash"], records[0]["seal_hash"])


if __name__ == "__main__":
    unittest.main()
