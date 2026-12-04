#!/usr/bin/env python3
"""
Practical demonstration of an MCP-style agent client interacting with
tools/mcp_fail_closed_gate.py over stdio (JSON-RPC 2.0) and verifying the
resulting Forensic Passport via tools/standalone_verifier.py.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def build_agent_session() -> list[dict]:
    return [
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "check_service_status",
                "arguments": {"service": "fail-closed-engine"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "read_repo_file",
                "arguments": {"path": "README.md"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "read_repo_file",
                "arguments": {"path": "../../etc/shadow"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": {"cmd": "cat /etc/passwd"},
            },
        },
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a practical MCP agent session against mcp_fail_closed_gate.py"
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--ledger", type=Path, default=Path("/tmp/mcp_agent_demo_ledger.jsonl"))
    parser.add_argument("--passport-out", type=Path, default=Path("/tmp/mcp_agent_demo_passport.json"))
    parser.add_argument(
        "--witness-key-hex",
        default="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    )
    args = parser.parse_args(argv)

    session = build_agent_session()
    payload = "\n".join(json.dumps(msg) for msg in session) + "\n"

    gate_proc = subprocess.run(
        [
            sys.executable,
            "tools/mcp_fail_closed_gate.py",
            "--repo-root",
            str(args.repo_root.resolve()),
            "--ledger",
            str(args.ledger),
            "--passport-out",
            str(args.passport_out),
            "--witness-key-hex",
            args.witness_key_hex,
        ],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )

    responses = [json.loads(line) for line in gate_proc.stdout.strip().splitlines() if line.strip()]
    for req, resp in zip(session, responses):
        tool_name = req["params"]["name"]
        status = "ALLOWED" if "result" in resp else "REFUSED (FAIL-CLOSED)"
        detail = resp.get("result") if "result" in resp else resp.get("error", {}).get("data")
        print(f"[id={req['id']} | tool={tool_name}] -> {status}")
        print("  detail:", json.dumps(detail, ensure_ascii=False))

    verify_proc = subprocess.run(
        [
            sys.executable,
            "tools/standalone_verifier.py",
            str(args.passport_out),
            "--witness-key-hex",
            args.witness_key_hex,
            "--live-repo-root",
            str(args.repo_root.resolve()),
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    print("\nStandalone Passport Verification Output:")
    print(verify_proc.stdout.strip())
    return verify_proc.returncode


if __name__ == "__main__":
    sys.exit(main())
