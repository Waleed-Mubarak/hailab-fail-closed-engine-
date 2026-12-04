#!/usr/bin/env python3
"""
Real Fail-Closed JSON-RPC / MCP Tool Gate for AI Agents.
Intercepts tool calls over stdin/stdout, enforces frozen baseline & policy checks,
maintains a persistent hash-chained refusal ledger, and issues Forensic Passports.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any, Callable

from tools.forensic_passport import (
    build_forensic_passport,
    inspect_frozen_baseline,
    verify_forensic_passport,
)


ALLOWED_TOOLS: dict[str, dict[str, Any]] = {
    "read_repo_file": {
        "max_path_len": 200,
        "forbidden_substrings": ["..", "/etc/", "/root/", "~/.ssh", "id_rsa"],
    },
    "check_service_status": {
        "max_path_len": 100,
        "forbidden_substrings": [";", "&&", "|", "`", "$("],
    },
}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class PersistentRefusalLedger:
    """سجل رفض مستمر على القرص يحافظ على تسلسل التجزئة وقاعدة التصفير."""

    def __init__(self, ledger_path: Path) -> None:
        self.ledger_path = ledger_path
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.records: list[dict[str, Any]] = []
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.ledger_path.exists():
            return
        for line in self.ledger_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                self.records.append(json.loads(line))

    def _last_hash(self) -> str | None:
        if not self.records:
            return None
        return str(self.records[-1].get("receipt_hash"))

    def append_refusal(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        reasons: list[str],
        zeroized: bool = False,
    ) -> dict[str, Any]:
        seq = len(self.records)
        prev_hash = self._last_hash()
        receipt_type = "ZEROIZATION_RECEIPT" if zeroized else "REFUSAL_RECEIPT"

        payload = {
            "seq": seq,
            "receipt_type": receipt_type,
            "zeroized": zeroized,
            "tool_name": tool_name,
            "arguments": arguments,
            "reasons": reasons,
            "prev_receipt_hash": prev_hash,
        }
        receipt_hash = _sha256_text(_canonical_json(payload))
        record = {**payload, "receipt_hash": receipt_hash}

        self.records.append(record)
        with self.ledger_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record


def _tool_read_repo_file(args: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    rel_path = str(args.get("path", ""))
    target = (repo_root / rel_path).resolve()
    if repo_root.resolve() not in target.parents and target != repo_root.resolve():
        raise PermissionError("PATH_OUTSIDE_REPO_ROOT")
    if not target.exists() or not target.is_file():
        raise FileNotFoundError("FILE_NOT_FOUND")
    content = target.read_text(encoding="utf-8", errors="replace")
    return {"path": rel_path, "bytes": len(content.encode("utf-8")), "preview": content[:300]}


def _tool_check_service_status(args: dict[str, Any], _repo_root: Path) -> dict[str, Any]:
    service = str(args.get("service", "fail-closed-engine"))
    return {"service": service, "state": "ACTIVE_GUARDED"}


TOOL_HANDLERS: dict[str, Callable[[dict[str, Any], Path], dict[str, Any]]] = {
    "read_repo_file": _tool_read_repo_file,
    "check_service_status": _tool_check_service_status,
}


class FailClosedMCPGate:
    def __init__(
        self,
        *,
        repo_root: Path,
        ledger_path: Path,
        passport_out: Path,
        witness_key: bytes,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.ledger = PersistentRefusalLedger(ledger_path)
        self.passport_out = passport_out
        self.witness_key = witness_key

    def _evaluate_request(self, tool_name: str, arguments: dict[str, Any]) -> list[str]:
        reasons: list[str] = []

        # 1. فحص سلامة الأساس المجمّد الحي في المستودع
        baseline_status = inspect_frozen_baseline(self.repo_root)
        for scope_key, info in baseline_status.items():
            if not info.get("matched"):
                reasons.append(f"FROZEN_BASELINE_DRIFT:{scope_key}:{info.get('status')}")

        # 2. التحقق من السماح للأداة
        policy = ALLOWED_TOOLS.get(tool_name)
        if policy is None:
            reasons.append(f"TOOL_NOT_ALLOWED:{tool_name}")
            return reasons

        # 3. فحص المدخلات ضد الأنماط الخطرة
        serialized_args = _canonical_json(arguments)
        if len(serialized_args) > policy["max_path_len"] * 4:
            reasons.append("ARGUMENTS_TOO_LARGE")

        lowered = serialized_args.lower()
        for bad in policy["forbidden_substrings"]:
            if bad.lower() in lowered:
                reasons.append(f"FORBIDDEN_PATTERN:{bad}")

        return reasons

    def handle_rpc_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        msg_id = msg.get("id")
        method = msg.get("method")

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"status": "ok", "mode": "fail-closed"}}

        if method != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unsupported method: {method}"},
            }

        params = msg.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {"raw_arguments": arguments}

        reasons = self._evaluate_request(tool_name, arguments)

        if reasons:
            record = self.ledger.append_refusal(
                tool_name=tool_name,
                arguments=arguments,
                reasons=reasons,
                zeroized=False,
            )
            passport_doc = build_forensic_passport(
                repo_root=self.repo_root,
                ephemeral_payload={"records": self.ledger.records},
                bundle_manifest={"gate": "mcp_fail_closed_gate.v1", "tool": tool_name},
                verification_summary={"decision": "FAIL_CLOSED_REFUSED", "reasons": reasons},
                witness_key=self.witness_key,
            )
            self.passport_out.parent.mkdir(parents=True, exist_ok=True)
            self.passport_out.write_text(
                json.dumps(passport_doc, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            report = verify_forensic_passport(
                passport_doc,
                witness_key=self.witness_key,
                live_repo_root=self.repo_root,
            )
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32001,
                    "message": "FAIL_CLOSED_EXECUTION_REFUSED",
                    "data": {
                        "reasons": reasons,
                        "refusal_seq": record["seq"],
                        "receipt_hash": record["receipt_hash"],
                        "passport_file": str(self.passport_out),
                        "passport_sha256": passport_doc["seal"]["passport_sha256"],
                        "passport_verified": report.valid,
                    },
                },
            }

        handler = TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"No handler for tool: {tool_name}"},
            }

        try:
            result = handler(arguments, self.repo_root)
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32002, "message": f"TOOL_EXECUTION_ERROR:{exc}"},
            }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HAI Lab Fail-Closed JSON-RPC Gate")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--ledger", type=Path, default=Path("/tmp/hailab_refusal_ledger.jsonl"))
    parser.add_argument("--passport-out", type=Path, default=Path("/tmp/hailab_gate_passport.json"))
    parser.add_argument("--witness-key-hex", default="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    args = parser.parse_args(argv)

    gate = FailClosedMCPGate(
        repo_root=args.repo_root,
        ledger_path=args.ledger,
        passport_out=args.passport_out,
        witness_key=bytes.fromhex(args.witness_key_hex),
    )

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            resp = gate.handle_rpc_message(msg if isinstance(msg, dict) else {})
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"PARSE_ERROR:{exc}"},
            }
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    return 0


if __name__ == "__main__":
    sys.exit(main())
