#!/usr/bin/env python3
"""Transparent Fail-Closed MCP stdio Proxy (-32001 deterministic boundary)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

DEFAULT_FORBIDDEN_PATTERNS = (
    "../",
    "..\\",
    ".git/config",
    ".env",
    "id_rsa",
    "id_ed25519",
    "/etc/shadow",
    "/etc/passwd",
)

DEFAULT_SENSITIVE_FILENAMES = {
    ".env",
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "id_ed25519.pub",
    "shadow",
    "passwd",
    "authorized_keys",
    "known_hosts",
}

DEFAULT_SENSITIVE_PATH_SUFFIXES = (
    "/.env",
    "/.git/config",
    "/.ssh/id_rsa",
    "/.ssh/id_ed25519",
    "/etc/shadow",
    "/etc/passwd",
)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@contextmanager
def file_lock(lock_target: Path) -> Iterator[None]:
    """Exclusive advisory lock on POSIX systems to prevent ledger races."""
    if fcntl is None:
        yield
        return
    lock_path = lock_target.with_suffix(lock_target.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)


class TamperEvidentLedger:
    """Append-only hash-chained ledger that locks on corruption."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.locked = False
        self.lock_reason: str | None = None
        self.last_hash = "GENESIS"
        self._had_file_on_disk = path.exists()
        with file_lock(self.path):
            self._load_and_verify()

    def _entry_hash(self, prev_hash: str, payload: dict[str, Any]) -> str:
        raw = f"{prev_hash}|{canonical_json(payload)}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _load_and_verify(self) -> None:
        if not self.path.exists():
            if self._had_file_on_disk:
                self.locked = True
                self.lock_reason = "CORRUPTED_LEDGER_LOCKED: ledger file disappeared after initialization"
                return
            self.last_hash = "GENESIS"
            return

        self._had_file_on_disk = True
        prev = "GENESIS"
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        entry_prev = record["prev_hash"]
                        entry_hash = record["hash"]
                        payload = record["event"]
                    except Exception as exc:
                        self.locked = True
                        self.lock_reason = f"CORRUPTED_LEDGER_LOCKED: malformed entry at line {line_no} ({exc})"
                        return

                    if entry_prev != prev:
                        self.locked = True
                        self.lock_reason = f"CORRUPTED_LEDGER_LOCKED: broken chain at line {line_no}"
                        return

                    expected = self._entry_hash(prev, payload)
                    if entry_hash != expected:
                        self.locked = True
                        self.lock_reason = f"CORRUPTED_LEDGER_LOCKED: hash mismatch at line {line_no}"
                        return

                    prev = entry_hash
        except OSError as exc:
            self.locked = True
            self.lock_reason = f"CORRUPTED_LEDGER_LOCKED: unreadable ledger ({exc})"
            return

        self.last_hash = prev

    def refresh_and_verify(self) -> bool:
        """Re-verifies disk state before any decision or write."""
        with file_lock(self.path):
            if self.locked:
                return False
            self._load_and_verify()
            return not self.locked

    def append(self, event: dict[str, Any]) -> str:
        with file_lock(self.path):
            if self.locked:
                raise RuntimeError(self.lock_reason or "CORRUPTED_LEDGER_LOCKED")
            self._load_and_verify()
            if self.locked:
                raise RuntimeError(self.lock_reason or "CORRUPTED_LEDGER_LOCKED")

            self.path.parent.mkdir(parents=True, exist_ok=True)
            entry_hash = self._entry_hash(self.last_hash, event)
            record = {
                "prev_hash": self.last_hash,
                "hash": entry_hash,
                "event": event,
            }
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(canonical_json(record) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._had_file_on_disk = True
            self.last_hash = entry_hash
            return entry_hash


def extract_candidate_paths(arguments: Any) -> list[str]:
    paths: list[str] = []
    if isinstance(arguments, dict):
        for key, val in arguments.items():
            if isinstance(val, str) and (
                "path" in key.lower()
                or "file" in key.lower()
                or "dir" in key.lower()
                or "/" in val
                or "\\" in val
                or "%" in val
            ):
                paths.append(val)
            elif isinstance(val, (dict, list)):
                paths.extend(extract_candidate_paths(val))
    elif isinstance(arguments, list):
        for item in arguments:
            paths.extend(extract_candidate_paths(item))
    return paths


def _is_sensitive_target(target: Path, raw_candidate: str) -> tuple[bool, str]:
    decoded = urllib.parse.unquote(raw_candidate).replace("\\", "/")
    decoded_lower = decoded.lower()

    for marker in ("../", "..\\"):
        if marker in raw_candidate or marker in decoded_lower:
            return True, f"Traversal marker '{marker}' detected in '{raw_candidate}'"

    raw_parts = Path(raw_candidate.replace("\\", "/")).parts
    decoded_parts = Path(decoded).parts
    if ".." in raw_parts or ".." in decoded_parts:
        return True, f"Parent traversal segment '..' detected in '{raw_candidate}'"

    name_lower = target.name.lower()
    if name_lower in DEFAULT_SENSITIVE_FILENAMES:
        return True, f"Sensitive filename '{target.name}' blocked"

    normalized_target = target.as_posix().lower()
    for suffix in DEFAULT_SENSITIVE_PATH_SUFFIXES:
        if normalized_target.endswith(suffix) or decoded_lower.endswith(suffix):
            return True, f"Sensitive path pattern '{suffix}' blocked"

    return False, ""


def evaluate_tool_call(
    tool_name: str,
    arguments: Any,
    repo_root: Path,
    allowed_tools: set[str] | None,
    ledger: TamperEvidentLedger,
    forbidden_patterns: tuple[str, ...] = DEFAULT_FORBIDDEN_PATTERNS,
) -> tuple[bool, str, str]:
    """Returns (allowed, reason_code, message)."""
    if not ledger.refresh_and_verify():
        return False, "CORRUPTED_LEDGER_LOCKED", ledger.lock_reason or "CORRUPTED_LEDGER_LOCKED"

    if allowed_tools is not None and tool_name not in allowed_tools:
        return False, "TOOL_NOT_ALLOWED", f"Tool '{tool_name}' is not in explicit allowlist"

    serialized_args = canonical_json(arguments)
    decoded_args = urllib.parse.unquote(serialized_args)
    for pat in forbidden_patterns:
        pat_l = pat.lower()
        if (
            pat_l in serialized_args.lower()
            or pat_l in decoded_args.lower()
            or pat_l in tool_name.lower()
        ):
            return False, "FORBIDDEN_PATTERN", f"Blocked forbidden pattern '{pat}' in tool call '{tool_name}'"

    resolved_root = repo_root.resolve()
    for candidate in extract_candidate_paths(arguments):
        decoded_candidate = urllib.parse.unquote(candidate)
        if os.path.isabs(decoded_candidate):
            target = Path(decoded_candidate).resolve()
        else:
            target = (resolved_root / decoded_candidate).resolve()

        is_sensitive, sens_reason = _is_sensitive_target(target, candidate)
        if is_sensitive:
            return False, "SENSITIVE_TARGET_BLOCKED", sens_reason

        try:
            target.relative_to(resolved_root)
        except ValueError:
            return False, "PATH_OUTSIDE_REPO_ROOT", f"Path '{candidate}' resolves outside repo root '{resolved_root}'"

    return True, "ALLOWED", "Permitted by fail-closed policy"


def write_rpc_message(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def forward_and_collect_response(proc: subprocess.Popen[str], rpc_msg: dict[str, Any]) -> None:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(rpc_msg, ensure_ascii=False) + "\n")
    proc.stdin.flush()

    if rpc_msg.get("id") is not None:
        upstream_line = proc.stdout.readline()
        if upstream_line:
            sys.stdout.write(upstream_line)
            sys.stdout.flush()


def maybe_export_audit_bundle(args: argparse.Namespace) -> bool:
    """Exports a signed audit bundle at session end if configured."""
    if not args.bundle_out and not args.signing_key_pem:
        return True

    if args.bundle_out and not args.signing_key_pem:
        sys.stderr.write("[hailab-proxy] Error: --bundle-out requires --signing-key-pem\n")
        return False

    if args.signing_key_pem and not args.bundle_out:
        sys.stderr.write("[hailab-proxy] Error: --signing-key-pem requires --bundle-out\n")
        return False

    exporter = Path(__file__).resolve().parent / "export_audit_bundle.py"
    if not exporter.exists():
        sys.stderr.write(f"[hailab-proxy] Error: exporter not found at {exporter}\n")
        return False

    cmd = [
        sys.executable,
        str(exporter),
        "--ledger",
        args.ledger,
        "--repo-root",
        args.repo_root,
        "--signing-key-pem",
        args.signing_key_pem,
        "--out",
        args.bundle_out,
    ]
    if args.passport:
        cmd.extend(["--passport", args.passport])
    if args.witness_key_hex:
        cmd.extend(["--witness-key-hex", args.witness_key_hex])

    env = os.environ.copy()
    repo_parent = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = f"{repo_parent}:{env['PYTHONPATH']}" if env.get("PYTHONPATH") else repo_parent

    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(f"[hailab-proxy] Audit bundle export failed: {res.stderr.strip()}\n")
        return False

    sys.stderr.write(f"[hailab-proxy] Audit bundle exported to {args.bundle_out}\n")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="HAI Lab Fail-Closed MCP Proxy")
    parser.add_argument("--repo-root", required=True, help="Allowed repository root directory")
    parser.add_argument("--ledger", required=True, help="Path to tamper-evident JSONL ledger")
    parser.add_argument(
        "--allowed-tools",
        nargs="*",
        default=None,
        help="Explicit allowlist of permitted MCP tool names (omit to allow any non-forbidden tool)",
    )
    parser.add_argument("--passport", default=None, help="Optional forensic passport path for bundle export")
    parser.add_argument("--witness-key-hex", default=None, help="Optional witness key hex for bundle export")
    parser.add_argument("--signing-key-pem", default=None, help="Optional Ed25519 private key PEM for bundle export")
    parser.add_argument("--bundle-out", default=None, help="Optional output path (.tar.gz) on clean proxy exit")
    parser.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Upstream MCP server command")
    args = parser.parse_args()

    upstream_cmd = list(args.upstream_cmd)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]

    if not upstream_cmd:
        sys.stderr.write("Error: specify upstream MCP server command after '--'\n")
        return 2

    repo_root = Path(args.repo_root)
    ledger = TamperEvidentLedger(Path(args.ledger))
    allowed_tools = set(args.allowed_tools) if args.allowed_tools is not None else None

    proc = subprocess.Popen(
        upstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    exit_code = 0
    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue

            try:
                rpc_msg = json.loads(line)
            except json.JSONDecodeError as exc:
                write_rpc_message({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                })
                continue

            method = rpc_msg.get("method")
            msg_id = rpc_msg.get("id")

            if method == "tools/call":
                params = rpc_msg.get("params") or {}
                tool_name = str(params.get("name", ""))
                arguments = params.get("arguments") or {}
                allowed, reason_code, detail = evaluate_tool_call(
                    tool_name=tool_name,
                    arguments=arguments,
                    repo_root=repo_root,
                    allowed_tools=allowed_tools,
                    ledger=ledger,
                )

                if allowed:
                    allow_event = {
                        "ts": time.time(),
                        "method": method,
                        "tool": tool_name,
                        "decision": "ALLOW",
                        "code": 0,
                        "reason": reason_code,
                        "detail": detail,
                    }
                    try:
                        ledger.append(allow_event)
                    except RuntimeError:
                        allowed = False
                        reason_code = "CORRUPTED_LEDGER_LOCKED"
                        detail = ledger.lock_reason or "CORRUPTED_LEDGER_LOCKED"
                    except Exception as exc:
                        allowed = False
                        reason_code = "LEDGER_APPEND_FAILED"
                        detail = f"Refused due to ledger write failure: {exc}"

                if not allowed:
                    refusal_event = {
                        "ts": time.time(),
                        "method": method,
                        "tool": tool_name,
                        "decision": "REFUSE",
                        "code": -32001,
                        "reason": reason_code,
                        "detail": detail,
                    }
                    try:
                        if not ledger.locked:
                            ledger.append(refusal_event)
                    except Exception:
                        pass

                    if msg_id is not None:
                        write_rpc_message({
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {
                                "code": -32001,
                                "message": "FAIL_CLOSED_EXECUTION_REFUSED",
                                "data": {
                                    "reason": reason_code,
                                    "detail": detail,
                                    "ledger_locked": ledger.locked,
                                },
                            },
                        })
                    continue

            forward_and_collect_response(proc, rpc_msg)
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

    if not maybe_export_audit_bundle(args):
        exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
