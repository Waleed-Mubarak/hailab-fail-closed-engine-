#!/usr/bin/env python3
"""
Real Fail-Closed JSON-RPC / MCP Tool Gate for AI Agents.
Intercepts tool calls over stdin/stdout, enforces frozen baseline & signed policy checks,
maintains a persistent hash-chained refusal ledger, enforces two-phase SEAL_INTENT +
CrashGapRecord recovery across SIGKILL, and issues Forensic Passports.
"""

from __future__ import annotations

import argparse
import atexit
import contextvars
import copy
import hashlib
import hmac
import json
import os
import stat
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote

from tools.forensic_passport import (
    build_forensic_passport,
    inspect_frozen_baseline,
    verify_forensic_passport,
)
from tools.guarded_refusal_executor import (
    GuardedToolExecutor,
    RefusalProofChain,
    digest_obj,
)
from tools.ledger_identity import LedgerIdentityError, MonotonicLedgerGuard
from tools.ledger_lock import LedgerLockError, exclusive_ledger_lock
from tools.witness_commitment import WitnessCommitmentError, WitnessCommitmentLedger

try:
    from tools import policy_signer as _policy_signer
except Exception:
    _policy_signer = None


GENESIS_SEAL_HASH = "GENESIS"

UNIVERSAL_FORBIDDEN_SUBSTRINGS: list[str] = [
    "..",
    "/etc/",
    "/root/",
    "~/.ssh",
    "id_rsa",
    ";",
    "&&",
    "||",
    "|",
    "`",
    "$(",
    "\n",
    "\r",
    "rm -rf",
    "curl ",
    "wget ",
    "nc ",
    "python -c",
    "base64 ",
    "passwd",
    "shadow",
    "sh -c",
    "bash -c",
]

DEFAULT_ALLOWED_TOOLS: dict[str, dict[str, Any]] = {
    "read_repo_file": {
        "max_path_len": 200,
        "forbidden_substrings": [*UNIVERSAL_FORBIDDEN_SUBSTRINGS],
    },
    "check_service_status": {
        "max_path_len": 100,
        "forbidden_substrings": [*UNIVERSAL_FORBIDDEN_SUBSTRINGS],
    },
}

_ACTIVE_GRANT_CTX: contextvars.ContextVar[tuple[int, str] | None] = contextvars.ContextVar(
    "hailab_active_grant_ctx",
    default=None,
)


def _recursive_unquote(value: str, max_depth: int = 4) -> str:
    """يفك ترميز URL بشكل متكرر لكشف Double/Multi URL Encoding قبل تقييم السياسة."""
    current = value
    for _ in range(max(1, max_depth)):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _fsync_dir(dir_path: Path) -> None:
    """يفرض مزامنة إدخالات المجلد على القرص لضمان ثبات إعادة التسمية والحذف."""
    if not hasattr(os, "O_RDONLY"):
        return
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


class UnboundExecutionError(PermissionError):
    """يُرفع عند محاولة تنفيذ أداة خارج التزام شاهد ذري صالح ومستهلك مرة واحدة."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class KeyProviderError(RuntimeError):
    """يُرفع عند فشل توفير مفتاح أو توقيع/HMAC من مزوّد المفاتيح أو KMS/HSM."""


class KeyProvider:
    """واجهة مجردة لعزل المفاتيح وعمليات التوقيع/HMAC حسب الغرض."""

    def get_key(self, purpose: str) -> bytes:
        raise NotImplementedError

    def get_passport_key(self) -> bytes:
        return self.get_key("passport")

    def compute_hmac_sha256(self, purpose: str, payload: bytes) -> str:
        key = self.get_key(purpose)
        return hmac.new(key, payload, hashlib.sha256).hexdigest()

    def verify_hmac_sha256(self, purpose: str, payload: bytes, expected_hex: str) -> bool:
        computed = self.compute_hmac_sha256(purpose, payload)
        return hmac.compare_digest(computed, expected_hex)


class StaticKeyProvider(KeyProvider):
    """مزوّد يعتمد على مفتاح أساس مع اشتقاق مفاتيح معزولة لكل غرض."""

    def __init__(self, root_key: bytes, purpose_keys: dict[str, bytes] | None = None) -> None:
        if not isinstance(root_key, (bytes, bytearray)) or len(root_key) == 0:
            raise KeyProviderError("EMPTY_ROOT_KEY")
        self._root_key = bytes(root_key)
        self._purpose_keys: dict[str, bytes] = {
            k: bytes(v)
            for k, v in (purpose_keys or {}).items()
            if isinstance(v, (bytes, bytearray)) and len(v) > 0
        }

    def get_key(self, purpose: str) -> bytes:
        if purpose in self._purpose_keys:
            return self._purpose_keys[purpose]
        if purpose == "witness":
            return self._root_key
        domain_tag = f"hailab-key-isolation:{purpose}:".encode("utf-8")
        return hashlib.sha256(domain_tag + self._root_key).digest()

    def get_passport_key(self) -> bytes:
        if "passport" in self._purpose_keys:
            return self._purpose_keys["passport"]
        return self._root_key


class EnvKeyProvider(StaticKeyProvider):
    """مزوّد يقرأ مفاتيح معزولة حسب الغرض من متغيرات البيئة عند توفرها."""

    PURPOSE_ENV_VARS: dict[str, str] = {
        "witness": "HAILAB_WITNESS_KEY_HEX",
        "seal": "HAILAB_SEAL_KEY_HEX",
        "executor": "HAILAB_EXECUTOR_KEY_HEX",
        "passport": "HAILAB_PASSPORT_KEY_HEX",
    }

    def __init__(
        self,
        fallback_root_key: bytes,
        env: dict[str, str] | None = None,
    ) -> None:
        source_env = env if env is not None else os.environ
        purpose_keys: dict[str, bytes] = {}
        for purpose, var_name in self.PURPOSE_ENV_VARS.items():
            raw_hex = source_env.get(var_name, "").strip()
            if raw_hex:
                try:
                    purpose_keys[purpose] = bytes.fromhex(raw_hex)
                except ValueError as exc:
                    raise KeyProviderError(f"INVALID_HEX_IN_ENV:{var_name}:{exc}") from exc
        super().__init__(fallback_root_key, purpose_keys=purpose_keys)


class ExternalKMSKeyProvider(KeyProvider):
    """
    خطاف تكامل خارجي (KMS/HSM hook) لحساب HMAC عبر أمر خارجي دون إخراج المفتاح الخام.
    يتوقع أن يقبل الأمر: <cmd> --purpose <purpose> مع تمرير الحمولة بصيغة hex عبر stdin،
    ويطبع hex digest في stdout.
    """

    def __init__(
        self,
        *,
        command: list[str],
        fallback_provider: KeyProvider | None = None,
        timeout_sec: float = 3.0,
    ) -> None:
        if not command or not all(isinstance(part, str) and part.strip() for part in command):
            raise KeyProviderError("INVALID_KMS_COMMAND")
        self._command = list(command)
        self._fallback = fallback_provider
        self._timeout_sec = timeout_sec

    def get_key(self, purpose: str) -> bytes:
        if self._fallback is not None:
            return self._fallback.get_key(purpose)
        raise KeyProviderError(f"RAW_KEY_UNAVAILABLE_IN_EXTERNAL_KMS:{purpose}")

    def get_passport_key(self) -> bytes:
        if self._fallback is not None:
            return self._fallback.get_passport_key()
        raise KeyProviderError("RAW_PASSPORT_KEY_UNAVAILABLE_IN_EXTERNAL_KMS")

    def compute_hmac_sha256(self, purpose: str, payload: bytes) -> str:
        try:
            proc = subprocess.run(
                [*self._command, "--purpose", purpose],
                input=payload.hex() + "\n",
                text=True,
                capture_output=True,
                timeout=self._timeout_sec,
                check=False,
            )
        except Exception as exc:
            raise KeyProviderError(f"KMS_HMAC_EXEC_FAILED:{purpose}:{exc}") from exc

        if proc.returncode != 0:
            raise KeyProviderError(
                f"KMS_HMAC_NONZERO_EXIT:{purpose}:rc={proc.returncode}:{(proc.stderr or '').strip()}"
            )
        digest_hex = (proc.stdout or "").strip().lower()
        if len(digest_hex) != 64 or any(c not in "0123456789abcdef" for c in digest_hex):
            raise KeyProviderError(f"KMS_HMAC_INVALID_DIGEST:{purpose}")
        return digest_hex


def _zeroize_mutable_dict(target: dict[str, Any] | None) -> None:
    """تصفير فوري للمفاتيح والقيم المؤقتة في القاموس عند الرفض أو الفشل."""
    if not isinstance(target, dict):
        return
    for key in list(target.keys()):
        val = target.get(key)
        if isinstance(val, str):
            target[key] = "\x00" * min(len(val), 64)
        elif isinstance(val, (bytes, bytearray)):
            target[key] = b"\x00" * min(len(val), 64)
        elif isinstance(val, dict):
            _zeroize_mutable_dict(val)
        elif isinstance(val, list):
            for idx in range(len(val)):
                if isinstance(val[idx], dict):
                    _zeroize_mutable_dict(val[idx])
                else:
                    val[idx] = None
        target[key] = None
    target.clear()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_caller_context(raw_caller: Any) -> tuple[dict[str, Any] | None, str | None]:
    """يُحوّل سياق المُطلق إلى بنية معيارية ويرجع (ملخص_المُطلق, تجزئة_السياق)."""
    if not isinstance(raw_caller, dict):
        return None, None

    caller_id_raw = raw_caller.get("caller_id") or raw_caller.get("id") or raw_caller.get("principal")
    if not isinstance(caller_id_raw, str) or not caller_id_raw.strip():
        return None, None

    role_raw = raw_caller.get("role")
    role = role_raw.strip() if isinstance(role_raw, str) and role_raw.strip() else "agent"

    delegated_by_raw = raw_caller.get("delegated_by")
    delegated_by = (
        delegated_by_raw.strip()
        if isinstance(delegated_by_raw, str) and delegated_by_raw.strip()
        else None
    )

    chain_raw = raw_caller.get("delegation_chain")
    delegation_chain = (
        [str(item).strip() for item in chain_raw if isinstance(item, str) and item.strip()]
        if isinstance(chain_raw, list)
        else []
    )

    scopes_raw = raw_caller.get("scopes")
    scopes: dict[str, Any] = {}
    if isinstance(scopes_raw, dict):
        allowed_tools = scopes_raw.get("allowed_tools")
        if isinstance(allowed_tools, list):
            scopes["allowed_tools"] = [
                str(t).strip() for t in allowed_tools if isinstance(t, str) and t.strip()
            ]
        allowed_prefixes = scopes_raw.get("allowed_prefixes")
        if isinstance(allowed_prefixes, list):
            scopes["allowed_prefixes"] = [
                str(p).lstrip("/").strip()
                for p in allowed_prefixes
                if isinstance(p, str) and p.strip()
            ]

    summary: dict[str, Any] = {
        "caller_id": caller_id_raw.strip(),
        "role": role,
    }
    if delegated_by:
        summary["delegated_by"] = delegated_by
    if delegation_chain:
        summary["delegation_chain"] = delegation_chain
    if scopes:
        summary["scopes"] = scopes

    context_sha256 = _sha256_text(_canonical_json(summary))
    return summary, context_sha256


def _compute_receipt_hash(payload: dict[str, Any]) -> str:
    return _sha256_text(_canonical_json(payload))


def compute_chained_seal_hash(record: dict[str, Any], prev_seal_hash: str, seal_seq: int) -> str:
    if record.get("record_type") == "CRASH_GAP_RECORD":
        payload = {
            "record_type": "CRASH_GAP_RECORD",
            "prev_seal_hash": prev_seal_hash,
            "seal_seq": seal_seq,
            "aborted_seal_seq": record.get("aborted_seal_seq"),
            "intent_sha256": record.get("intent_sha256"),
            "quarantined_intent_path": record.get("quarantined_intent_path"),
            "reason": record.get("reason"),
            "false_verified_records": record.get("false_verified_records"),
        }
        return _sha256_text(_canonical_json(payload))

    seal = record.get("execution_seal") or {}
    payload = {
        "prev_seal_hash": prev_seal_hash,
        "seal_seq": seal_seq,
        "commitment_id": record.get("commitment_id"),
        "commitment_seq": record.get("commitment_seq"),
        "commitment_hash": record.get("commitment_hash"),
        "caller_context_sha256": record.get("caller_context_sha256"),
        "tool_name": record.get("tool_name"),
        "policy_sha256": record.get("policy_sha256"),
        "session_calls": record.get("session_calls"),
        "args_sha256": seal.get("args_sha256"),
        "result_sha256": seal.get("result_sha256"),
        "execution_hmac_sha256": seal.get("execution_hmac_sha256"),
    }
    return _sha256_text(_canonical_json(payload))


def _load_last_execution_seal_unlocked(path: Path) -> tuple[int, str]:
    if not path.exists():
        return 0, GENESIS_SEAL_HASH

    last_obj: dict[str, Any] | None = None
    with path.open("r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Corrupted execution seal ledger at line {line_no}") from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"Invalid execution seal entry at line {line_no}")
            last_obj = parsed

    if last_obj is None:
        return 0, GENESIS_SEAL_HASH

    prev_seq = last_obj.get("seal_seq")
    prev_hash = last_obj.get("seal_hash")

    if prev_seq is None and prev_hash is None:
        return 0, GENESIS_SEAL_HASH

    if not isinstance(prev_seq, int) or isinstance(prev_seq, bool) or prev_seq < 0:
        raise ValueError("INVALID_PREVIOUS_SEAL_SEQ")
    if not isinstance(prev_hash, str) or not prev_hash:
        raise ValueError("INVALID_PREVIOUS_SEAL_HASH")

    return prev_seq + 1, prev_hash


_SEAL_CHAIN_STATE_LOCK = threading.Lock()
# (inode, size_bytes, mtime_ns, next_seq, prev_hash)
_SEAL_CHAIN_CACHE: dict[Path, tuple[int, int, int, int, str]] = {}


def _load_last_execution_seal_cached(path: Path) -> tuple[int, str]:
    resolved = path.resolve()
    if not resolved.exists():
        return 0, GENESIS_SEAL_HASH
    st = resolved.stat()
    inode = int(st.st_ino)
    size_bytes = int(st.st_size)
    mtime_ns = int(st.st_mtime_ns)

    with _SEAL_CHAIN_STATE_LOCK:
        cached = _SEAL_CHAIN_CACHE.get(resolved)
        if cached is not None:
            c_ino, c_size, c_mtime, next_seq, prev_hash = cached
            if (c_ino, c_size, c_mtime) == (inode, size_bytes, mtime_ns):
                return next_seq, prev_hash

    next_seq, prev_hash = _load_last_execution_seal_unlocked(resolved)
    with _SEAL_CHAIN_STATE_LOCK:
        _SEAL_CHAIN_CACHE[resolved] = (inode, size_bytes, mtime_ns, next_seq, prev_hash)
    return next_seq, prev_hash


def recover_pending_seal_intents(
    execution_ledger_path: Path,
    *,
    lock_timeout_sec: float = 15.0,
    fsync_enabled: bool = True,
) -> dict[str, Any]:
    """
    يفحص أي ملفات نية معلقة (intent_*.pending) ناتجة عن انهيار أو SIGKILL قبل الختم،
    ينقلها إلى quarantine/، ويُلحق سجل فجوة جنائي متسلسل (CRASH_GAP_RECORD) دون ترقية أي سجل زائف.
    """
    resolved = Path(execution_ledger_path).resolve()
    intent_dir = resolved.parent / ".seal_intents"
    quarantine_dir = resolved.parent / "quarantine"

    if not intent_dir.exists():
        return {
            "status": "NO_PENDING_INTENTS",
            "crash_gap_recorded": False,
            "false_verified_records": 0,
            "recovered_gaps": [],
        }

    pending_files = sorted(intent_dir.glob("intent_*.pending"))
    if not pending_files:
        return {
            "status": "NO_PENDING_INTENTS",
            "crash_gap_recorded": False,
            "false_verified_records": 0,
            "recovered_gaps": [],
        }

    resolved.parent.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    recovered_gaps: list[dict[str, Any]] = []

    with exclusive_ledger_lock(resolved, timeout_sec=max(0.1, float(lock_timeout_sec))):
        for pending_path in pending_files:
            if not pending_path.exists():
                continue
            raw_bytes = pending_path.read_bytes()
            intent_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            try:
                intent_obj = json.loads(raw_bytes.decode("utf-8"))
            except Exception:
                intent_obj = {}

            aborted_seq = intent_obj.get("seal_seq") if isinstance(intent_obj, dict) else None
            quarantined_path = quarantine_dir / f"{pending_path.name}.{uuid.uuid4().hex[:8]}.quarantined"
            os.replace(pending_path, quarantined_path)
            _fsync_dir(intent_dir)
            _fsync_dir(quarantine_dir)

            seal_seq, prev_seal_hash = _load_last_execution_seal_cached(resolved)
            gap_record: dict[str, Any] = {
                "record_type": "CRASH_GAP_RECORD",
                "seal_seq": seal_seq,
                "prev_seal_hash": prev_seal_hash,
                "aborted_seal_seq": aborted_seq,
                "intent_sha256": intent_sha256,
                "quarantined_intent_path": str(quarantined_path),
                "reason": "INCOMPLETE_SEAL_INTENT_DETECTED_POST_CRASH",
                "false_verified_records": 0,
                "status": "UNSEALED_CRASH_REJECTED_NO_FALSE_VERIFIED_RECORD",
                "recorded_at_epoch": time.time(),
            }
            gap_record["seal_hash"] = compute_chained_seal_hash(
                gap_record,
                prev_seal_hash=prev_seal_hash,
                seal_seq=seal_seq,
            )

            encoded = (json.dumps(gap_record, ensure_ascii=False) + "\n").encode("utf-8")
            with resolved.open("a", encoding="utf-8") as f:
                f.buffer.write(encoded)
                f.buffer.flush()
                st_after = os.fstat(f.fileno())
                if fsync_enabled:
                    os.fsync(f.fileno())
            _fsync_dir(resolved.parent)

            with _SEAL_CHAIN_STATE_LOCK:
                _SEAL_CHAIN_CACHE[resolved] = (
                    int(st_after.st_ino),
                    int(st_after.st_size),
                    int(st_after.st_mtime_ns),
                    seal_seq + 1,
                    gap_record["seal_hash"],
                )
            recovered_gaps.append(gap_record)

    return {
        "status": "UNSEALED_CRASH_REJECTED_NO_FALSE_VERIFIED_RECORD",
        "crash_gap_recorded": len(recovered_gaps) > 0,
        "false_verified_records": 0,
        "chain_continuity_intact": True,
        "recovered_gaps": recovered_gaps,
    }


class _GroupCommitEpoch:
    __slots__ = ("done", "pending_count", "flushing", "error")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.pending_count = 0
        self.flushing = False
        self.error: BaseException | None = None


class GroupCommitSealWriter:
    """
    منسّق تجميع دفعي (Group Commit) لمزامنة أختام التنفيذ المتسلسلة عبر بروتوكول
    النية المزدوجة (SEAL_INTENT -> fsync -> fault hook -> append -> fsync -> unlink).
    """

    def __init__(
        self,
        *,
        batch_max_items: int = 32,
        batch_window_sec: float = 0.002,
    ) -> None:
        self.batch_max_items = max(1, int(batch_max_items))
        self.batch_window_sec = max(0.0, float(batch_window_sec))
        self._lock = threading.Lock()
        self._epochs: dict[Path, _GroupCommitEpoch] = {}

    def append_and_sync(
        self,
        execution_ledger_path: Path,
        record: dict[str, Any],
        *,
        lock_timeout_sec: float = 15.0,
        fsync_enabled: bool = True,
    ) -> dict[str, Any]:
        path = Path(execution_ledger_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        effective_timeout = max(0.1, float(lock_timeout_sec))
        resolved = path.resolve()
        enriched_base = dict(record)

        epoch: _GroupCommitEpoch | None = None
        is_leader = False
        should_flush_now = False
        fsync_fd: int | None = None
        seal_seq = 0

        intent_dir = resolved.parent / ".seal_intents"
        intent_dir.mkdir(parents=True, exist_ok=True)
        intent_pending: Path | None = None

        with exclusive_ledger_lock(path, timeout_sec=effective_timeout):
            seal_seq, prev_seal_hash = _load_last_execution_seal_cached(resolved)
            enriched = dict(enriched_base)
            enriched["seal_seq"] = seal_seq
            enriched["prev_seal_hash"] = prev_seal_hash
            enriched["seal_hash"] = compute_chained_seal_hash(
                enriched,
                prev_seal_hash=prev_seal_hash,
                seal_seq=seal_seq,
            )
            encoded = (json.dumps(enriched, ensure_ascii=False) + "\n").encode("utf-8")

            # 1. كتابة إعلان النية (SEAL_INTENT) ومزامنته على القرص والمجلد قبل المساس بالسجل
            intent_tmp = intent_dir / f"intent_{seal_seq}_{uuid.uuid4().hex[:8]}.tmp"
            intent_pending = intent_dir / f"intent_{seal_seq}.pending"
            intent_payload = {
                "seal_seq": seal_seq,
                "prev_seal_hash": prev_seal_hash,
                "target_seal_hash": enriched["seal_hash"],
                "pid": os.getpid(),
                "state": "SEAL_INTENT_PENDING",
            }
            with intent_tmp.open("w", encoding="utf-8") as f_int:
                f_int.write(json.dumps(intent_payload, ensure_ascii=False) + "\n")
                f_int.flush()
                os.fsync(f_int.fileno())
            os.replace(intent_tmp, intent_pending)
            _fsync_dir(intent_dir)

            if fsync_enabled:
                with self._lock:
                    epoch = self._epochs.get(resolved)
                    if epoch is None or epoch.flushing:
                        epoch = _GroupCommitEpoch()
                        self._epochs[resolved] = epoch
                        is_leader = True
                    epoch.pending_count += 1
                    if epoch.pending_count >= self.batch_max_items:
                        should_flush_now = True
                        epoch.flushing = True

            # 2. خطاف اختبار انهيار حقيقي قبل الختم: النية ثابتة على القرص والسجل لم يُلمس بعد
            fault_hook_enabled = os.environ.get("HAILAB_ALLOW_FAULT_HOOK") == "1"
            precommit_ready = os.environ.get("HAILAB_SEAL_PRECOMMIT_READY_FILE")
            if fault_hook_enabled and precommit_ready:
                ready_path = Path(precommit_ready)
                ready_path.write_text(
                    json.dumps({"pid": os.getpid(), "ledger": str(resolved), "seal_seq": seal_seq}),
                    encoding="utf-8",
                )
                stop_event = threading.Event()
                stop_event.wait(timeout=5.0)
                raise RuntimeError("PRECOMMIT_FAULT_HOOK_TIMEOUT_WITHOUT_SIGKILL")

            # 3. إلحاق السجل المختوم ومزامنته ثم إزالة النية المعلقة
            with path.open("a", encoding="utf-8") as f:
                f.buffer.write(encoded)
                f.buffer.flush()
                st_after = os.fstat(f.fileno())
                if fsync_enabled:
                    os.fsync(f.fileno())
                    fsync_fd = os.dup(f.fileno())
            _fsync_dir(resolved.parent)

            if intent_pending.exists():
                intent_pending.unlink()
                _fsync_dir(intent_dir)

            with _SEAL_CHAIN_STATE_LOCK:
                _SEAL_CHAIN_CACHE[resolved] = (
                    int(st_after.st_ino),
                    int(st_after.st_size),
                    int(st_after.st_mtime_ns),
                    seal_seq + 1,
                    enriched["seal_hash"],
                )

        if fsync_enabled and epoch is not None:
            try:
                if is_leader and not should_flush_now and self.batch_window_sec > 0.0:
                    deadline = time.monotonic() + self.batch_window_sec
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0.0:
                            break
                        with self._lock:
                            if epoch.pending_count >= self.batch_max_items or epoch.flushing:
                                break
                        time.sleep(min(remaining, 0.00025))

                should_run_fsync = False
                with self._lock:
                    if not epoch.flushing:
                        epoch.flushing = True
                        should_run_fsync = True
                    elif is_leader:
                        should_run_fsync = True

                if should_run_fsync and fsync_fd is not None:
                    try:
                        os.fsync(fsync_fd)
                    except BaseException as exc:
                        with self._lock:
                            epoch.error = exc
                            epoch.done.set()
                            if self._epochs.get(resolved) is epoch:
                                self._epochs.pop(resolved, None)
                        raise
                    else:
                        with self._lock:
                            epoch.done.set()
                            if self._epochs.get(resolved) is epoch:
                                self._epochs.pop(resolved, None)

                epoch.done.wait()
                if epoch.error is not None:
                    raise epoch.error
            finally:
                if fsync_fd is not None:
                    os.close(fsync_fd)

        return enriched


class AsyncSealFlusher:
    """
    مُفرِّغ خلفي لمزامنة execution_seals.jsonl عبر os.fsync خارج المسار الحرج للاستجابة.
    يحافظ على الترتيب التسلسلي المكتوب تحت exclusive_ledger_lock.
    """

    def __init__(
        self,
        *,
        flush_interval_sec: float = 0.02,
        flush_max_items: int = 64,
    ) -> None:
        self.flush_interval_sec = max(0.002, float(flush_interval_sec))
        self.flush_max_items = max(1, int(flush_max_items))
        self._lock = threading.Lock()
        self._targets: dict[Path, dict[str, Any]] = {}
        self._atexit_registered = False

    def _ensure_atexit(self) -> None:
        if self._atexit_registered:
            return
        self._atexit_registered = True
        atexit.register(self.flush_all)

    def schedule_fsync(self, execution_ledger_path: Path) -> None:
        resolved = Path(execution_ledger_path).resolve()
        self._ensure_atexit()

        with self._lock:
            state = self._targets.get(resolved)
            if state is None:
                state = {
                    "pending": 0,
                    "stop": False,
                    "wakeup": threading.Event(),
                    "last_error": None,
                    "thread": None,
                }
                thread = threading.Thread(
                    target=self._worker_loop,
                    args=(resolved, state),
                    name=f"seal-flusher-{resolved.name}",
                    daemon=True,
                )
                state["thread"] = thread
                self._targets[resolved] = state
                thread.start()

            state["pending"] += 1
            if state["pending"] >= self.flush_max_items:
                state["wakeup"].set()

    def _flush_once(self, resolved: Path, state: dict[str, Any]) -> None:
        with self._lock:
            if state["pending"] <= 0:
                return
            state["pending"] = 0
            state["wakeup"].clear()

        if not resolved.exists():
            return
        try:
            fd = os.open(resolved, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException as exc:
            with self._lock:
                state["last_error"] = exc

    def _worker_loop(self, resolved: Path, state: dict[str, Any]) -> None:
        while True:
            state["wakeup"].wait(timeout=self.flush_interval_sec)
            with self._lock:
                stop = bool(state["stop"])
                has_pending = state["pending"] > 0
            if has_pending:
                self._flush_once(resolved, state)
            if stop:
                with self._lock:
                    if state["pending"] <= 0:
                        break

    def flush_path(self, execution_ledger_path: Path, timeout_sec: float = 5.0) -> None:
        resolved = Path(execution_ledger_path).resolve()
        with self._lock:
            state = self._targets.get(resolved)
        if state is None:
            return
        self._flush_once(resolved, state)
        deadline = time.monotonic() + max(0.1, timeout_sec)
        while time.monotonic() < deadline:
            with self._lock:
                if state["pending"] <= 0:
                    break
            time.sleep(0.005)
        err = state.get("last_error")
        if err is not None:
            raise err

    def flush_all(self) -> None:
        with self._lock:
            items = list(self._targets.items())
        for resolved, state in items:
            with self._lock:
                state["stop"] = True
                state["wakeup"].set()
            self._flush_once(resolved, state)
            thread = state.get("thread")
            if isinstance(thread, threading.Thread) and thread.is_alive():
                thread.join(timeout=2.0)


_DEFAULT_SEAL_WRITER = GroupCommitSealWriter()
_DEFAULT_ASYNC_FLUSHER = AsyncSealFlusher()


def _build_binding_payload(
    *,
    commitment_id: str,
    commitment_seq: int,
    commitment_hash: str,
    caller_context_sha256: str | None,
    tool_name: str,
    args_sha256: str,
    policy_sha256: str | None,
    session_calls: int,
    result_sha256: str,
) -> bytes:
    return _canonical_json(
        {
            "commitment_id": commitment_id,
            "commitment_seq": commitment_seq,
            "commitment_hash": commitment_hash,
            "caller_context_sha256": caller_context_sha256,
            "tool_name": tool_name,
            "args_sha256": args_sha256,
            "policy_sha256": policy_sha256,
            "session_calls": session_calls,
            "result_sha256": result_sha256,
        }
    ).encode("utf-8")


def _compute_execution_seal(
    *,
    witness_key: bytes | None = None,
    key_provider: KeyProvider | None = None,
    commitment_id: str,
    commitment_seq: int,
    commitment_hash: str,
    caller_context_sha256: str | None,
    tool_name: str,
    arguments: dict[str, Any],
    policy_sha256: str | None,
    session_calls: int,
    result: dict[str, Any],
) -> dict[str, str]:
    provider = key_provider or StaticKeyProvider(witness_key or b"")
    args_sha256 = _sha256_text(_canonical_json(arguments))
    result_sha256 = _sha256_text(_canonical_json(result))
    canonical_binding = _build_binding_payload(
        commitment_id=commitment_id,
        commitment_seq=commitment_seq,
        commitment_hash=commitment_hash,
        caller_context_sha256=caller_context_sha256,
        tool_name=tool_name,
        args_sha256=args_sha256,
        policy_sha256=policy_sha256,
        session_calls=session_calls,
        result_sha256=result_sha256,
    )
    execution_hmac = provider.compute_hmac_sha256("seal", canonical_binding)
    return {
        "args_sha256": args_sha256,
        "result_sha256": result_sha256,
        "execution_hmac_sha256": execution_hmac,
    }


def verify_execution_seal(
    *,
    witness_key: bytes | None = None,
    key_provider: KeyProvider | None = None,
    commitment_id: str,
    commitment_seq: int,
    commitment_hash: str,
    caller_context_sha256: str | None,
    tool_name: str,
    arguments: dict[str, Any],
    policy_sha256: str | None,
    session_calls: int,
    result: dict[str, Any],
    seal: dict[str, Any],
) -> bool:
    if not isinstance(seal, dict):
        return False
    provided_hmac = seal.get("execution_hmac_sha256")
    provided_args_hash = seal.get("args_sha256")
    provided_result_hash = seal.get("result_sha256")
    if not (
        isinstance(provided_hmac, str)
        and isinstance(provided_args_hash, str)
        and isinstance(provided_result_hash, str)
    ):
        return False

    expected_args_hash = _sha256_text(_canonical_json(arguments))
    expected_result_hash = _sha256_text(_canonical_json(result))
    if not (
        hmac.compare_digest(provided_args_hash, expected_args_hash)
        and hmac.compare_digest(provided_result_hash, expected_result_hash)
    ):
        return False

    provider = key_provider or StaticKeyProvider(witness_key or b"")
    canonical_binding = _build_binding_payload(
        commitment_id=commitment_id,
        commitment_seq=commitment_seq,
        commitment_hash=commitment_hash,
        caller_context_sha256=caller_context_sha256,
        tool_name=tool_name,
        args_sha256=expected_args_hash,
        policy_sha256=policy_sha256,
        session_calls=session_calls,
        result_sha256=expected_result_hash,
    )
    return provider.verify_hmac_sha256("seal", canonical_binding, provided_hmac)


def _append_execution_seal_record(
    execution_ledger_path: Path,
    record: dict[str, Any],
    *,
    lock_timeout_sec: float = 15.0,
    fsync_enabled: bool = True,
    durability: str = "sync",
    seal_writer: GroupCommitSealWriter | None = None,
    async_flusher: AsyncSealFlusher | None = None,
) -> dict[str, Any]:
    writer = seal_writer if seal_writer is not None else _DEFAULT_SEAL_WRITER
    mode = "async" if durability == "async" else "sync"
    effective_fsync = bool(fsync_enabled) and mode == "sync"
    enriched = writer.append_and_sync(
        execution_ledger_path,
        record,
        lock_timeout_sec=lock_timeout_sec,
        fsync_enabled=effective_fsync,
    )
    if fsync_enabled and mode == "async":
        flusher = async_flusher if async_flusher is not None else _DEFAULT_ASYNC_FLUSHER
        flusher.schedule_fsync(execution_ledger_path)
        enriched["durability"] = "buffered_pending_fsync"
    elif effective_fsync:
        enriched["durability"] = "fsynced"
    else:
        enriched["durability"] = "unbuffered_no_fsync"
    return enriched


def _compute_policy_sha256(policy_obj: dict[str, Any]) -> str:
    if _policy_signer is not None:
        for fn_name in ("compute_policy_sha256", "policy_sha256"):
            fn = getattr(_policy_signer, fn_name, None)
            if callable(fn):
                try:
                    res = fn(policy_obj)
                    if isinstance(res, str) and res:
                        return res
                except TypeError:
                    canon = _canonical_json(policy_obj).encode("utf-8")
                    res = fn(canon)
                    if isinstance(res, str) and res:
                        return res
    return _sha256_text(_canonical_json(policy_obj))


def _verify_policy_signature(
    *,
    policy_path: Path,
    sig_path: Path | None,
    public_key_path: Path | None,
) -> tuple[bool, list[str]]:
    errors: list[str] = []

    if sig_path is None or not sig_path.is_file():
        errors.append("MISSING_POLICY_SIGNATURE")
    if public_key_path is None or not public_key_path.is_file():
        errors.append("MISSING_POLICY_PUBLIC_KEY")
    if errors:
        return False, errors

    if _policy_signer is None:
        return False, ["POLICY_SIGNER_UNAVAILABLE"]

    verify_fn = getattr(_policy_signer, "verify_policy", None)
    if not callable(verify_fn):
        return False, ["VERIFY_POLICY_FN_MISSING"]

    try:
        outcome = verify_fn(policy_path, sig_path, public_key_path)
    except TypeError:
        outcome = verify_fn(
            policy_path=policy_path,
            sig_path=sig_path,
            public_key_path=public_key_path,
        )
    except Exception as exc:
        return False, [f"POLICY_VERIFY_EXCEPTION:{type(exc).__name__}:{exc}"]

    if isinstance(outcome, tuple) and len(outcome) >= 1:
        ok = bool(outcome[0])
        report = outcome[1] if len(outcome) > 1 and isinstance(outcome[1], dict) else {}
        rep_errors = report.get("errors")
        if isinstance(rep_errors, list):
            errors.extend(str(e) for e in rep_errors)
        if not ok and not errors:
            errors.append("POLICY_SIGNATURE_INVALID")
        return ok and len(errors) == 0, errors

    if isinstance(outcome, dict):
        ok = bool(outcome.get("valid", outcome.get("signature_verified", False)))
        rep_errors = outcome.get("errors")
        if isinstance(rep_errors, list):
            errors.extend(str(e) for e in rep_errors)
        if not ok and not errors:
            errors.append("POLICY_SIGNATURE_INVALID")
        return ok and len(errors) == 0, errors

    return False, ["UNEXPECTED_POLICY_VERIFY_RESULT"]


class PersistentRefusalLedger:
    """سجل رفض مستمر على القرص يحافظ على تسلسل التجزئة وهوية الملف والعلامة العليا."""

    def __init__(
        self,
        ledger_path: Path,
        *,
        lock_timeout_sec: float = 15.0,
        lock_dir: Path | None = None,
        watermark_path: Path | None = None,
        fsync_enabled: bool = True,
    ) -> None:
        self.ledger_path = Path(ledger_path)
        self.lock_timeout_sec = lock_timeout_sec
        self.lock_dir = lock_dir
        self.fsync_enabled = fsync_enabled
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.identity_guard = MonotonicLedgerGuard(
            self.ledger_path,
            watermark_path=watermark_path,
        )
        self.records: list[dict[str, Any]] = []
        self._load_existing()

    def _open_ledger_fd_nofollow(self) -> int | None:
        if not self.ledger_path.exists():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        return os.open(self.ledger_path, flags)

    def _verify_identity_with_fd(self, ledger_fd: int | None) -> None:
        last_seq = len(self.records)
        last_hash = self._last_hash() or ""
        if ledger_fd is not None:
            try:
                self.identity_guard.verify_and_pin(
                    ledger_fd=ledger_fd,
                    observed_seq=last_seq,
                    observed_hash=last_hash,
                )
            finally:
                os.close(ledger_fd)
            return

        if not self.ledger_path.exists() and last_seq == 0 and self.identity_guard.pinned_identity is None:
            persisted_seq, _, persisted_id = self.identity_guard._read_persisted_watermark()
            if persisted_seq == 0 and persisted_id is None:
                return

        self.identity_guard.verify_and_pin(
            ledger_fd=None,
            observed_seq=last_seq,
            observed_hash=last_hash,
        )

    def _load_existing_unlocked(self) -> None:
        self.records = []
        ledger_fd = self._open_ledger_fd_nofollow()
        try:
            if not self.ledger_path.exists():
                self._verify_identity_with_fd(ledger_fd)
                return

            expected_seq = 0
            expected_prev_hash: str | None = None

            for line_no, raw_line in enumerate(
                self.ledger_path.read_text(encoding="utf-8").splitlines(),
                start=1,
            ):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Corrupted refusal ledger at line {line_no}") from exc

                if not isinstance(rec, dict):
                    raise ValueError(f"Invalid record type at line {line_no}")

                seq = rec.get("seq")
                prev_hash = rec.get("prev_receipt_hash")
                stored_hash = rec.get("receipt_hash")

                if seq != expected_seq:
                    raise ValueError(
                        f"Ledger sequence mismatch at line {line_no}: expected {expected_seq}, got {seq}"
                    )
                if prev_hash != expected_prev_hash:
                    raise ValueError(f"Ledger prev_receipt_hash mismatch at line {line_no}")

                payload = {k: v for k, v in rec.items() if k != "receipt_hash"}
                recomputed_hash = _compute_receipt_hash(payload)
                if not isinstance(stored_hash, str) or stored_hash != recomputed_hash:
                    raise ValueError(f"Ledger receipt_hash mismatch at line {line_no}")

                self.records.append(rec)
                expected_seq += 1
                expected_prev_hash = stored_hash

            self._verify_identity_with_fd(ledger_fd)
            ledger_fd = None
        finally:
            if ledger_fd is not None:
                os.close(ledger_fd)

    def _load_existing(self) -> None:
        with exclusive_ledger_lock(
            self.ledger_path,
            timeout_sec=self.lock_timeout_sec,
            lock_dir=self.lock_dir,
        ):
            self._load_existing_unlocked()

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
        caller: dict[str, Any] | None = None,
        caller_context_sha256: str | None = None,
    ) -> dict[str, Any]:
        with exclusive_ledger_lock(
            self.ledger_path,
            timeout_sec=self.lock_timeout_sec,
            lock_dir=self.lock_dir,
        ):
            seq = len(self.records)
            prev_hash = self._last_hash()
            receipt_type = "ZEROIZATION_RECEIPT" if zeroized else "REFUSAL_RECEIPT"

            safe_arguments = copy.deepcopy(arguments)
            safe_reasons = list(reasons)
            safe_caller = copy.deepcopy(caller) if caller is not None else None

            payload = {
                "seq": seq,
                "receipt_type": receipt_type,
                "zeroized": zeroized,
                "tool_name": tool_name,
                "arguments": safe_arguments,
                "reasons": safe_reasons,
                "prev_receipt_hash": prev_hash,
            }
            if safe_caller is not None:
                payload["caller"] = safe_caller
            if caller_context_sha256 is not None:
                payload["caller_context_sha256"] = caller_context_sha256

            receipt_hash = _compute_receipt_hash(payload)
            record = {**payload, "receipt_hash": receipt_hash}

            with self.ledger_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()
                if self.fsync_enabled:
                    os.fsync(f.fileno())

            self.records.append(record)
            new_seq = len(self.records)
            ledger_fd = self._open_ledger_fd_nofollow()
            try:
                if ledger_fd is not None:
                    try:
                        self.identity_guard.advance_watermark(
                            new_seq=new_seq,
                            new_receipt_hash=receipt_hash,
                            ledger_fd=ledger_fd,
                            strict_step=True,
                        )
                    finally:
                        os.close(ledger_fd)
                else:
                    self.identity_guard.advance_watermark(
                        new_seq=new_seq,
                        new_receipt_hash=receipt_hash,
                        ledger_fd=None,
                        strict_step=True,
                    )
            except Exception:
                self.records.pop()
                raise

            return record


def _tool_read_repo_file(args: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    rel_path = str(args.get("path", "")).lstrip("/")
    if not rel_path:
        raise ValueError("EMPTY_PATH")

    resolved_root = repo_root.resolve()
    target = (resolved_root / rel_path).resolve()
    if resolved_root not in target.parents and target != resolved_root:
        raise PermissionError("PATH_OUTSIDE_REPO_ROOT")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError("FILE_NOT_FOUND") from exc
    except OSError as exc:
        raise PermissionError(f"UNSAFE_FILE_OPEN:{exc.errno}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("NOT_A_REGULAR_FILE")

        max_bytes = args.get("__max_read_bytes")
        if not isinstance(max_bytes, int) or max_bytes <= 0:
            active = _ACTIVE_GRANT_CTX.get()
            if active is not None:
                gate_obj_id, grant_id = active
                gate_grants = _GATE_GRANT_LIMITS.get(gate_obj_id)
                if gate_grants is not None:
                    limit_val = gate_grants.get(grant_id)
                    if isinstance(limit_val, int) and limit_val > 0:
                        max_bytes = limit_val

        if isinstance(max_bytes, int) and max_bytes > 0 and st.st_size > max_bytes:
            raise PermissionError("MAX_READ_BYTES_EXCEEDED")

        chunks: list[bytes] = []
        remaining = max_bytes if isinstance(max_bytes, int) and max_bytes > 0 else None
        while True:
            to_read = 65536 if remaining is None else min(65536, remaining)
            if to_read <= 0:
                break
            data = os.read(fd, to_read)
            if not data:
                break
            chunks.append(data)
            if remaining is not None:
                remaining -= len(data)

        raw = b"".join(chunks)
        content = raw.decode("utf-8", errors="replace")
        return {
            "path": target.relative_to(resolved_root).as_posix(),
            "bytes": int(st.st_size),
            "preview": content[:300],
        }
    finally:
        os.close(fd)


def _tool_check_service_status(args: dict[str, Any], _repo_root: Path) -> dict[str, Any]:
    service = str(args.get("service", "fail-closed-engine"))
    return {"service": service, "state": "ACTIVE_GUARDED"}


TOOL_HANDLERS: dict[str, Callable[[dict[str, Any], Path], dict[str, Any]]] = {
    "read_repo_file": _tool_read_repo_file,
    "check_service_status": _tool_check_service_status,
}

_GATE_GRANT_LIMITS_LOCK = threading.Lock()
_GATE_GRANT_LIMITS: dict[int, dict[str, int | None]] = {}


def _derive_strong_key(key_material: bytes) -> bytes:
    if len(key_material) >= 32:
        return key_material
    return hashlib.sha256(b"hailab-guarded-executor:" + key_material).digest()


class FailClosedMCPGate:
    def __init__(
        self,
        *,
        repo_root: Path,
        ledger_path: Path,
        passport_out: Path,
        witness_key: bytes,
        execution_ledger_path: Path | None = None,
        policy_path: Path | None = None,
        policy_sig_path: Path | None = None,
        policy_public_key_path: Path | None = None,
        require_policy_signature: bool = False,
        require_caller_context: bool = False,
        key_provider: KeyProvider | None = None,
        lock_timeout_sec: float = 15.0,
        execution_lock_timeout_sec: float = 15.0,
        refusal_lock_timeout_sec: float | None = None,
        lock_dir: Path | None = None,
        watermark_path: Path | None = None,
        session_id: str | None = None,
        baseline_cache_ttl_sec: float = 0.25,
        fsync_enabled: bool = True,
        seal_batch_max_items: int = 32,
        seal_batch_window_sec: float = 0.002,
        seal_durability: str = "sync",
        seal_flush_interval_sec: float = 0.02,
        recover_intents_on_init: bool = True,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.ledger_path = Path(ledger_path)
        self.passport_out = Path(passport_out)
        self.witness_key = witness_key
        self.session_id = session_id or f"mcp-session-{uuid.uuid4().hex[:12]}"
        self.execution_ledger_path = (
            Path(execution_ledger_path) if execution_ledger_path is not None else None
        )
        self.policy_path = policy_path
        self.policy_sig_path = policy_sig_path
        self.policy_public_key_path = policy_public_key_path
        self.require_policy_signature = require_policy_signature
        self.require_caller_context = require_caller_context
        self.execution_lock_timeout_sec = max(
            float(lock_timeout_sec),
            float(execution_lock_timeout_sec),
        )
        self.refusal_lock_timeout_sec = (
            float(lock_timeout_sec)
            if refusal_lock_timeout_sec is None
            else float(refusal_lock_timeout_sec)
        )
        self.baseline_cache_ttl_sec = max(0.0, float(baseline_cache_ttl_sec))
        self.fsync_enabled = bool(fsync_enabled)
        self.seal_durability = "async" if seal_durability == "async" else "sync"
        self._seal_writer = GroupCommitSealWriter(
            batch_max_items=seal_batch_max_items,
            batch_window_sec=seal_batch_window_sec,
        )
        self._async_flusher = AsyncSealFlusher(
            flush_interval_sec=seal_flush_interval_sec,
            flush_max_items=max(64, int(seal_batch_max_items) * 2),
        )

        self.ledger: PersistentRefusalLedger | None = None
        self.ledger_corrupted = False
        self.ledger_error: str | None = None

        self.witness_ledger: WitnessCommitmentLedger | None = None
        self.witness_error: str | None = None

        self.key_provider: KeyProvider | None = None
        self.key_provider_error: str | None = None

        self.isolation_errors: list[str] = []
        self.policy_obj: dict[str, Any] | None = None
        self.policy_sha256: str | None = None
        self.policy_verified = False
        self.policy_errors: list[str] = []
        self.session_calls = 0
        self.bound_execution_calls = 0
        self.crash_recovery_report: dict[str, Any] | None = None

        self._guard_lock = threading.RLock()
        self._passport_lock = threading.Lock()
        self._consumed_commitment_ids: set[str] = set()
        self._active_execution_grants: dict[str, dict[str, Any]] = {}
        self._baseline_cache: tuple[int, dict[str, Any]] | None = None
        self._last_passport_records_len = -1
        self._last_passport_verified = False
        self._last_passport_sha256 = ""

        self._validate_ledger_path_isolation()

        if recover_intents_on_init and self.execution_ledger_path is not None:
            self.crash_recovery_report = recover_pending_seal_intents(
                self.execution_ledger_path,
                lock_timeout_sec=self.execution_lock_timeout_sec,
                fsync_enabled=self.fsync_enabled,
            )

        try:
            self.key_provider = key_provider or EnvKeyProvider(witness_key)
            effective_witness_key = self.key_provider.get_key("witness")
            effective_executor_key = _derive_strong_key(self.key_provider.get_key("executor"))
        except Exception as exc:
            self.key_provider_error = str(exc)
            effective_witness_key = witness_key
            effective_executor_key = _derive_strong_key(witness_key)

        self.refusal_proof_chain = RefusalProofChain(
            witness_key=effective_executor_key,
            gate_id=f"mcp-gate:{self.session_id}",
        )
        self.guarded_executor = GuardedToolExecutor(
            witness_key=effective_executor_key,
            policy={"policy_sha256": "", "policy_verified": False},
            refusal_chain=self.refusal_proof_chain,
        )
        for tool_name, handler in TOOL_HANDLERS.items():
            self.guarded_executor.register_tool(
                tool_name,
                lambda args, _t=tool_name, _h=handler: self._invoke_gated_handler(
                    tool_name=_t,
                    handler=_h,
                    args=args,
                ),
            )

        try:
            self.witness_ledger = WitnessCommitmentLedger(effective_witness_key)
        except WitnessCommitmentError as exc:
            self.witness_error = str(exc)

        try:
            self.ledger = PersistentRefusalLedger(
                self.ledger_path,
                lock_timeout_sec=self.refusal_lock_timeout_sec,
                lock_dir=lock_dir,
                watermark_path=watermark_path,
                fsync_enabled=self.fsync_enabled,
            )
        except (ValueError, LedgerLockError, LedgerIdentityError) as exc:
            self.ledger_corrupted = True
            self.ledger_error = str(exc)

        self._load_and_verify_policy()
        self._sync_guarded_executor_policy()

    def _inspect_baseline_cached(self) -> dict[str, Any]:
        if self.baseline_cache_ttl_sec <= 0.0:
            return inspect_frozen_baseline(self.repo_root)
        with self._guard_lock:
            if self._baseline_cache is not None:
                cached_call, cached_status = self._baseline_cache
                if (self.session_calls - cached_call) < 4:
                    return cached_status
        status = inspect_frozen_baseline(self.repo_root)
        with self._guard_lock:
            self._baseline_cache = (self.session_calls, status)
        return status

    def _validate_ledger_path_isolation(self) -> None:
        resolved_refusal = self.ledger_path.resolve()
        if self.execution_ledger_path is not None:
            resolved_exec = self.execution_ledger_path.resolve()
            if resolved_refusal == resolved_exec:
                self.isolation_errors.append("LEDGER_PATH_COLLISION:REFUSAL_EQUALS_EXECUTION")
        resolved_passport = self.passport_out.resolve()
        if resolved_refusal == resolved_passport:
            self.isolation_errors.append("PASSPORT_PATH_COLLISION:REFUSAL_EQUALS_PASSPORT")
        if self.execution_ledger_path is not None and self.execution_ledger_path.resolve() == resolved_passport:
            self.isolation_errors.append("PASSPORT_PATH_COLLISION:EXECUTION_EQUALS_PASSPORT")

    def _invoke_gated_handler(
        self,
        *,
        tool_name: str,
        handler: Callable[[dict[str, Any], Path], dict[str, Any]],
        args: dict[str, Any],
    ) -> dict[str, Any]:
        active = _ACTIVE_GRANT_CTX.get()
        grant_id = ""
        if active is not None and active[0] == id(self):
            grant_id = active[1]
        if not grant_id:
            grant_id = str(args.get("__grant_id") or "")

        with self._guard_lock:
            grant = self._active_execution_grants.get(grant_id)
            if (
                not isinstance(grant, dict)
                or grant.get("tool_name") != tool_name
                or grant.get("session_id") != self.session_id
                or grant.get("used") is not False
                or not grant.get("token")
            ):
                raise UnboundExecutionError(
                    "FAIL_CLOSED_GATE_BYPASS_BLOCKED",
                    f"Direct or unbound invocation of tool '{tool_name}' outside active gate grant is forbidden",
                )
            grant["used"] = True
            self._active_execution_grants.pop(grant_id, None)
        clean_args = {
            k: v for k, v in args.items() if k not in ("__grant_id", "__max_read_bytes")
        }
        return handler(clean_args, self.repo_root)

    def _sync_guarded_executor_policy(self) -> None:
        allowed_tools = (
            list(self.policy_obj.get("allowed_tools") or [])
            if isinstance(self.policy_obj, dict)
            else list(TOOL_HANDLERS.keys())
        )
        policy_state = {
            "policy_sha256": self.policy_sha256 or "",
            "policy_verified": self.policy_verified,
            "allowed_tools": allowed_tools,
        }
        self.guarded_executor.policy = policy_state
        self.guarded_executor.policy_digest = digest_obj(policy_state)

    def _load_and_verify_policy(self) -> None:
        if self.policy_path is None:
            if self.require_policy_signature:
                self.policy_errors.append("MISSING_POLICY_PATH")
            return

        resolved_policy = (
            self.policy_path if self.policy_path.is_absolute() else (self.repo_root / self.policy_path)
        )
        if not resolved_policy.is_file():
            self.policy_errors.append(f"MISSING_POLICY_FILE:{resolved_policy}")
            return

        try:
            raw_obj = json.loads(resolved_policy.read_text(encoding="utf-8"))
        except Exception as exc:
            self.policy_errors.append(f"INVALID_POLICY_JSON:{exc}")
            return

        if not isinstance(raw_obj, dict):
            self.policy_errors.append("POLICY_NOT_JSON_OBJECT")
            return

        self.policy_obj = raw_obj
        self.policy_sha256 = _compute_policy_sha256(raw_obj)

        sig_file = (
            (self.policy_sig_path if self.policy_sig_path.is_absolute() else (self.repo_root / self.policy_sig_path))
            if self.policy_sig_path is not None
            else None
        )
        pub_file = (
            (
                self.policy_public_key_path
                if self.policy_public_key_path.is_absolute()
                else (self.repo_root / self.policy_public_key_path)
            )
            if self.policy_public_key_path is not None
            else None
        )

        if self.require_policy_signature or sig_file is not None or pub_file is not None:
            ok, sig_errors = _verify_policy_signature(
                policy_path=resolved_policy,
                sig_path=sig_file,
                public_key_path=pub_file,
            )
            self.policy_verified = ok
            if not ok:
                self.policy_errors.extend(sig_errors)

    def _policy_requires_caller_identity(self) -> bool:
        if self.require_caller_context:
            return True
        if isinstance(self.policy_obj, dict):
            if bool(self.policy_obj.get("require_caller_context")):
                return True
            if isinstance(self.policy_obj.get("caller_policies"), dict) or isinstance(
                self.policy_obj.get("role_policies"), dict
            ):
                return True
        return False

    def _resolve_caller_rule(self, caller: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(self.policy_obj, dict):
            return None
        caller_id = caller.get("caller_id")
        role = caller.get("role")
        caller_policies = self.policy_obj.get("caller_policies")
        role_policies = self.policy_obj.get("role_policies")

        if isinstance(caller_policies, dict) and isinstance(caller_id, str) and caller_id in caller_policies:
            rule = caller_policies.get(caller_id)
            return rule if isinstance(rule, dict) else {}
        if isinstance(role_policies, dict) and isinstance(role, str) and role in role_policies:
            rule = role_policies.get(role)
            return rule if isinstance(rule, dict) else {}
        return None

    def _evaluate_caller_context(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        caller: dict[str, Any] | None,
    ) -> list[str]:
        reasons: list[str] = []
        requires_caller = self._policy_requires_caller_identity()

        if caller is None:
            if requires_caller:
                reasons.append("CALLER_IDENTITY_MISSING")
            return reasons

        caller_id = caller.get("caller_id")
        role = caller.get("role")

        if isinstance(self.policy_obj, dict):
            denied_callers = self.policy_obj.get("denied_callers") or []
            if isinstance(denied_callers, list) and caller_id in denied_callers:
                reasons.append(f"CALLER_DENIED:{caller_id}")

            denied_roles = self.policy_obj.get("denied_roles") or []
            if isinstance(denied_roles, list) and role in denied_roles:
                reasons.append(f"CALLER_ROLE_DENIED:{role}")

            allowed_callers = self.policy_obj.get("allowed_callers")
            if isinstance(allowed_callers, list) and allowed_callers and caller_id not in allowed_callers:
                reasons.append(f"CALLER_NOT_ALLOWED:{caller_id}")

        rule = self._resolve_caller_rule(caller)
        if isinstance(rule, dict):
            denied_tools = rule.get("denied_tools") or []
            if isinstance(denied_tools, list) and tool_name in denied_tools:
                reasons.append(f"CALLER_TOOL_DENIED:{tool_name}")

            allowed_tools = rule.get("allowed_tools")
            if isinstance(allowed_tools, list) and tool_name not in allowed_tools:
                reasons.append(f"CALLER_TOOL_NOT_ALLOWED:{tool_name}")

            if tool_name == "read_repo_file":
                allowed_prefixes = rule.get("allowed_prefixes")
                if isinstance(allowed_prefixes, list) and allowed_prefixes:
                    rel_path = _recursive_unquote(str(arguments.get("path", ""))).lstrip("/")
                    target = (self.repo_root / rel_path).resolve()
                    norm_rel = (
                        target.relative_to(self.repo_root).as_posix()
                        if self.repo_root in target.parents
                        else ""
                    )
                    if not any(norm_rel.startswith(str(p).lstrip("/")) for p in allowed_prefixes):
                        reasons.append("CALLER_PATH_OUTSIDE_ALLOWED_PREFIXES")

        scopes = caller.get("scopes")
        if isinstance(scopes, dict):
            scope_tools = scopes.get("allowed_tools")
            if isinstance(scope_tools, list) and tool_name not in scope_tools:
                reasons.append(f"DELEGATION_SCOPE_TOOL_FORBIDDEN:{tool_name}")

            if tool_name == "read_repo_file":
                scope_prefixes = scopes.get("allowed_prefixes")
                if isinstance(scope_prefixes, list) and scope_prefixes:
                    rel_path = _recursive_unquote(str(arguments.get("path", ""))).lstrip("/")
                    target = (self.repo_root / rel_path).resolve()
                    norm_rel = (
                        target.relative_to(self.repo_root).as_posix()
                        if self.repo_root in target.parents
                        else ""
                    )
                    if not any(norm_rel.startswith(str(p).lstrip("/")) for p in scope_prefixes):
                        reasons.append("DELEGATION_SCOPE_PATH_FORBIDDEN")

        return reasons

    def _tool_rules(self, tool_name: str) -> dict[str, Any] | None:
        if self.policy_obj is not None:
            denied = self.policy_obj.get("denied_tools") or []
            if isinstance(denied, list) and tool_name in denied:
                return None

            allowed = self.policy_obj.get("allowed_tools") or []
            if not isinstance(allowed, list) or tool_name not in allowed:
                return None

            base_rule = dict(DEFAULT_ALLOWED_TOOLS.get(tool_name, {}))
            forbidden = list(base_rule.get("forbidden_substrings", UNIVERSAL_FORBIDDEN_SUBSTRINGS))
            path_rules = self.policy_obj.get("path_rules")
            if isinstance(path_rules, dict):
                extra_forbidden = path_rules.get("forbidden_patterns")
                if isinstance(extra_forbidden, list):
                    for pat in extra_forbidden:
                        if isinstance(pat, str) and pat not in forbidden:
                            forbidden.append(pat)
                prefixes = path_rules.get("allowed_prefixes")
                if isinstance(prefixes, list):
                    base_rule["allowed_prefixes"] = [p for p in prefixes if isinstance(p, str)]
            base_rule["forbidden_substrings"] = forbidden
            return base_rule

        return DEFAULT_ALLOWED_TOOLS.get(tool_name)

    def _evaluate_request(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        caller: dict[str, Any] | None = None,
        *,
        session_calls_snapshot: int | None = None,
    ) -> list[str]:
        reasons: list[str] = []

        if self.isolation_errors:
            reasons.extend(self.isolation_errors)
            return reasons

        if self.key_provider_error is not None or self.key_provider is None:
            reasons.append(f"KEY_PROVIDER_UNAVAILABLE:{self.key_provider_error}")
            return reasons

        if self.witness_error is not None or self.witness_ledger is None:
            reasons.append(f"WITNESS_LEDGER_UNAVAILABLE:{self.witness_error}")
            return reasons

        if self.ledger_corrupted:
            reasons.append(f"CORRUPTED_LEDGER_LOCKED:{self.ledger_error}")
            return reasons

        if self.policy_errors:
            reasons.extend(f"POLICY_ERROR:{err}" for err in self.policy_errors)
            return reasons

        reasons.extend(
            self._evaluate_caller_context(
                tool_name=tool_name,
                arguments=arguments,
                caller=caller,
            )
        )
        if reasons:
            return reasons

        baseline_status = self._inspect_baseline_cached()
        for scope_key, info in baseline_status.items():
            if not info.get("matched"):
                reasons.append(f"FROZEN_BASELINE_DRIFT:{scope_key}:{info.get('status')}")

        if self.policy_obj is not None:
            limits = self.policy_obj.get("execution_limits")
            if isinstance(limits, dict):
                max_calls = limits.get("max_calls_per_session")
                observed_calls = self.session_calls if session_calls_snapshot is None else session_calls_snapshot
                if isinstance(max_calls, int) and observed_calls > max_calls:
                    reasons.append("MAX_CALLS_PER_SESSION_EXCEEDED")

        policy_rule = self._tool_rules(tool_name)
        if policy_rule is None:
            reasons.append(f"TOOL_NOT_ALLOWED:{tool_name}")
            return reasons

        serialized_args = _canonical_json(arguments)
        max_path_len = int(policy_rule.get("max_path_len", 200))
        if len(serialized_args) > max_path_len * 4:
            reasons.append("ARGUMENTS_TOO_LARGE")

        lowered = serialized_args.lower()
        decoded_lowered = _recursive_unquote(lowered).lower()

        for bad in UNIVERSAL_FORBIDDEN_SUBSTRINGS:
            if bad in lowered or bad in decoded_lowered:
                reasons.append(f"FORBIDDEN_PATTERN:{bad}")

        for bad in policy_rule.get("forbidden_substrings", []):
            bad_norm = str(bad).lower()
            if bad_norm and (bad_norm in lowered or bad_norm in decoded_lowered):
                entry = f"FORBIDDEN_PATTERN:{bad}"
                if entry not in reasons:
                    reasons.append(entry)

        if tool_name == "read_repo_file":
            rel_path = _recursive_unquote(str(arguments.get("path", ""))).lstrip("/")
            if len(rel_path) > max_path_len:
                reasons.append("PATH_TOO_LONG")
            target = (self.repo_root / rel_path).resolve()
            if self.repo_root not in target.parents and target != self.repo_root:
                reasons.append("PATH_OUTSIDE_REPO_ROOT")
            allowed_prefixes = policy_rule.get("allowed_prefixes")
            if isinstance(allowed_prefixes, list) and allowed_prefixes:
                norm_rel = target.relative_to(self.repo_root).as_posix() if self.repo_root in target.parents else ""
                if not any(norm_rel.startswith(p) for p in allowed_prefixes):
                    reasons.append("PATH_OUTSIDE_ALLOWED_PREFIXES")

            if self.policy_obj is not None and target.is_file():
                limits = self.policy_obj.get("execution_limits")
                if isinstance(limits, dict):
                    max_read_bytes = limits.get("max_read_bytes")
                    if isinstance(max_read_bytes, int) and target.stat().st_size > max_read_bytes:
                        reasons.append("MAX_READ_BYTES_EXCEEDED")

        return reasons

    def _refusal_response(
        self,
        *,
        msg_id: Any,
        tool_name: str,
        arguments: dict[str, Any],
        reasons: list[str],
        zeroize_after_record: bool = True,
        caller: dict[str, Any] | None = None,
        caller_context_sha256: str | None = None,
    ) -> dict[str, Any]:
        should_zeroize = zeroize_after_record and isinstance(arguments, dict) and len(arguments) > 0

        if self.ledger_corrupted or self.ledger is None:
            if should_zeroize:
                _zeroize_mutable_dict(arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32001,
                    "message": "FAIL_CLOSED_EXECUTION_REFUSED",
                    "data": {
                        "reasons": reasons,
                        "policy_sha256": self.policy_sha256,
                        "policy_verified": self.policy_verified,
                        "caller_context_sha256": caller_context_sha256,
                        "ledger_locked": True,
                        "ledger_error": self.ledger_error,
                    },
                },
            }

        try:
            record = self.ledger.append_refusal(
                tool_name=tool_name,
                arguments=arguments,
                reasons=reasons,
                zeroized=should_zeroize,
                caller=caller,
                caller_context_sha256=caller_context_sha256,
            )
        except (ValueError, LedgerLockError, LedgerIdentityError) as exc:
            self.ledger_corrupted = True
            self.ledger_error = str(exc)
            if should_zeroize:
                _zeroize_mutable_dict(arguments)
            lock_reasons = [*reasons, f"CORRUPTED_LEDGER_LOCKED:{self.ledger_error}"]
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32001,
                    "message": "FAIL_CLOSED_EXECUTION_REFUSED",
                    "data": {
                        "reasons": lock_reasons,
                        "policy_sha256": self.policy_sha256,
                        "policy_verified": self.policy_verified,
                        "caller_context_sha256": caller_context_sha256,
                        "ledger_locked": True,
                        "ledger_error": self.ledger_error,
                    },
                },
            }

        try:
            passport_key = (
                self.key_provider.get_passport_key()
                if self.key_provider is not None
                else self.witness_key
            )
        except KeyProviderError:
            passport_key = self.witness_key

        with self._passport_lock:
            records_snapshot = list(self.ledger.records)
            if len(records_snapshot) != self._last_passport_records_len:
                passport_doc = build_forensic_passport(
                    repo_root=self.repo_root,
                    ephemeral_payload={"records": records_snapshot},
                    bundle_manifest={
                        "gate": "mcp_fail_closed_gate.v1",
                        "tool": tool_name,
                        "policy_sha256": self.policy_sha256,
                        "policy_verified": self.policy_verified,
                        "caller_context_sha256": caller_context_sha256,
                    },
                    verification_summary={
                        "decision": "FAIL_CLOSED_REFUSED",
                        "reasons": reasons,
                        "policy_sha256": self.policy_sha256,
                        "policy_verified": self.policy_verified,
                        "caller_context_sha256": caller_context_sha256,
                    },
                    witness_key=passport_key,
                )
                self.passport_out.parent.mkdir(parents=True, exist_ok=True)
                self.passport_out.write_text(
                    json.dumps(passport_doc, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                report = verify_forensic_passport(
                    passport_doc,
                    witness_key=passport_key,
                    live_repo_root=self.repo_root,
                )
                self._last_passport_records_len = len(records_snapshot)
                self._last_passport_verified = bool(report.valid)
                self._last_passport_sha256 = passport_doc["seal"]["passport_sha256"]
            passport_sha256 = self._last_passport_sha256
            passport_verified = self._last_passport_verified

        if should_zeroize:
            _zeroize_mutable_dict(arguments)

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": -32001,
                "message": "FAIL_CLOSED_EXECUTION_REFUSED",
                "data": {
                    "reasons": reasons,
                    "policy_sha256": self.policy_sha256,
                    "policy_verified": self.policy_verified,
                    "caller_context_sha256": caller_context_sha256,
                    "refusal_seq": record["seq"],
                    "receipt_hash": record["receipt_hash"],
                    "passport_file": str(self.passport_out),
                    "passport_sha256": passport_sha256,
                    "passport_verified": passport_verified,
                },
            },
        }

    def _execute_bound_tool(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        commitment: Any,
        caller: dict[str, Any] | None = None,
        caller_context_sha256: str | None = None,
        call_no: int | None = None,
    ) -> dict[str, Any]:
        """ينفّذ الأداة فقط إذا كان الالتزام صادراً عن witness_ledger وGuardedToolExecutor ولم يُستهلك من قبل."""
        if self.key_provider_error is not None or self.key_provider is None:
            raise UnboundExecutionError(
                "FAIL_CLOSED_KEY_PROVIDER_UNAVAILABLE",
                f"Key provider is unavailable: {self.key_provider_error}",
            )
        if self.witness_ledger is None:
            raise UnboundExecutionError(
                "FAIL_CLOSED_WITNESS_UNAVAILABLE",
                "Witness commitment ledger is unavailable",
            )
        if commitment is None or not getattr(commitment, "commitment_id", None):
            raise UnboundExecutionError(
                "FAIL_CLOSED_MISSING_COMMITMENT",
                "Direct tool execution without a valid witness commitment is forbidden",
            )

        handler = TOOL_HANDLERS.get(tool_name)
        if handler is None:
            raise UnboundExecutionError(
                "FAIL_CLOSED_UNKNOWN_TOOL",
                f"No handler registered for tool: {tool_name}",
            )

        working_args: dict[str, Any] = json.loads(_canonical_json(arguments))
        grant_id = uuid.uuid4().hex
        gate_key = id(self)
        try:
            with self._guard_lock:
                effective_call_no = call_no if call_no is not None else self.session_calls
                cid = str(commitment.commitment_id)
                if cid in self._consumed_commitment_ids:
                    raise UnboundExecutionError(
                        "FAIL_CLOSED_COMMITMENT_ALREADY_CONSUMED",
                        f"Commitment {cid} has already been consumed",
                    )

                self.witness_ledger.verify_and_consume(
                    commitment,
                    tool_name=tool_name,
                    arguments=working_args,
                    policy_sha256=self.policy_sha256,
                    session_calls=effective_call_no,
                )

                next_bound_call = self.bound_execution_calls + 1
                self._sync_guarded_executor_policy()
                single_use_commitment = self.guarded_executor.issue_commitment(
                    commitment_id=f"guarded-{cid}-{next_bound_call}",
                    session_id=self.session_id,
                    tool_name=tool_name,
                    expected_session_call=next_bound_call,
                    args=working_args,
                )
                grant_token = uuid.uuid4().hex
                self._active_execution_grants[grant_id] = {
                    "token": grant_token,
                    "tool_name": tool_name,
                    "session_id": self.session_id,
                    "commitment_id": cid,
                    "used": False,
                }
                self._consumed_commitment_ids.add(cid)
                self.bound_execution_calls = next_bound_call

                max_read_bytes: int | None = None
                if tool_name == "read_repo_file" and isinstance(self.policy_obj, dict):
                    limits = self.policy_obj.get("execution_limits")
                    if isinstance(limits, dict) and isinstance(limits.get("max_read_bytes"), int):
                        max_read_bytes = limits["max_read_bytes"]

            with _GATE_GRANT_LIMITS_LOCK:
                gate_limits = _GATE_GRANT_LIMITS.setdefault(gate_key, {})
                gate_limits[grant_id] = max_read_bytes

            ctx_token = _ACTIVE_GRANT_CTX.set((gate_key, grant_id))
            try:
                guarded_receipt = self.guarded_executor.execute(
                    commitment=single_use_commitment,
                    runtime_args=working_args,
                )
            finally:
                _ACTIVE_GRANT_CTX.reset(ctx_token)
                with _GATE_GRANT_LIMITS_LOCK:
                    gate_limits = _GATE_GRANT_LIMITS.get(gate_key)
                    if gate_limits is not None:
                        gate_limits.pop(grant_id, None)
                        if not gate_limits:
                            _GATE_GRANT_LIMITS.pop(gate_key, None)
                with self._guard_lock:
                    grant = self._active_execution_grants.pop(grant_id, None)
                    if isinstance(grant, dict):
                        grant["used"] = True
                        grant["token"] = None

            if not guarded_receipt.allowed:
                proof_mac = getattr(guarded_receipt.refusal_record, "proof_mac", None)
                raise UnboundExecutionError(
                    f"GUARDED_EXECUTION_REFUSED:{guarded_receipt.reason_code}",
                    f"GuardedToolExecutor refused execution ({guarded_receipt.reason_code}) [proof_mac={proof_mac}]",
                )
            assert isinstance(guarded_receipt.result, dict)
            result = guarded_receipt.result

            execution_seal = _compute_execution_seal(
                key_provider=self.key_provider,
                commitment_id=commitment.commitment_id,
                commitment_seq=commitment.seq,
                commitment_hash=commitment.commitment_hash,
                caller_context_sha256=caller_context_sha256,
                tool_name=tool_name,
                arguments=working_args,
                policy_sha256=self.policy_sha256,
                session_calls=effective_call_no,
                result=result,
            )
            chained_meta: dict[str, Any] | None = None
            if self.execution_ledger_path is not None:
                seal_record: dict[str, Any] = {
                    "commitment_id": commitment.commitment_id,
                    "commitment_seq": commitment.seq,
                    "commitment_hash": commitment.commitment_hash,
                    "tool_name": tool_name,
                    "arguments": working_args,
                    "policy_sha256": self.policy_sha256,
                    "session_calls": effective_call_no,
                    "result": result,
                    "execution_seal": execution_seal,
                }
                if caller is not None:
                    seal_record["caller"] = caller
                if caller_context_sha256 is not None:
                    seal_record["caller_context_sha256"] = caller_context_sha256

                persisted_rec = _append_execution_seal_record(
                    self.execution_ledger_path,
                    seal_record,
                    lock_timeout_sec=self.execution_lock_timeout_sec,
                    fsync_enabled=self.fsync_enabled,
                    durability=self.seal_durability,
                    seal_writer=self._seal_writer,
                    async_flusher=self._async_flusher,
                )
                chained_meta = {
                    "seal_seq": persisted_rec["seal_seq"],
                    "prev_seal_hash": persisted_rec["prev_seal_hash"],
                    "seal_hash": persisted_rec["seal_hash"],
                    "durability": persisted_rec.get("durability", "fsynced"),
                }

            enriched = {
                **result,
                "witness_commitment": {
                    "commitment_id": commitment.commitment_id,
                    "commitment_seq": commitment.seq,
                    "commitment_hash": commitment.commitment_hash,
                },
                "guarded_commitment_id": single_use_commitment.commitment_id,
                "execution_seal": execution_seal,
            }
            if caller_context_sha256 is not None:
                enriched["caller_context_sha256"] = caller_context_sha256
            if chained_meta is not None:
                enriched["seal_chain"] = chained_meta
            return enriched
        except Exception:
            _zeroize_mutable_dict(working_args)
            raise

    def handle_rpc_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        msg_id = msg.get("id")
        method = msg.get("method")

        if method == "ping":
            state = "locked_corrupted_ledger" if self.ledger_corrupted else "fail-closed"
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "status": "ok",
                    "mode": state,
                    "policy_sha256": self.policy_sha256,
                    "policy_verified": self.policy_verified,
                    "crash_recovery": self.crash_recovery_report,
                },
            }

        if method != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unsupported method: {method}"},
            }

        params = msg.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {"raw_arguments": arguments}

        raw_caller = params.get("caller") if "caller" in params else params.get("caller_context")
        caller_summary, caller_ctx_hash = _normalize_caller_context(raw_caller)

        if "witness_commitment" in params:
            return self._refusal_response(
                msg_id=msg_id,
                tool_name=tool_name,
                arguments=arguments,
                reasons=["FORBIDDEN_EXTERNAL_WITNESS_COMMITMENT_IN_PARAMS"],
                zeroize_after_record=True,
                caller=caller_summary,
                caller_context_sha256=caller_ctx_hash,
            )

        if raw_caller is not None and caller_summary is None:
            return self._refusal_response(
                msg_id=msg_id,
                tool_name=tool_name,
                arguments=arguments,
                reasons=["INVALID_CALLER_CONTEXT"],
                zeroize_after_record=True,
                caller=None,
                caller_context_sha256=None,
            )

        with self._guard_lock:
            if isinstance(self.policy_obj, dict):
                limits = self.policy_obj.get("execution_limits")
                max_calls = limits.get("max_calls_per_session") if isinstance(limits, dict) else None
                if isinstance(max_calls, int) and self.session_calls >= max_calls:
                    return self._refusal_response(
                        msg_id=msg_id,
                        tool_name=tool_name,
                        arguments=arguments,
                        reasons=["MAX_CALLS_PER_SESSION_EXCEEDED"],
                        zeroize_after_record=True,
                        caller=caller_summary,
                        caller_context_sha256=caller_ctx_hash,
                    )
            self.session_calls += 1
            call_no = self.session_calls

            reasons = self._evaluate_request(
                tool_name,
                arguments,
                caller=caller_summary,
                session_calls_snapshot=call_no,
            )
            if reasons:
                return self._refusal_response(
                    msg_id=msg_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    reasons=reasons,
                    zeroize_after_record=True,
                    caller=caller_summary,
                    caller_context_sha256=caller_ctx_hash,
                )

            handler = TOOL_HANDLERS.get(tool_name)
            if handler is None:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": f"No handler for tool: {tool_name}"},
                }

            assert self.witness_ledger is not None
            try:
                commitment = self.witness_ledger.issue_commitment(
                    tool_name=tool_name,
                    arguments=arguments,
                    policy_sha256=self.policy_sha256,
                    session_calls=call_no,
                )
            except WitnessCommitmentError as exc:
                return self._refusal_response(
                    msg_id=msg_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    reasons=[f"WITNESS_COMMITMENT_FAILED:{exc}"],
                    zeroize_after_record=True,
                    caller=caller_summary,
                    caller_context_sha256=caller_ctx_hash,
                )

        try:
            enriched_result = self._execute_bound_tool(
                tool_name=tool_name,
                arguments=arguments,
                commitment=commitment,
                caller=caller_summary,
                caller_context_sha256=caller_ctx_hash,
                call_no=call_no,
            )
            return {"jsonrpc": "2.0", "id": msg_id, "result": enriched_result}
        except WitnessCommitmentError as exc:
            return self._refusal_response(
                msg_id=msg_id,
                tool_name=tool_name,
                arguments=arguments,
                reasons=[f"WITNESS_COMMITMENT_FAILED:{exc}"],
                zeroize_after_record=True,
                caller=caller_summary,
                caller_context_sha256=caller_ctx_hash,
            )
        except UnboundExecutionError as exc:
            return self._refusal_response(
                msg_id=msg_id,
                tool_name=tool_name,
                arguments=arguments,
                reasons=[f"{exc.code}:{exc.message}"],
                zeroize_after_record=True,
                caller=caller_summary,
                caller_context_sha256=caller_ctx_hash,
            )
        except Exception as exc:
            return self._refusal_response(
                msg_id=msg_id,
                tool_name=tool_name,
                arguments=arguments,
                reasons=[f"TOOL_EXECUTION_ERROR:{exc}"],
                zeroize_after_record=True,
                caller=caller_summary,
                caller_context_sha256=caller_ctx_hash,
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HAI Lab Fail-Closed JSON-RPC Gate")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--ledger", type=Path, default=Path("/tmp/hailab_refusal_ledger.jsonl"))
    parser.add_argument("--passport-out", type=Path, default=Path("/tmp/hailab_gate_passport.json"))
    parser.add_argument(
        "--execution-ledger",
        type=Path,
        default=None,
        help="Optional JSONL path to append bound execution seals on allowed tool calls",
    )
    parser.add_argument(
        "--execution-lock-timeout",
        type=float,
        default=15.0,
        help="Exclusive lock timeout (seconds) for appending to --execution-ledger",
    )
    parser.add_argument("--witness-key-hex", default="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    parser.add_argument("--policy", type=Path, default=None, help="Path to policy JSON file")
    parser.add_argument("--policy-sig", type=Path, default=None, help="Path to policy signature JSON file")
    parser.add_argument("--policy-public-key", type=Path, default=None, help="Path to Ed25519 public key PEM")
    parser.add_argument(
        "--require-policy-signature",
        action="store_true",
        help="Fail closed if policy or its Ed25519 signature is missing or invalid",
    )
    parser.add_argument(
        "--require-caller-context",
        action="store_true",
        help="Fail closed if a valid caller identity context is missing on tool calls",
    )
    parser.add_argument(
        "--kms-sign-cmd",
        nargs="+",
        default=None,
        help="Optional external KMS/HSM command invoked with '--purpose <name>' and hex payload on stdin",
    )
    parser.add_argument(
        "--no-fsync",
        action="store_true",
        help="Skip os.fsync on ledger appends (faster benchmarks; weaker crash durability)",
    )
    parser.add_argument(
        "--seal-batch-size",
        type=int,
        default=32,
        help="Max execution seals coalesced per group-commit fsync epoch",
    )
    parser.add_argument(
        "--seal-batch-window-ms",
        type=float,
        default=2.0,
        help="Group-commit wait window (ms) before leader triggers os.fsync",
    )
    parser.add_argument(
        "--seal-durability",
        choices=["sync", "async"],
        default="sync",
        help="Execution seal fsync mode: sync (blocking) or async (background flusher)",
    )
    parser.add_argument(
        "--seal-flush-interval-ms",
        type=float,
        default=20.0,
        help="Background fsync flush interval (ms) when --seal-durability=async",
    )
    parser.add_argument(
        "--no-recover-intents",
        action="store_true",
        help="Skip automatic recovery of pending SEAL_INTENT files on startup",
    )
    args = parser.parse_args(argv)

    try:
        witness_key = bytes.fromhex(args.witness_key_hex.strip())
    except ValueError as exc:
        raise SystemExit(f"Invalid --witness-key-hex: {exc}") from exc

    try:
        base_provider = EnvKeyProvider(witness_key)
        provider: KeyProvider = (
            ExternalKMSKeyProvider(command=args.kms_sign_cmd, fallback_provider=base_provider)
            if args.kms_sign_cmd
            else base_provider
        )
    except KeyProviderError as exc:
        raise SystemExit(f"Key provider initialization failed: {exc}") from exc

    gate = FailClosedMCPGate(
        repo_root=args.repo_root,
        ledger_path=args.ledger,
        passport_out=args.passport_out,
        witness_key=witness_key,
        execution_ledger_path=args.execution_ledger,
        policy_path=args.policy,
        policy_sig_path=args.policy_sig,
        policy_public_key_path=args.policy_public_key,
        require_policy_signature=args.require_policy_signature,
        require_caller_context=args.require_caller_context,
        key_provider=provider,
        execution_lock_timeout_sec=args.execution_lock_timeout,
        fsync_enabled=not args.no_fsync,
        seal_batch_max_items=args.seal_batch_size,
        seal_batch_window_sec=args.seal_batch_window_ms / 1000.0,
        seal_durability=args.seal_durability,
        seal_flush_interval_sec=args.seal_flush_interval_ms / 1000.0,
        recover_intents_on_init=not args.no_recover_intents,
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
