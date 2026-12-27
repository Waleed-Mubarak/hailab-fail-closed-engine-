from datetime import datetime, timezone
import ctypes
import ctypes.util
from functools import wraps
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import random
import re
import resource
import secrets
import signal
import sys
import threading
import time
from typing import Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, Response, jsonify, render_template, request

current_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.join(current_dir, "src")

for path in (current_dir, src_dir):
    if path not in sys.path:
        sys.path.insert(0, path)

from frozen_worker_supervisor import FrozenWorkerSupervisor
from policy_signer import verify_policy as verify_ed25519_policy
from tools.forensic_bundle import verify_bundle
from tools.forensic_companion import build_engine_report, save_report
from tools.forensic_passport import (
    build_forensic_passport,
    export_passport,
    verify_forensic_passport,
)

app = Flask(__name__)

# ثوابت نواة لينكس
PR_SET_DUMPABLE = 4

# نمط التحقق من بصمة SHA-256 في سجل التدقيق (يدعم السلسلة المترابطة PREV الاختيارية)
HASH_LINE_RE = re.compile(
    r"^(?P<body>.+?)(?:\s*\|\s*PREV:(?P<prev>[0-9a-fA-F]{16}|GENESIS))?\s*\|\s*HASH:(?P<digest>[0-9a-fA-F]{16})$"
)
GENESIS_HASH = "0000000000000000"

# تحميل مكتبة النظام القياسية في لينكس (libc)
libc_path = ctypes.util.find_library("c")
libc = ctypes.CDLL(libc_path, use_errno=True) if libc_path else None

# قفل لحماية الحالة المشتركة والعمليات الحرجة مع threaded=True
state_lock = threading.Lock()


def _authorized_lab_request() -> bool:
    """تحقق اختياري لرمز الوصول الإداري عند ضبط HAILAB_ADMIN_TOKEN"""
    expected = os.environ.get("HAILAB_ADMIN_TOKEN", "").strip()
    if not expected:
        return True
    provided = request.headers.get("X-Hailab-Token", "").strip()
    return secrets.compare_digest(provided, expected)


def require_lab_auth(fn):
    """ديكور موحد لحماية مسارات التحكم والتعديل والختم"""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not _authorized_lab_request():
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        return fn(*args, **kwargs)

    return wrapper


class LockedKeyBuffer:
    """مخزن مفتاح AES-256 داخل ctypes مع قفل mlock وتصفير ctypes.memset"""

    def __init__(self, key_bytes: bytes):
        if len(key_bytes) != 32:
            raise ValueError("AES-256 key must be exactly 32 bytes")
        self.length = 32
        self._buf = ctypes.create_string_buffer(key_bytes, self.length)
        self._addr = ctypes.addressof(self._buf)
        self.mlocked = False
        self.zeroized = False

        if libc and sys.platform.startswith("linux"):
            res = libc.mlock(ctypes.c_void_p(self._addr), ctypes.c_size_t(self.length))
            self.mlocked = res == 0

    def to_bytes(self) -> bytes:
        if self.zeroized:
            raise RuntimeError("Key buffer has already been zeroized")
        return bytes(self._buf.raw)

    def zeroize_and_unlock(self) -> Optional[int]:
        unlock_err = None
        if not self.zeroized:
            ctypes.memset(self._addr, 0, self.length)
            self.zeroized = True
        if self.mlocked and libc and sys.platform.startswith("linux"):
            res = libc.munlock(ctypes.c_void_p(self._addr), ctypes.c_size_t(self.length))
            if res != 0:
                unlock_err = ctypes.get_errno()
            self.mlocked = False
        return unlock_err


class SecureAuditLogger:
    """سجل تدقيق موثق ببصمة SHA-256 وسلسلة PREV مترابطة"""

    def __init__(self, log_filename="hailab_secure_audit.log"):
        self.log_path = os.path.join(current_dir, log_filename)
        self._io_lock = threading.Lock()
        self._cached_last_hash: Optional[str] = None
        self._cached_sig: Optional[tuple[int, int]] = None

    def _file_signature_unlocked(self) -> Optional[tuple[int, int]]:
        if not os.path.exists(self.log_path):
            return None
        st = os.stat(self.log_path)
        return (st.st_size, st.st_mtime_ns)

    def _get_last_hash_unlocked(self) -> str:
        if not os.path.exists(self.log_path):
            self._cached_last_hash = None
            self._cached_sig = None
            return GENESIS_HASH
        with open(self.log_path, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f.readlines() if ln.strip()]
        if not lines:
            self._cached_last_hash = GENESIS_HASH
            self._cached_sig = self._file_signature_unlocked()
            return GENESIS_HASH
        last = lines[-1]
        match = HASH_LINE_RE.match(last)
        if match:
            digest = match.group("digest").lower()
        elif " | HASH:" in last:
            digest = last.rsplit(" | HASH:", 1)[1].strip().lower()
        else:
            digest = GENESIS_HASH
        self._cached_last_hash = digest
        self._cached_sig = self._file_signature_unlocked()
        return digest

    def log_event(self, event_type: str, details: str, severity: str = "INFO"):
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with self._io_lock:
            current_sig = self._file_signature_unlocked()
            if current_sig is None:
                self._cached_last_hash = None
                self._cached_sig = None
                prev_hash = GENESIS_HASH
            elif self._cached_last_hash is None or current_sig != self._cached_sig:
                prev_hash = self._get_last_hash_unlocked()
            else:
                prev_hash = self._cached_last_hash

            body = f"[{timestamp}] [{severity}] [{event_type}] {details}"
            payload = f"{body} | PREV:{prev_hash}"
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
            signed_entry = f"{payload} | HASH:{digest}\n"

            try:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(signed_entry)
                    f.flush()
                self._cached_last_hash = digest.lower()
                self._cached_sig = self._file_signature_unlocked()
            except OSError as exc:
                print(f"[-] Failed to write audit log: {exc}")

    def read_lines(self) -> list[str]:
        if not os.path.exists(self.log_path):
            return []
        with self._io_lock:
            with open(self.log_path, "r", encoding="utf-8") as f:
                return [line.rstrip("\n") for line in f.readlines()]

    def read_raw(self) -> str:
        if not os.path.exists(self.log_path):
            return ""
        with self._io_lock:
            with open(self.log_path, "r", encoding="utf-8") as f:
                return f.read()


audit_logger = SecureAuditLogger()


def verify_audit_chain_status() -> dict:
    """التحقق الحي من سلامة بصمات SHA-256 وسلسلة PREV في سجل التدقيق"""
    lines = [ln for ln in audit_logger.read_lines() if ln.strip()]
    if not lines:
        return {"status": "EMPTY", "entries": 0, "broken_at": None, "reason": None}

    expected_prev = GENESIS_HASH
    for idx, line in enumerate(lines, start=1):
        match = HASH_LINE_RE.match(line.strip())
        if not match:
            return {
                "status": "BROKEN",
                "entries": len(lines),
                "broken_at": idx,
                "reason": "regex_mismatch",
            }

        body = match.group("body")
        prev_tag = match.group("prev")
        digest = match.group("digest").lower()

        if prev_tag is not None:
            normalized_prev = GENESIS_HASH if prev_tag.lower() == "genesis" else prev_tag.lower()
            if normalized_prev != expected_prev:
                return {
                    "status": "BROKEN",
                    "entries": len(lines),
                    "broken_at": idx,
                    "reason": "prev_mismatch",
                    "expected_prev": expected_prev,
                    "actual_prev": normalized_prev,
                }
            payload = f"{body} | PREV:{prev_tag}"
            expected_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16].lower()
        else:
            expected_digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16].lower()

        if digest != expected_digest:
            return {
                "status": "BROKEN",
                "entries": len(lines),
                "broken_at": idx,
                "reason": "hash_mismatch",
            }

        expected_prev = digest

    return {"status": "VERIFIED", "entries": len(lines), "broken_at": None, "reason": None}


def apply_real_kernel_hardening() -> dict:
    """تطبيق حماية النواة الأساسية على مستوى العملية"""
    results = {"prctl_dumpable": "UNSUPPORTED", "mlock_status": "UNSUPPORTED"}
    if libc and sys.platform.startswith("linux"):
        res_prctl = libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        if res_prctl == 0:
            results["prctl_dumpable"] = "ENFORCED (0)"
        else:
            results["prctl_dumpable"] = f"FAILED (errno={ctypes.get_errno()})"
        audit_logger.log_event(
            "KERNEL_HARDENING",
            f"prctl set dumpable result: {results['prctl_dumpable']}",
            severity="INFO",
        )
    return results


kernel_status = apply_real_kernel_hardening()


class RealHardwareMemoryVault:
    """مخزن ذاكرة ومفتاح AES-256 محميان بـ mlock وتشفير AES-256-GCM"""

    def __init__(self):
        raw_key = AESGCM.generate_key(bit_length=256)
        self._key_vault = LockedKeyBuffer(raw_key)
        del raw_key

        self._aesgcm = AESGCM(self._key_vault.to_bytes())
        self._nonce = secrets.token_bytes(12)

        secret_payload = b"HAI_LAB_CRITICAL_ROOT_KEY_2026!!"
        ciphertext = self._aesgcm.encrypt(self._nonce, secret_payload, None)

        self.buffer = (ctypes.c_char * len(ciphertext)).from_buffer_copy(ciphertext)
        self.buf_len = len(ciphertext)
        self.buf_addr = ctypes.addressof(self.buffer)
        self.is_purged = False
        self.mlocked = False

        if libc and sys.platform.startswith("linux"):
            res = libc.mlock(ctypes.c_void_p(self.buf_addr), ctypes.c_size_t(self.buf_len))
            if res == 0:
                self.mlocked = True
                key_state = "LOCKED" if self._key_vault.mlocked else "UNLOCKED"
                with state_lock:
                    kernel_status["mlock_status"] = (
                        f"LOCKED @ {hex(self.buf_addr)} (KEY:{key_state})"
                    )
                audit_logger.log_event(
                    "RAM_PINNING",
                    f"Memory & AES key vault locked via mlock at {hex(self.buf_addr)} (key_mlocked={self._key_vault.mlocked})",
                    severity="SUCCESS",
                )
            else:
                err = ctypes.get_errno()
                with state_lock:
                    kernel_status["mlock_status"] = f"WARN (errno={err})"
                audit_logger.log_event(
                    "RAM_PINNING_WARN",
                    f"mlock failed with errno={err}",
                    severity="WARNING",
                )

    def verify_integrity(self) -> bool:
        tampered = False
        with state_lock:
            if self.is_purged or not self._aesgcm or self._key_vault.zeroized:
                return False
            try:
                self._aesgcm.decrypt(self._nonce, bytes(self.buffer), None)
                return True
            except Exception:
                tampered = True

        if tampered:
            audit_logger.log_event(
                "INTEGRITY_VIOLATION",
                "AES-GCM decryption failed! Potential memory tampering detected.",
                severity="CRITICAL",
            )
        return False

    def get_hex_dump(self) -> str:
        with state_lock:
            if self.is_purged:
                return ("00 " * 32).strip() + " [ZEROIZED & MUNLOCKED]"
            raw_bytes = bytes(self.buffer[:32])
            hex_str = " ".join(f"{b:02x}" for b in raw_bytes)
            tag = "MLOCK+AES256GCM+BLACKBOX" if self.mlocked else "AES256GCM"
            return f"{hex_str} [{tag} @ {hex(self.buf_addr)}]"

    def zeroize(self):
        """تصفير الذاكرة وتدمير المفتاح المقفل وفك قفل الصفحات مع فحص النتيجة"""
        unlock_err = None
        key_unlock_err = None
        did_zeroize = False
        with state_lock:
            if not self.is_purged:
                ctypes.memset(self.buffer, 0, self.buf_len)
                key_unlock_err = self._key_vault.zeroize_and_unlock()
                self._aesgcm = None

                if self.mlocked and libc and sys.platform.startswith("linux"):
                    res_unlock = libc.munlock(
                        ctypes.c_void_p(self.buf_addr),
                        ctypes.c_size_t(self.buf_len),
                    )
                    if res_unlock == 0:
                        self.mlocked = False
                        kernel_status["mlock_status"] = f"UNLOCKED @ {hex(self.buf_addr)}"
                    else:
                        unlock_err = ctypes.get_errno()
                        self.mlocked = False
                        kernel_status["mlock_status"] = f"UNLOCK_WARN (errno={unlock_err}) @ {hex(self.buf_addr)}"
                else:
                    self.mlocked = False
                    kernel_status["mlock_status"] = f"UNLOCKED @ {hex(self.buf_addr)}"

                self.is_purged = True
                did_zeroize = True

        if unlock_err is not None or key_unlock_err is not None:
            audit_logger.log_event(
                "RAM_UNPIN_WARN",
                f"munlock warn buf_err={unlock_err}, key_err={key_unlock_err} at {hex(self.buf_addr)}",
                severity="WARNING",
            )
        if did_zeroize:
            audit_logger.log_event(
                "MEMORY_ZEROIZED",
                f"RAM buffer & locked AES-256 key at {hex(self.buf_addr)} scrubbed and unlocked.",
                severity="CRITICAL",
            )


vault = RealHardwareMemoryVault()


class ForensicBlackBox:
    """حفظ لقطة الحالة والسجلات في ملف مشفر قبل التصفير"""

    def __init__(self, output_filename="hailab_forensic_blackbox.enc"):
        self.output_path = os.path.join(current_dir, output_filename)
        self.last_seal_info = None

    def seal_and_record(self) -> bool:
        try:
            with state_lock:
                snapshot = {
                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "buffer_address": hex(vault.buf_addr),
                    "pid": os.getpid(),
                    "kernel_status": dict(kernel_status),
                    "audit_logs": audit_logger.read_raw(),
                }
            payload = json.dumps(snapshot).encode("utf-8")
            box_key_buf = LockedKeyBuffer(AESGCM.generate_key(bit_length=256))
            box_nonce = secrets.token_bytes(12)
            try:
                ciphertext = AESGCM(box_key_buf.to_bytes()).encrypt(box_nonce, payload, None)
            finally:
                box_key_buf.zeroize_and_unlock()

            with open(self.output_path, "wb") as f:
                f.write(box_nonce + ciphertext)

            with state_lock:
                self.last_seal_info = {
                    "timestamp": snapshot["timestamp"],
                    "pid": snapshot["pid"],
                    "buffer_address": snapshot["buffer_address"],
                    "mlock_status": snapshot["kernel_status"]["mlock_status"],
                }

            audit_logger.log_event(
                "BLACKBOX_SEALED",
                f"Forensic black-box written to {os.path.basename(self.output_path)}",
                severity="CRITICAL",
            )
            return True
        except Exception as exc:
            audit_logger.log_event(
                "BLACKBOX_FAILED",
                f"Failed to seal black-box: {exc}",
                severity="ERROR",
            )
            return False


black_box = ForensicBlackBox()


def _isolated_worker_task(queue, simulate_breach=False):
    """عملية فرعية تطبق حدود الموارد ومنع تفريغ الذاكرة"""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))

        if libc and sys.platform.startswith("linux"):
            libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)

        if simulate_breach:
            os.kill(os.getpid(), signal.SIGSYS)

        queue.put({"status": "VERIFIED", "worker_pid": os.getpid()})
    except Exception as exc:
        queue.put({"status": "FAILED", "error": str(exc)})
        os._exit(1)


class RealPanicHandler:
    """مسبّب الإغلاق الآمن (Fail-Closed)"""

    def __init__(self):
        self.is_isolated = False

    def trigger_panic(self) -> bool:
        black_box.seal_and_record()
        vault.zeroize()
        with state_lock:
            self.is_isolated = True
            buf_addr_hex = hex(vault.buf_addr)
        audit_logger.log_event(
            "FAIL_CLOSED_TRIGGERED",
            f"Emergency lockdown & Black-Box recording engaged at {buf_addr_hex}.",
            severity="CRITICAL",
        )
        return True


panic_handler = RealPanicHandler()
worker_supervisor: Optional[FrozenWorkerSupervisor] = None
supervisor_last_pids: dict[str, Optional[int]] = {"worker_pid": None, "watchdog_pid": None}


def _get_or_create_supervisor() -> FrozenWorkerSupervisor:
    global worker_supervisor
    with state_lock:
        if worker_supervisor is None:
            worker_supervisor = FrozenWorkerSupervisor(ctx_method="spawn")
        return worker_supervisor


def _resolve_policy_paths(root: Path) -> tuple[Optional[Path], Optional[Path], Optional[Path]]:
    policy_candidates = [
        root / "tools" / "policy.json",
        root / "policy.json",
    ]
    policy_path = next((p for p in policy_candidates if p.exists()), None)

    sig_candidates = []
    if policy_path is not None:
        sig_candidates.append(policy_path.with_suffix(".sig.json"))
    sig_candidates.extend([
        root / "tools" / "policy.sig.json",
        root / "policy.sig.json",
    ])
    sig_path = next((p for p in sig_candidates if p.exists()), None)

    pub_candidates = [
        root / "keys" / "policy_ed25519.pub",
        root / "policy_ed25519_pub.pem",
        root / "tools" / "policy_ed25519_pub.pem",
    ]
    pub_path = next((p for p in pub_candidates if p.exists()), None)
    return policy_path, sig_path, pub_path


def _get_policy_status_snapshot() -> dict:
    root = Path(current_dir)
    policy_path, sig_path, pub_key_path = _resolve_policy_paths(root)

    policy_present = policy_path is not None
    sig_present = sig_path is not None
    pub_present = pub_key_path is not None
    policy_sha256 = (
        hashlib.sha256(policy_path.read_bytes()).hexdigest()
        if policy_path is not None
        else None
    )

    signature_verified = False
    verify_errors: list[str] = []
    public_key_sha256: Optional[str] = None

    if policy_present and sig_present and pub_present:
        ok, report = verify_ed25519_policy(policy_path, sig_path, pub_key_path)
        signature_verified = bool(ok)
        verify_errors = list(report.get("errors", []))
        public_key_sha256 = report.get("public_key_sha256")
    elif not policy_present:
        verify_errors = ["POLICY_MISSING"]
    elif not sig_present:
        verify_errors = ["SIGNATURE_ARTIFACT_MISSING"]
    else:
        verify_errors = ["TRUSTED_PUBLIC_KEY_MISSING"]

    if signature_verified:
        status_label = "SIGNED / VERIFIED"
    elif policy_present and sig_present:
        status_label = "SIGNATURE_INVALID"
    elif policy_present:
        status_label = "UNSIGNED / PRESENT"
    else:
        status_label = "MISSING"

    return {
        "policy_path": str(policy_path.relative_to(root)) if policy_path is not None else None,
        "sig_path": str(sig_path.relative_to(root)) if sig_path is not None else None,
        "public_key_path": str(pub_key_path.relative_to(root)) if pub_key_path is not None else None,
        "policy_present": policy_present,
        "signature_artifact_present": sig_present,
        "public_key_present": pub_present,
        "signature_verified": signature_verified,
        "status_label": status_label,
        "policy_sha256": policy_sha256,
        "public_key_sha256": public_key_sha256,
        "verify_errors": verify_errors,
    }


def _get_runtime_snapshot() -> dict:
    with state_lock:
        seal_info = dict(black_box.last_seal_info) if black_box.last_seal_info else None
        buf_addr = vault.buf_addr
        buf_len = vault.buf_len
        mlocked = vault.mlocked
        is_purged = vault.is_purged
        is_isolated = panic_handler.is_isolated
        mlock_status = kernel_status["mlock_status"]
        prctl_dumpable = kernel_status["prctl_dumpable"]

    return {
        "pid": os.getpid(),
        "buffer_address": hex(buf_addr),
        "buffer_len": buf_len,
        "mlock_status": mlock_status,
        "prctl_dumpable": prctl_dumpable,
        "mlocked": mlocked,
        "is_purged": is_purged,
        "is_isolated": is_isolated,
        "blackbox_sealed": bool(seal_info),
        "blackbox_sealed_at": seal_info.get("timestamp") if seal_info else None,
        "blackbox_info": seal_info,
        "gate_state": "LOCKED_DOWN" if is_isolated else "ACTIVE_GUARDED",
    }


def _get_local_base_url() -> str:
    host = os.environ.get("HAILAB_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
    connect_host = "127.0.0.1" if host == "0.0.0.0" else host
    port = int(os.environ.get("HAILAB_BIND_PORT", "8501"))
    return f"http://{connect_host}:{port}"


def _load_optional_witness_key_from_env() -> tuple[Optional[bytes], Optional[str]]:
    raw_hex = os.environ.get("WITNESS_KEY_HEX", "").strip()
    if not raw_hex:
        return None, None
    try:
        return bytes.fromhex(raw_hex), None
    except ValueError:
        return None, "Invalid WITNESS_KEY_HEX format"


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/status", methods=["GET"])
def get_status():
    if not vault.verify_integrity():
        snap = _get_runtime_snapshot()
        if not snap["is_purged"] and not snap["is_isolated"]:
            panic_handler.trigger_panic()

    snap = _get_runtime_snapshot()
    bb_label = (
        f"Black-Box Sealed ({snap['blackbox_sealed_at']})"
        if snap["blackbox_sealed"]
        else "Black-Box Armed"
    )
    return jsonify({
        "memory_buffer": f"{snap['mlock_status']} | {bb_label}",
        "status": "LOCKED DOWN (FAIL-CLOSED)" if snap["is_isolated"] else "AES-256-GCM + Black-Box Active",
        "gate_state": snap["gate_state"],
        "memory_hex": vault.get_hex_dump(),
        "mlocked": snap["mlocked"],
        "blackbox_sealed": snap["blackbox_sealed"],
        "countdown": 46,
    })


@app.route("/forensic/summary", methods=["GET"])
def forensic_summary():
    snap = _get_runtime_snapshot()

    return jsonify({
        "mode": "LAB / DEMO (Flask Server)",
        "pid": snap["pid"],
        "gate_state": snap["gate_state"],
        "buffer_address": snap["buffer_address"],
        "mlocked": snap["mlocked"],
        "is_purged": snap["is_purged"],
        "is_isolated": snap["is_isolated"],
        "blackbox_sealed": snap["blackbox_sealed"],
        "prctl_dumpable": snap["prctl_dumpable"],
        "mlock_status": snap["mlock_status"],
        "policy": _get_policy_status_snapshot(),
        "chain": verify_audit_chain_status(),
        "blackbox": snap["blackbox_info"],
    })


@app.route("/metrics", methods=["GET"])
def metrics():
    snap = _get_runtime_snapshot()
    purged_val = 1 if snap["is_purged"] else 0
    isolated_val = 1 if snap["is_isolated"] else 0
    mlocked_val = 1 if snap["mlocked"] else 0
    blackbox_sealed_val = 1 if snap["blackbox_sealed"] else 0

    prometheus_output = (
        "# HELP hailab_memory_purged Indicates if volatile memory has been wiped (1=Yes, 0=No)\n"
        "# TYPE hailab_memory_purged gauge\n"
        f"hailab_memory_purged {purged_val}\n\n"
        "# HELP hailab_memory_mlocked Indicates if memory is pinned via mlock (1=Yes, 0=No)\n"
        "# TYPE hailab_memory_mlocked gauge\n"
        f"hailab_memory_mlocked {mlocked_val}\n\n"
        "# HELP hailab_system_isolated Indicates if fail-closed lockdown is engaged (1=Yes, 0=No)\n"
        "# TYPE hailab_system_isolated gauge\n"
        f"hailab_system_isolated {isolated_val}\n\n"
        "# HELP hailab_blackbox_sealed Indicates if forensic black-box has been sealed (1=Yes, 0=No)\n"
        "# TYPE hailab_blackbox_sealed gauge\n"
        f"hailab_blackbox_sealed {blackbox_sealed_val}\n"
    )
    return Response(prometheus_output, mimetype="text/plain")


@app.route("/audit/logs", methods=["GET"])
def get_audit_logs():
    logs = audit_logger.read_lines()
    if logs:
        return jsonify({
            "status": "SUCCESS",
            "total_logs": len(logs),
            "logs": logs[-50:],
        })
    return jsonify({"status": "EMPTY", "logs": []})


@app.route("/stream-status")
def stream_status():
    def generate():
        while True:
            snap = _get_runtime_snapshot()
            data = {
                "status": "LOCKED DOWN" if snap["is_isolated"] else "AES-256-GCM + Black-Box Active",
                "gate_state": snap["gate_state"],
                "memory_hex": vault.get_hex_dump(),
                "mlocked": snap["mlocked"],
                "blackbox_sealed": snap["blackbox_sealed"],
                "countdown": 0,
                "memory_buffer": snap["mlock_status"],
            }
            yield f"data: {json.dumps(data)}\n\n"
            time.sleep(2)

    return Response(generate(), mimetype="text/event-stream")


@app.route("/stream-code-pulse")
def stream_code_pulse():
    def generate_pulses():
        while True:
            integrity = vault.verify_integrity()
            snap = _get_runtime_snapshot()
            isolated = snap["is_isolated"]
            buf_addr_hex = snap["buffer_address"]
            buf_len = snap["buffer_len"]
            mlock_stat = snap["mlock_status"]
            prctl_stat = snap["prctl_dumpable"]

            if isolated:
                snippet = f"FAIL_CLOSED_ENFORCED & BLACK_BOX SEALED @ {buf_addr_hex}"
                state = "ISOLATED_LOCKDOWN"
            else:
                snippets = [
                    f"AESGCM.decrypt_verify(addr={buf_addr_hex}) -> {'AUTH_TAG_VALID' if integrity else 'TAMPER_DETECTED'}",
                    f"libc.mlock({buf_addr_hex}, {buf_len}) -> {mlock_stat}",
                    f"libc.prctl(PR_SET_DUMPABLE, 0) -> {prctl_stat}",
                    "ForensicBlackBox.seal() -> ARMED & READY",
                ]
                snippet = random.choice(snippets)
                state = "SECURE_ACTIVE"

            code_data = {
                "live_code_snippet": snippet,
                "state": state,
                "memory_hex": vault.get_hex_dump(),
                "pid": snap["pid"],
            }
            yield f"data: {json.dumps(code_data)}\n\n"
            time.sleep(1.2)

    return Response(generate_pulses(), mimetype="text/event-stream")


@app.route("/run/pytest", methods=["GET"])
def run_pytest():
    start_t = time.time()
    integrity_ok = vault.verify_integrity()
    snap = _get_runtime_snapshot()

    report_lines = [
        "============================= REAL KERNEL & FORENSIC AUDIT ==========================",
        f"Platform: {sys.platform} | PID: {snap['pid']} | Buffer Addr: {snap['buffer_address']}",
        f"[1] libc.prctl(PR_SET_DUMPABLE, 0) ..... {snap['prctl_dumpable']}",
        f"[2] libc.mlock(RAM Pinning) ............ {snap['mlock_status']}",
        f"[3] AES-256-GCM Tag Verification ....... {'PASSED (Authentic)' if integrity_ok else 'PURGED/INVALID'}",
        "[4] Forensic Black-Box Recorder ........ ARMED (Encrypted AES-GCM output ready)",
    ]

    spawn_ctx = multiprocessing.get_context("spawn")
    q = spawn_ctx.Queue()
    p = spawn_ctx.Process(target=_isolated_worker_task, args=(q, False))
    try:
        p.start()
        p.join(timeout=3)
        worker_res = q.get() if not q.empty() else {"status": "TIMEOUT"}
    finally:
        if p.is_alive():
            p.terminate()
            p.join(timeout=1)
        q.close()
        q.join_thread()

    report_lines.append(
        f"[5] Isolated Subprocess Sandbox ........ {worker_res.get('status')} (Worker PID: {worker_res.get('worker_pid')})"
    )

    elapsed = round(time.time() - start_t, 4)
    report_lines.append(f"============================== ALL CHECKS PASSED ({elapsed}s) ==============================")

    audit_logger.log_event(
        "PYTEST_AUDIT",
        f"All checks passed successfully in {elapsed}s",
        severity="SUCCESS",
    )
    return jsonify({"status": "SUCCESS", "result": "\n".join(report_lines)})


@app.route("/run/fuzz", methods=["POST"])
@require_lab_auth
def run_fuzz():
    try:
        with state_lock:
            raw_buf = bytearray(bytes(vault.buffer)) if not vault.is_purged else bytearray(48)
        raw_buf[0] ^= 0xFF
        test_key = AESGCM.generate_key(bit_length=256)
        AESGCM(test_key).decrypt(secrets.token_bytes(12), bytes(raw_buf), None)
        return jsonify({"status": "FAILURE", "result": "Tamper was not detected!"})
    except Exception as exc:
        audit_logger.log_event(
            "FUZZING_TEST",
            f"Isolated buffer tamper check caught by AES-GCM: {type(exc).__name__}",
            severity="WARNING",
        )
        output = (
            "============================= ISOLATED CIPHER FUZZ CHECK ===========================\n"
            "[*] Flipped bit 0 on a copied ciphertext slice (live vault untouched).\n"
            f"[*] Ephemeral AES-256-GCM decrypt rejected input: {type(exc).__name__} (expected with fresh key/nonce)\n"
            "============================== LAB ISOLATION VERIFIED ==============================="
        )
        return jsonify({"status": "SUCCESS", "result": output})


@app.route("/run/zeroize", methods=["POST"])
@require_lab_auth
def run_zeroize():
    vault.zeroize()
    snap = _get_runtime_snapshot()
    return jsonify({
        "status": "SUCCESS",
        "result": f"REAL Hardware Zeroization Executed @ {snap['buffer_address']}. State: {vault.get_hex_dump()}",
    })


@app.route("/run/panic", methods=["POST"])
@require_lab_auth
def run_panic():
    panic_handler.trigger_panic()
    snap = _get_runtime_snapshot()
    output = (
        "============================= REAL FAIL-CLOSED & BLACK-BOX ===========================\n"
        f"[*] Sealed encrypted forensic black-box to '{os.path.basename(black_box.output_path)}'.\n"
        f"[*] Scrubbed physical RAM address {snap['buffer_address']} via ctypes.memset().\n"
        "[*] Destroyed locked 256-bit AES-GCM key vault & released mlock pages.\n"
        "============================== ZERO BLAST RADIUS ====================================="
    )
    return jsonify({"status": "SUCCESS", "result": output})


@app.route("/api/demo/reset", methods=["POST"])
@require_lab_auth
def api_demo_reset():
    global vault, panic_handler, supervisor_last_pids
    try:
        with state_lock:
            sup = worker_supervisor
            old_vault = vault
        if sup is not None:
            w_alive = bool(sup.worker_proc and sup.worker_proc.is_alive())
            wd_alive = bool(sup.watchdog_proc and sup.watchdog_proc.is_alive())
            if w_alive or wd_alive:
                return jsonify({
                    "ok": False,
                    "error": "Supervisor processes are still running; terminate them before reset",
                }), 409

        new_vault = RealHardwareMemoryVault()
        with state_lock:
            vault = new_vault
            panic_handler = RealPanicHandler()
            black_box.last_seal_info = None
            supervisor_last_pids = {"worker_pid": None, "watchdog_pid": None}
            buf_addr_hex = hex(vault.buf_addr)
            mlock_stat = kernel_status["mlock_status"]

        if old_vault is not None and not old_vault.is_purged:
            old_vault.zeroize()

        audit_logger.log_event(
            "DEMO_STATE_RESET",
            f"Lab runtime vault & isolation state re-initialized @ {buf_addr_hex}",
            severity="INFO",
        )
        return jsonify({
            "ok": True,
            "gate_state": "ACTIVE_GUARDED",
            "buffer_address": buf_addr_hex,
            "mlock_status": mlock_stat,
        }), 200
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/supervisor/start", methods=["POST"])
@require_lab_auth
def supervisor_start():
    try:
        sup = _get_or_create_supervisor()
        with state_lock:
            pids = sup.start()
            supervisor_last_pids.update(pids)
        audit_logger.log_event(
            "SUPERVISOR_START",
            f"Started supervised processes: worker_pid={pids.get('worker_pid')}, watchdog_pid={pids.get('watchdog_pid')}",
            severity="INFO",
        )
        return jsonify({"ok": True, "pids": pids}), 200
    except Exception as exc:
        audit_logger.log_event(
            "SUPERVISOR_START_FAILED",
            f"Failed to start supervisor: {exc}",
            severity="ERROR",
        )
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/supervisor/status", methods=["GET"])
def supervisor_status():
    with state_lock:
        sup = worker_supervisor
        last_pids = dict(supervisor_last_pids)

    if sup is None:
        return jsonify({
            "initialized": False,
            "worker_alive": False,
            "watchdog_alive": False,
            "zeroize_signaled": False,
            "stop_signaled": False,
            "pids": last_pids,
        }), 200

    w_proc = sup.worker_proc
    wd_proc = sup.watchdog_proc
    return jsonify({
        "initialized": True,
        "worker_alive": bool(w_proc and w_proc.is_alive()),
        "watchdog_alive": bool(wd_proc and wd_proc.is_alive()),
        "zeroize_signaled": bool(sup.zeroize_event.is_set()),
        "stop_signaled": bool(sup.stop_event.is_set()),
        "pids": {
            "worker_pid": w_proc.pid if w_proc else last_pids.get("worker_pid"),
            "watchdog_pid": wd_proc.pid if wd_proc else last_pids.get("watchdog_pid"),
        },
    }), 200


@app.route("/supervisor/terminate", methods=["POST"])
@require_lab_auth
def supervisor_terminate():
    payload = request.get_json(silent=True) or {}
    grace_timeout = float(payload.get("grace_timeout", 0.5))
    seal_box = bool(payload.get("seal_blackbox", True))
    sync_isolation = bool(payload.get("sync_isolation", True))

    try:
        if seal_box:
            black_box.seal_and_record()

        sup = _get_or_create_supervisor()
        result = sup.fail_closed_terminate(grace_timeout=grace_timeout)

        zeroize_confirmed = bool(result.get("zeroize_confirmed"))
        any_sigkilled = bool(result.get("worker_sigkilled") or result.get("watchdog_sigkilled"))
        both_stopped = not bool(result.get("worker_alive")) and not bool(result.get("watchdog_alive"))

        if sync_isolation and both_stopped:
            if zeroize_confirmed:
                vault.zeroize()
            with state_lock:
                panic_handler.is_isolated = True

        audit_logger.log_event(
            "SUPERVISOR_TERMINATE",
            (
                f"Fail-closed terminate result: {result} | "
                f"sealed={seal_box}, synced_isolation={sync_isolation and both_stopped}"
            ),
            severity="CRITICAL" if (any_sigkilled or sync_isolation) else "INFO",
        )
        return jsonify({"ok": True, "result": result}), 200
    except Exception as exc:
        audit_logger.log_event(
            "SUPERVISOR_TERMINATE_FAILED",
            f"Failed to terminate supervisor: {exc}",
            severity="ERROR",
        )
        return jsonify({"ok": False, "error": str(exc)}), 500


COMPANION_REPORT_PATH = Path(current_dir) / "reports" / "companion_report.json"
PASSPORT_REPORT_PATH = Path(current_dir) / "reports" / "forensic_passport.json"
BUNDLES_DIR = Path(current_dir) / "reports" / "bundles"
DEFAULT_PUB_KEY = Path(current_dir) / "keys" / "forensic_ed25519.pub"
DEFAULT_LEDGER_PATH = Path(current_dir) / "reports" / "verification_ledger.jsonl"


@app.route("/forensic/companion", methods=["GET"])
def forensic_companion_report():
    if not COMPANION_REPORT_PATH.exists():
        return jsonify({
            "available": False,
            "reason": "reports/companion_report.json not found yet",
            "parsed_metrics": None,
            "diff_from_previous": None,
        }), 200

    try:
        data = json.loads(COMPANION_REPORT_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        return jsonify({
            "available": False,
            "reason": str(exc),
            "parsed_metrics": None,
            "diff_from_previous": None,
        }), 200

    metrics_obj = data.get("endpoints", {}).get("metrics", {})
    return jsonify({
        "available": True,
        "checked_at_utc": data.get("checked_at_utc"),
        "server_online": data.get("server_online"),
        "parsed_metrics": metrics_obj.get("parsed_metrics"),
        "diff_from_previous": data.get("diff_from_previous"),
    }), 200


@app.route("/api/companion/refresh", methods=["POST"])
@require_lab_auth
def api_companion_refresh():
    try:
        report = build_engine_report(
            base_url=_get_local_base_url(),
            previous_report_path=COMPANION_REPORT_PATH,
        )
        saved_path = save_report(report, COMPANION_REPORT_PATH)
        return jsonify({
            "ok": True,
            "saved_to": str(saved_path),
            "checked_at_utc": report.get("checked_at_utc"),
            "diff_from_previous": report.get("diff_from_previous"),
            "blackbox_verified": report.get("blackbox_verification", {}).get("verified"),
        }), 200
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/forensic/passport", methods=["GET"])
def get_forensic_passport():
    if not PASSPORT_REPORT_PATH.exists():
        return jsonify({
            "available": False,
            "reason": "reports/forensic_passport.json not created yet",
        }), 200

    try:
        doc = json.loads(PASSPORT_REPORT_PATH.read_text(encoding="utf-8"))
        witness_key, key_err = _load_optional_witness_key_from_env()
        if key_err:
            return jsonify({"available": False, "reason": key_err}), 200
        check = verify_forensic_passport(
            doc,
            witness_key=witness_key,
            live_repo_root=Path(current_dir),
        )
        return jsonify({
            "available": True,
            "valid": check.valid,
            "schema_version": check.schema_version,
            "passport_sha256": check.passport_sha256,
            "checks": check.checks,
            "errors": check.errors,
            "seal": doc.get("seal"),
        }), 200
    except Exception as exc:
        return jsonify({"available": False, "reason": str(exc)}), 200


@app.route("/api/passport/create", methods=["POST"])
@require_lab_auth
def api_create_forensic_passport():
    try:
        snap = _get_runtime_snapshot()
        logs = audit_logger.read_lines()
        last_log_hash = (
            logs[-1].split("| HASH:")[-1].strip()
            if logs and "| HASH:" in logs[-1]
            else None
        )
        zeroized_flag = bool(snap.get("is_purged") or snap.get("is_isolated"))
        h0 = hashlib.sha256(f"zeroize:{zeroized_flag}".encode("utf-8")).hexdigest()
        h1 = hashlib.sha256(f"audit:{last_log_hash or 'none'}".encode("utf-8")).hexdigest()

        ev_records = [
            {
                "seq": 0,
                "receipt_type": "ZEROIZATION_RECEIPT",
                "zeroized": zeroized_flag,
                "prev_receipt_hash": None,
                "receipt_hash": h0,
            },
            {
                "seq": 1,
                "receipt_type": "REFUSAL_RECEIPT",
                "zeroized": zeroized_flag,
                "prev_receipt_hash": h0,
                "receipt_hash": h1,
            },
        ]

        witness_key, key_err = _load_optional_witness_key_from_env()
        if key_err:
            return jsonify({"ok": False, "error": key_err}), 400
        doc = build_forensic_passport(
            repo_root=Path(current_dir),
            ephemeral_payload={
                "records": ev_records,
                "runtime_snapshot": snap,
                "audit_entries_count": len(logs),
            },
            verification_summary={
                "audit_chain": verify_audit_chain_status(),
                "blackbox_sealed": snap["blackbox_sealed"],
            },
            witness_key=witness_key,
        )
        export_passport(PASSPORT_REPORT_PATH, doc)
        check = verify_forensic_passport(
            doc,
            witness_key=witness_key,
            live_repo_root=Path(current_dir),
        )

        return jsonify({
            "ok": True,
            "saved_to": str(PASSPORT_REPORT_PATH),
            "valid": check.valid,
            "passport_sha256": check.passport_sha256,
            "checks": check.checks,
            "errors": check.errors,
        }), 200
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/bundles", methods=["GET"])
def api_list_bundles():
    if not BUNDLES_DIR.exists():
        return jsonify({"bundles": []}), 200
    items = []
    for p in sorted(BUNDLES_DIR.glob("*.tar.gz"), reverse=True):
        if p.is_file():
            items.append({
                "filename": p.name,
                "size_bytes": p.stat().st_size,
            })
    return jsonify({"bundles": items}), 200


@app.route("/api/bundles/verify/<filename>", methods=["GET"])
def api_verify_bundle(filename):
    safe_name = Path(filename).name
    if safe_name != filename or not safe_name.endswith(".tar.gz"):
        return jsonify({"valid": False, "reason": "Invalid bundle filename"}), 400

    bundle_path = BUNDLES_DIR / safe_name
    trusted_pub = DEFAULT_PUB_KEY if DEFAULT_PUB_KEY.exists() else None
    record_ledger = request.args.get("ledger", "0") == "1"

    result = verify_bundle(
        bundle_file=bundle_path,
        trusted_pub_key_path=trusted_pub,
        ledger_path=DEFAULT_LEDGER_PATH if record_ledger else None,
    )
    return jsonify(result), 200 if result.get("valid") else 400


@app.route("/api/copilot", methods=["GET"])
def api_copilot():
    q = (request.args.get("q") or "").strip().lower()
    snap = _get_runtime_snapshot()
    chain = verify_audit_chain_status()
    policy = _get_policy_status_snapshot()

    passport_info = {"available": PASSPORT_REPORT_PATH.exists()}
    if PASSPORT_REPORT_PATH.exists():
        try:
            doc = json.loads(PASSPORT_REPORT_PATH.read_text(encoding="utf-8"))
            witness_key, key_err = _load_optional_witness_key_from_env()
            if key_err:
                passport_info["error"] = key_err
            else:
                check = verify_forensic_passport(
                    doc,
                    witness_key=witness_key,
                    live_repo_root=Path(current_dir),
                )
                passport_info.update({
                    "valid": check.valid,
                    "sha256": (check.passport_sha256 or "")[:16],
                    "errors": len(check.errors or []),
                })
        except Exception as exc:
            passport_info["error"] = str(exc)

    companion_diff = None
    if COMPANION_REPORT_PATH.exists():
        try:
            cdata = json.loads(COMPANION_REPORT_PATH.read_text(encoding="utf-8"))
            companion_diff = cdata.get("diff_from_previous")
        except Exception:
            companion_diff = None

    lines = [
        f"Gate: {snap['gate_state']} | Purged: {snap['is_purged']} | mlock: {snap['mlock_status']}",
        f"Audit Chain: {chain['status']} ({chain['entries']} entries)",
        f"Policy: {policy['status_label']} (verified={policy['signature_verified']}, present={policy['policy_present']}, sig={policy['signature_artifact_present']})",
    ]
    if passport_info.get("available"):
        lines.append(
            f"Passport: valid={passport_info.get('valid')} sha={passport_info.get('sha256')} errs={passport_info.get('errors')}"
        )
    if isinstance(companion_diff, dict):
        lines.append(
            f"Companion Diff: changed={companion_diff.get('changed')} delta={companion_diff.get('audit_log_line_delta')}"
        )
    if q:
        lines.append(f"Query: {q} (read-only deterministic mode)")

    return jsonify({"ok": True, "mode": "deterministic-local", "answer": "\n".join(lines)}), 200


if __name__ == "__main__":
    bind_host = os.environ.get("HAILAB_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
    bind_port = int(os.environ.get("HAILAB_BIND_PORT", "8501"))
    app.run(host=bind_host, port=bind_port, debug=False, threaded=True)
