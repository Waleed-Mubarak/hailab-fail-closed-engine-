from __future__ import annotations

import inspect
import json
import os
import time
from enum import Enum
from pathlib import Path
from typing import Any

from tools import ephemeral_evidence
from tools.ephemeral_evidence import RefusalProofLedger
from tools.ephemeral_forensic_ledger import build_ephemeral_forensic_payload
from tools.forensic_passport import (
    build_forensic_passport,
    export_passport,
    verify_forensic_passport,
)


def _is_int_param(name: str, param: inspect.Parameter) -> bool:
    ann = param.annotation
    if ann is int:
        return True
    if isinstance(ann, str) and ann.strip() in {"int", "Optional[int]", "int | None"}:
        return True
    return name.endswith(("_count", "_ns", "_ms", "_s", "_id_num", "_code")) or name in {
        "access_count",
        "count",
        "seq",
        "pid",
        "ppid",
        "uid",
        "gid",
        "status_code",
        "exit_code",
    }


def _find_enum_member(param_name: str, preferred_names: list[str] | None = None) -> Enum | None:
    """يبحث في أدوات ephemeral_evidence عن عضو Enum مناسب للمعامل المطلوب."""
    enum_classes: list[type[Enum]] = [
        obj
        for _, obj in inspect.getmembers(ephemeral_evidence, inspect.isclass)
        if issubclass(obj, Enum) and len(obj) > 0
    ]

    candidates = [param_name.lower()]
    if preferred_names:
        candidates.extend(p.lower() for p in preferred_names)

    for enum_cls in enum_classes:
        cls_name = enum_cls.__name__.lower()
        if any(token in cls_name for token in candidates if len(token) >= 4):
            for member in enum_cls:
                m_name = member.name.lower()
                if any(token in m_name for token in ("zeroize", "refus", "expired", "revok", "denied", "fail", "post")):
                    return member
            return next(iter(enum_cls))

    if param_name == "reason":
        for enum_cls in enum_classes:
            if "reason" in enum_cls.__name__.lower():
                return next(iter(enum_cls))

    return None


def _append_event(
    ledger: RefusalProofLedger,
    *,
    event_type: str,
    zeroized: bool,
    state_digest: str,
    command_raw: bytes = b"",
    lease_id: str = "lease-live-001",
    reason_hints: list[str] | None = None,
    access_count: int = 1,
) -> None:
    """يمرر الوسائط المطلوبة والاختيارية لدالة append_proof بالأنواع الصحيحة بما فيها Enums."""
    sig = inspect.signature(ledger.append_proof)
    now_ns = time.time_ns()

    reason_enum = _find_enum_member("reason", reason_hints or [event_type])

    values_by_name: dict[str, Any] = {
        "lease_id": lease_id,
        "reason": reason_enum if reason_enum is not None else event_type,
        "observed_at_ns": now_ns,
        "timestamp_ns": now_ns,
        "age_ns": 0,
        "access_count": access_count,
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "command_raw": command_raw,
        "zeroized": zeroized,
        "state_digest": state_digest,
        "receipt_type": event_type,
        "event_type": event_type,
        "kind": event_type,
        "accepted": not zeroized,
        "refused": zeroized,
    }

    kwargs: dict[str, Any] = {}
    for name, param in sig.parameters.items():
        if name in values_by_name:
            val = values_by_name[name]
            if val == "" and param.default is inspect.Parameter.empty:
                maybe_enum = _find_enum_member(name, reason_hints)
                if maybe_enum is not None:
                    val = maybe_enum
            kwargs[name] = val
        elif param.default is inspect.Parameter.empty:
            maybe_enum = _find_enum_member(name, reason_hints)
            if maybe_enum is not None:
                kwargs[name] = maybe_enum
            elif _is_int_param(name, param):
                kwargs[name] = 0
            elif param.annotation is bool or str(param.annotation).strip() == "bool":
                kwargs[name] = False
            elif param.annotation is bytes or str(param.annotation).strip() == "bytes":
                kwargs[name] = b""
            else:
                kwargs[name] = ""

    ledger.append_proof(**kwargs)


def _load_witness_key() -> tuple[bytes, str]:
    key_hex = os.environ.get("WITNESS_KEY_HEX", "").strip()
    if key_hex:
        try:
            key = bytes.fromhex(key_hex)
        except ValueError as exc:
            raise ValueError("Invalid WITNESS_KEY_HEX: expected valid hex string") from exc
        if not key:
            raise ValueError("Invalid WITNESS_KEY_HEX: value cannot be empty")
        return key, "env:WITNESS_KEY_HEX"
    return os.urandom(32), "ephemeral:os.urandom(32)"


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    witness_key, key_source = _load_witness_key()

    ledger = RefusalProofLedger(witness_key=witness_key)
    _append_event(
        ledger,
        event_type="ZEROIZATION_RECEIPT",
        zeroized=True,
        state_digest="sha256:post_zeroize_live",
        command_raw=b"ZEROIZE",
        reason_hints=["zeroize", "zeroized"],
        access_count=0,
    )
    _append_event(
        ledger,
        event_type="REFUSAL_RECEIPT",
        zeroized=True,
        state_digest="sha256:post_zeroize_live",
        command_raw=b"COMPUTE_AFTER_ZEROIZE",
        reason_hints=["refusal", "zeroized", "post_zeroize"],
        access_count=1,
    )

    payload = build_ephemeral_forensic_payload(ledger, witness_key=witness_key)
    doc = build_forensic_passport(
        repo_root=repo_root,
        ephemeral_payload=payload,
        witness_key=witness_key,
    )

    out_path = repo_root / "reports" / "forensic_passport.json"
    export_passport(out_path, doc)

    check = verify_forensic_passport(
        doc,
        witness_key=witness_key,
        live_repo_root=repo_root,
    )
    print(
        json.dumps(
            {
                "saved_to": str(out_path),
                "witness_key_source": key_source,
                "passport_sha256": doc["seal"]["passport_sha256"],
                "valid": check.valid,
                "checks": check.checks,
                "errors": check.errors,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if check.valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
