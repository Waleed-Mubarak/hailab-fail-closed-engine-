#!/usr/bin/env python3
"""
Standalone Auditor CLI for hailab.forensic_passport.v1 artifacts.
Performs independent cryptographic, structural, hash-chain, optional external
ledger cross-checking, optional execution-seal & seal-chain verification, and
optional live frozen-baseline verification, with configurable JSON/text output
to stdout and/or file.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from typing import Any

from tools.forensic_passport import verify_forensic_passport

GENESIS_SEAL_HASH = "GENESIS"


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sha256_hex(val: Any) -> bool:
    if not isinstance(val, str) or len(val) != 64:
        return False
    try:
        int(val, 16)
        return True
    except ValueError:
        return False


def _compute_chained_seal_hash(rec: dict[str, Any], prev_seal_hash: str, seal_seq: int) -> str:
    seal = rec.get("execution_seal") or {}
    payload = {
        "prev_seal_hash": prev_seal_hash,
        "seal_seq": seal_seq,
        "commitment_id": rec.get("commitment_id"),
        "commitment_seq": rec.get("commitment_seq"),
        "commitment_hash": rec.get("commitment_hash"),
        "caller_context_sha256": rec.get("caller_context_sha256"),
        "tool_name": rec.get("tool_name"),
        "policy_sha256": rec.get("policy_sha256"),
        "session_calls": rec.get("session_calls"),
        "args_sha256": seal.get("args_sha256"),
        "result_sha256": seal.get("result_sha256"),
        "execution_hmac_sha256": seal.get("execution_hmac_sha256"),
    }
    return _sha256_hex(_canonical_json_bytes(payload))


def _verify_independent_crypto(doc: dict[str, Any], witness_key: bytes | None) -> dict[str, Any]:
    """تحقق مستقل من بنية الجواز وتجزئة الحمولة وتوقيع الشاهد وسلسلة الإيصالات الداخلية."""
    errors: list[str] = []
    checks: dict[str, bool] = {
        "structure_valid": False,
        "passport_digest_valid": False,
        "witness_mac_valid": False,
        "embedded_chain_valid": False,
    }

    passport_obj = doc.get("passport")
    seal_obj = doc.get("seal")
    if not isinstance(passport_obj, dict) or not isinstance(seal_obj, dict):
        errors.append("MISSING_OR_INVALID_PASSPORT_OR_SEAL_OBJECT")
        return {"checks": checks, "errors": errors, "head_hash": None, "entries": 0}

    checks["structure_valid"] = True

    expected_digest = _sha256_hex(_canonical_json_bytes(passport_obj))
    claimed_digest = seal_obj.get("passport_sha256")
    if not isinstance(claimed_digest, str) or not hmac.compare_digest(expected_digest, claimed_digest):
        errors.append("PASSPORT_SHA256_MISMATCH")
    else:
        checks["passport_digest_valid"] = True

    claimed_mac = seal_obj.get("witness_mac_sha256")
    if witness_key is not None:
        if not isinstance(claimed_mac, str) or not claimed_mac:
            errors.append("MISSING_WITNESS_MAC")
        else:
            expected_mac = hmac.new(
                witness_key, expected_digest.encode("ascii"), hashlib.sha256
            ).hexdigest()
            if hmac.compare_digest(expected_mac, claimed_mac):
                checks["witness_mac_valid"] = True
            else:
                errors.append("WITNESS_MAC_MISMATCH")
    else:
        checks["witness_mac_valid"] = False

    records = (
        passport_obj.get("ephemeral_evidence", {}).get("records", [])
        if isinstance(passport_obj.get("ephemeral_evidence"), dict)
        else []
    )
    expected_seq = 0
    prev_hash: str | None = None
    chain_ok = True
    if not isinstance(records, list):
        chain_ok = False
        errors.append("INVALID_EMBEDDED_RECORDS_LIST")
    else:
        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                chain_ok = False
                errors.append(f"EMBEDDED_RECORD_NOT_DICT_AT_{idx}")
                break
            if rec.get("seq") != expected_seq:
                chain_ok = False
                errors.append(f"EMBEDDED_SEQ_MISMATCH_AT_{idx}")
                break
            if rec.get("prev_receipt_hash") != prev_hash:
                chain_ok = False
                errors.append(f"EMBEDDED_PREV_HASH_MISMATCH_AT_{idx}")
                break
            r_hash = rec.get("receipt_hash")
            if not _is_sha256_hex(r_hash):
                chain_ok = False
                errors.append(f"EMBEDDED_MISSING_OR_INVALID_RECEIPT_HASH_AT_{idx}")
                break
            payload = {k: v for k, v in rec.items() if k != "receipt_hash"}
            if _sha256_hex(_canonical_json_bytes(payload)) != r_hash:
                chain_ok = False
                errors.append(f"EMBEDDED_RECEIPT_HASH_MISMATCH_AT_{idx}")
                break
            expected_seq += 1
            prev_hash = r_hash

    checks["embedded_chain_valid"] = chain_ok
    return {
        "checks": checks,
        "errors": errors,
        "head_hash": prev_hash,
        "entries": len(records) if isinstance(records, list) else 0,
    }


def _verify_ledger_jsonl(
    ledger_path: Path,
    expected_head_hash: str | None = None,
    expected_entries: int | None = None,
) -> dict[str, Any]:
    """
    يتحقق بشكل مستقل من سلامة سلسلة التجزئة في ملف JSONL سواء كان:
    - مخطط إيصالات الرفض (seq, prev_receipt_hash, receipt_hash)
    - أو مخطط سجل التحقق (prev_hash, entry_sha256)
    """
    if not ledger_path.exists():
        return {
            "valid": False,
            "schema_kind": "UNKNOWN",
            "entries": 0,
            "head_hash": None,
            "errors": [f"LEDGER_FILE_NOT_FOUND: {ledger_path}"],
        }

    lines = [ln.strip() for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        ok = (expected_entries in (None, 0)) and (expected_head_hash is None)
        errs: list[str] = []
        if expected_entries not in (None, 0):
            errs.append(f"LEDGER_ENTRY_COUNT_MISMATCH: expected {expected_entries}, got 0")
        if expected_head_hash is not None:
            errs.append("LEDGER_HEAD_HASH_MISMATCH_WITH_PASSPORT")
        return {
            "valid": ok,
            "schema_kind": "EMPTY",
            "entries": 0,
            "head_hash": None,
            "errors": errs,
        }

    try:
        first_rec = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        return {
            "valid": False,
            "schema_kind": "UNKNOWN",
            "entries": len(lines),
            "head_hash": None,
            "errors": [f"INVALID_JSON_LINE_1: {exc}"],
        }

    if not isinstance(first_rec, dict):
        return {
            "valid": False,
            "schema_kind": "UNKNOWN",
            "entries": len(lines),
            "head_hash": None,
            "errors": ["RECORD_NOT_OBJECT_LINE_1"],
        }

    use_verification_chain = ("entry_sha256" in first_rec or "prev_hash" in first_rec) and (
        "receipt_hash" not in first_rec and "seq" not in first_rec
    )

    errors: list[str] = []
    head_hash: str | None = None

    if use_verification_chain:
        expected_prev_hash: str | None = None
        for idx, line in enumerate(lines):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"INVALID_JSON_LINE_{idx + 1}: {exc}")
                break

            if not isinstance(rec, dict):
                errors.append(f"RECORD_NOT_OBJECT_LINE_{idx + 1}")
                break

            prev_val = rec.get("prev_hash")
            if idx > 0 and expected_prev_hash is not None and prev_val != expected_prev_hash:
                errors.append(f"PREV_HASH_MISMATCH_LINE_{idx + 1}")
                break

            entry_hash = rec.get("entry_sha256")
            if not _is_sha256_hex(entry_hash):
                errors.append(f"INVALID_ENTRY_SHA256_LINE_{idx + 1}")
                break

            head_hash = entry_hash
            expected_prev_hash = entry_hash

        schema_kind = "VERIFICATION_CHAIN_V1"
    else:
        expected_seq = 0
        expected_prev_receipt: str | None = None
        for idx, line in enumerate(lines):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"INVALID_JSON_LINE_{idx + 1}: {exc}")
                break

            if not isinstance(rec, dict):
                errors.append(f"RECORD_NOT_OBJECT_LINE_{idx + 1}")
                break
            if rec.get("seq") != expected_seq:
                errors.append(f"SEQ_MISMATCH_LINE_{idx + 1}: expected {expected_seq}, got {rec.get('seq')}")
                break
            if rec.get("prev_receipt_hash") != expected_prev_receipt:
                errors.append(f"PREV_HASH_MISMATCH_LINE_{idx + 1}")
                break

            stored_hash = rec.get("receipt_hash")
            if not _is_sha256_hex(stored_hash):
                errors.append(f"MISSING_OR_INVALID_RECEIPT_HASH_LINE_{idx + 1}")
                break

            payload = {k: v for k, v in rec.items() if k != "receipt_hash"}
            if _sha256_hex(_canonical_json_bytes(payload)) != stored_hash:
                errors.append(f"RECEIPT_HASH_MISMATCH_LINE_{idx + 1}")
                break

            expected_seq += 1
            expected_prev_receipt = stored_hash
            head_hash = stored_hash

        schema_kind = "REFUSAL_RECEIPT_CHAIN_V1"

    if expected_entries is not None and len(lines) != expected_entries:
        errors.append(f"LEDGER_ENTRY_COUNT_MISMATCH: expected {expected_entries}, got {len(lines)}")

    if expected_head_hash is not None and head_hash != expected_head_hash:
        errors.append("LEDGER_HEAD_HASH_MISMATCH_WITH_PASSPORT")

    return {
        "valid": len(errors) == 0,
        "schema_kind": schema_kind,
        "entries": len(lines),
        "head_hash": head_hash,
        "errors": errors,
    }


def _verify_execution_seals_jsonl(
    seals_path: Path,
    witness_key: bytes | None,
    *,
    allow_partial_audit: bool = False,
) -> dict[str, Any]:
    """يتحقق من أختام التنفيذ المربوطة وسلسلة الأختام في ملف JSONL ويكشف أي تلاعب أو حذف أو إعادة ترتيب."""
    if not seals_path.exists():
        return {
            "valid": False,
            "entries": 0,
            "verified_mac_entries": 0,
            "seal_chain_valid": False,
            "seal_chain_entries": 0,
            "seal_chain_head_hash": None,
            "errors": [f"EXECUTION_SEALS_FILE_NOT_FOUND: {seals_path}"],
        }

    lines = [ln.strip() for ln in seals_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    errors: list[str] = []
    chain_errors: list[str] = []
    verified_mac_entries = 0

    expected_prev_seal_hash = GENESIS_SEAL_HASH
    chained_entries = 0
    chain_head_hash: str | None = None
    seal_key = (
        hashlib.sha256(b"hailab-key-isolation:seal:" + witness_key).digest()
        if witness_key is not None
        else None
    )

    for idx, line in enumerate(lines):
        line_no = idx + 1
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"INVALID_SEAL_JSON_LINE_{line_no}: {exc}")
            chain_errors.append(f"EXECUTION_SEAL_JSON_CORRUPT_LINE_{line_no}")
            continue

        if not isinstance(rec, dict):
            errors.append(f"SEAL_RECORD_NOT_OBJECT_LINE_{line_no}")
            chain_errors.append(f"EXECUTION_SEAL_NOT_OBJECT_LINE_{line_no}")
            continue

        seal = rec.get("execution_seal")
        if not isinstance(seal, dict):
            errors.append(f"MISSING_EXECUTION_SEAL_LINE_{line_no}")
            continue

        args_obj = rec.get("arguments")
        result_obj = rec.get("result")
        args_hash = seal.get("args_sha256")
        result_hash = seal.get("result_sha256")
        seal_hmac = seal.get("execution_hmac_sha256")

        if not (_is_sha256_hex(args_hash) and _is_sha256_hex(result_hash)):
            errors.append(f"INVALID_SEAL_DIGESTS_LINE_{line_no}")
            continue

        if isinstance(args_obj, dict):
            expected_args_hash = _sha256_hex(_canonical_json_bytes(args_obj))
            if not hmac.compare_digest(str(args_hash), expected_args_hash):
                errors.append(f"EXECUTION_SEAL_ARGS_MISMATCH_LINE_{line_no}")
                continue

        if isinstance(result_obj, dict):
            expected_result_hash = _sha256_hex(_canonical_json_bytes(result_obj))
            if not hmac.compare_digest(str(result_hash), expected_result_hash):
                errors.append(f"EXECUTION_SEAL_RESULT_MISMATCH_LINE_{line_no}")
                continue

        if witness_key is None or seal_key is None:
            if not allow_partial_audit:
                errors.append(f"MISSING_WITNESS_KEY_FOR_SEAL_LINE_{line_no}")
        else:
            commitment_id = rec.get("commitment_id")
            commitment_seq = rec.get("commitment_seq")
            commitment_hash = rec.get("commitment_hash")
            caller_context_sha256 = rec.get("caller_context_sha256")
            tool_name = rec.get("tool_name")
            policy_sha256 = rec.get("policy_sha256")
            session_calls = rec.get("session_calls")

            if not (
                isinstance(commitment_id, str)
                and isinstance(commitment_seq, int)
                and not isinstance(commitment_seq, bool)
                and isinstance(commitment_hash, str)
                and isinstance(tool_name, str)
                and isinstance(session_calls, int)
                and not isinstance(session_calls, bool)
                and isinstance(seal_hmac, str)
            ):
                errors.append(f"INCOMPLETE_SEAL_BINDING_FIELDS_LINE_{line_no}")
            else:
                binding_bytes = _canonical_json_bytes(
                    {
                        "commitment_id": commitment_id,
                        "commitment_seq": commitment_seq,
                        "commitment_hash": commitment_hash,
                        "caller_context_sha256": caller_context_sha256,
                        "tool_name": tool_name,
                        "args_sha256": args_hash,
                        "policy_sha256": policy_sha256,
                        "session_calls": session_calls,
                        "result_sha256": result_hash,
                    }
                )
                expected_hmac = hmac.new(seal_key, binding_bytes, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(seal_hmac, expected_hmac):
                    errors.append(f"EXECUTION_SEAL_HMAC_MISMATCH_LINE_{line_no}")
                else:
                    verified_mac_entries += 1

        actual_seq = rec.get("seal_seq")
        actual_prev_hash = rec.get("prev_seal_hash")
        actual_seal_hash = rec.get("seal_hash")

        has_any_chain_field = (
            actual_seq is not None or actual_prev_hash is not None or actual_seal_hash is not None
        )
        if has_any_chain_field:
            chained_entries += 1
            if not isinstance(actual_seq, int) or isinstance(actual_seq, bool) or actual_seq != idx:
                chain_errors.append(f"EXECUTION_SEAL_SEQ_MISMATCH_LINE_{line_no}")

            if not isinstance(actual_prev_hash, str) or actual_prev_hash != expected_prev_seal_hash:
                chain_errors.append(f"EXECUTION_SEAL_PREV_HASH_MISMATCH_LINE_{line_no}")

            recomputed_seal_hash = _compute_chained_seal_hash(
                rec,
                prev_seal_hash=actual_prev_hash if isinstance(actual_prev_hash, str) else "",
                seal_seq=actual_seq if (isinstance(actual_seq, int) and not isinstance(actual_seq, bool)) else -1,
            )
            if not _is_sha256_hex(actual_seal_hash) or not hmac.compare_digest(
                str(actual_seal_hash), recomputed_seal_hash
            ):
                chain_errors.append(f"EXECUTION_SEAL_HASH_MISMATCH_LINE_{line_no}")

            if isinstance(actual_seal_hash, str) and actual_seal_hash:
                expected_prev_seal_hash = actual_seal_hash
                chain_head_hash = actual_seal_hash
            else:
                expected_prev_seal_hash = ""

    errors.extend(chain_errors)
    seal_chain_valid = len(chain_errors) == 0

    return {
        "valid": len(errors) == 0,
        "entries": len(lines),
        "verified_mac_entries": verified_mac_entries,
        "seal_chain_valid": seal_chain_valid,
        "seal_chain_entries": chained_entries,
        "seal_chain_head_hash": chain_head_hash,
        "errors": errors,
    }


def _resolve_witness_key(
    hex_arg: str | None,
    env_var: str | None,
    key_file: Path | None,
) -> bytes | None:
    if key_file is not None:
        raw = key_file.read_text(encoding="utf-8").strip()
        return bytes.fromhex(raw) if raw else None
    if hex_arg:
        return bytes.fromhex(hex_arg.strip())
    if env_var:
        raw = os.environ.get(env_var, "").strip()
        return bytes.fromhex(raw) if raw else None
    return None


def _box_line(text: str, width: int = 66) -> str:
    inner = width - 4
    clipped = text if len(text) <= inner else text[: inner - 1] + "…"
    return f"| {clipped.ljust(inner)} |"


def _format_audit_text(payload: dict[str, Any]) -> str:
    width = 66
    border = "+" + "-" * (width - 2) + "+"
    status = "VALID" if payload.get("valid") else "INVALID"

    out: list[str] = [
        border,
        _box_line("HAILAB FORENSIC AUDIT REPORT", width),
        border,
        _box_line(f"AUDIT STATUS : {status}", width),
        _box_line(f"AUDIT MODE   : {payload.get('audit_mode')}", width),
        _box_line(f"ENTRIES      : {payload.get('passport_entries')}", width),
        _box_line(f"HEAD HASH    : {payload.get('passport_head_hash') or 'N/A'}", width),
        border,
    ]

    ind_checks = payload.get("independent_crypto", {}).get("checks", {})
    if isinstance(ind_checks, dict) and ind_checks:
        out.append(_box_line("CRYPTO CHECKS", width))
        for k, v in ind_checks.items():
            out.append(_box_line(f"  - {k}: {'PASS' if v else 'FAIL'}", width))
        out.append(border)

    ext_ledger = payload.get("external_ledger_verification")
    if isinstance(ext_ledger, dict):
        out.append(_box_line("EXTERNAL LEDGER", width))
        out.append(
            _box_line(
                f"  STATUS : {'PASS' if ext_ledger.get('valid') else 'FAIL'} "
                f"({ext_ledger.get('schema_kind')}, entries={ext_ledger.get('entries')})",
                width,
            )
        )
        out.append(_box_line(f"  HEAD   : {ext_ledger.get('head_hash') or 'N/A'}", width))
        out.append(border)

    exec_seals = payload.get("execution_seals_verification")
    if isinstance(exec_seals, dict):
        out.append(_box_line("EXECUTION SEALS & CHAIN", width))
        out.append(
            _box_line(
                f"EXECUTION SEALS: {'PASS' if exec_seals.get('valid') else 'FAIL'} "
                f"(entries={exec_seals.get('entries')}, mac={exec_seals.get('verified_mac_entries')})",
                width,
            )
        )
        if exec_seals.get("seal_chain_entries", 0) > 0 or "seal_chain_valid" in exec_seals:
            out.append(
                _box_line(
                    f"SEAL CHAIN     : {'PASS' if exec_seals.get('seal_chain_valid') else 'FAIL'} "
                    f"(chained={exec_seals.get('seal_chain_entries')})",
                    width,
                )
            )
            out.append(
                _box_line(f"  CHAIN HEAD   : {exec_seals.get('seal_chain_head_hash') or 'N/A'}", width)
            )
        out.append(border)

    errors = payload.get("errors") or []
    if errors:
        out.append(_box_line("ERRORS (FAIL-CLOSED)", width))
        for err in errors:
            out.append(_box_line(f"  * {err}", width))
        out.append(border)

    return "\n".join(out)


def _render_output(payload: dict[str, Any], fmt: str) -> str:
    if fmt == "text":
        return _format_audit_text(payload)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independent Auditor CLI for hailab.forensic_passport.v1 artifacts"
    )
    parser.add_argument("passport_json", type=Path, help="Path to forensic passport JSON")
    parser.add_argument("--witness-key-hex", default=None, help="Hex-encoded witness key")
    parser.add_argument("--witness-key-env", default=None, help="Env var holding hex-encoded witness key")
    parser.add_argument(
        "--witness-key-file",
        type=Path,
        default=None,
        help="File containing hex-encoded witness key (preferred over CLI hex)",
    )
    parser.add_argument(
        "--ledger-jsonl",
        type=Path,
        default=None,
        help="Optional external refusal/verification ledger JSONL path to verify hash-chain integrity",
    )
    parser.add_argument(
        "--execution-seals-jsonl",
        type=Path,
        default=None,
        help="Optional JSONL path containing bound execution seals to verify",
    )
    parser.add_argument(
        "--live-repo-root",
        type=Path,
        default=None,
        help="Optional repository root to verify live frozen baseline hashes",
    )
    parser.add_argument(
        "--allow-unverified-baseline",
        action="store_true",
        help="Allow passports where frozen baseline is not marked verified",
    )
    parser.add_argument(
        "--allow-partial-audit",
        action="store_true",
        help="Allow exit code 0 when witness_key is omitted if structural/digest/chain checks pass",
    )
    parser.add_argument(
        "--output-format",
        choices=("json", "text"),
        default="json",
        help="Output format for the audit report (default: json)",
    )
    parser.add_argument(
        "--output-file",
        type=Path,
        default=None,
        help="Optional file path to write the rendered audit report",
    )
    args = parser.parse_args(argv)

    if not args.passport_json.exists():
        print(
            json.dumps(
                {"valid": False, "error": f"Passport file not found: {args.passport_json}"},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1

    try:
        doc = json.loads(args.passport_json.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("PASSPORT_ROOT_MUST_BE_JSON_OBJECT")

        wkey = _resolve_witness_key(args.witness_key_hex, args.witness_key_env, args.witness_key_file)
        crypto_audit = _verify_independent_crypto(doc, wkey)

        passport_obj = (
            doc.get("passport", {}) if isinstance(doc.get("passport"), dict) else {}
        )
        claimed_head = (
            passport_obj.get("ledger_head_hash")
            if isinstance(passport_obj.get("ledger_head_hash"), str)
            else None
        )
        claimed_count = (
            passport_obj.get("ledger_entries_count")
            if isinstance(passport_obj.get("ledger_entries_count"), int)
            else None
        )

        ledger_result: dict[str, Any] | None = None
        if args.ledger_jsonl is not None:
            ledger_result = _verify_ledger_jsonl(
                args.ledger_jsonl,
                expected_head_hash=claimed_head,
                expected_entries=claimed_count,
            )

        seals_result: dict[str, Any] | None = None
        if args.execution_seals_jsonl is not None:
            seals_result = _verify_execution_seals_jsonl(
                args.execution_seals_jsonl,
                wkey,
                allow_partial_audit=args.allow_partial_audit,
            )

        engine_report = verify_forensic_passport(
            doc,
            witness_key=wkey,
            require_frozen_baseline=not args.allow_unverified_baseline,
            live_repo_root=args.live_repo_root.resolve() if args.live_repo_root else None,
        )

        partial_mode = wkey is None
        crypto_core_ok = (
            crypto_audit["checks"]["structure_valid"]
            and crypto_audit["checks"]["passport_digest_valid"]
            and crypto_audit["checks"]["embedded_chain_valid"]
            and len(crypto_audit["errors"]) == 0
        )

        if partial_mode:
            passport_ok = crypto_core_ok if args.allow_partial_audit else False
        else:
            passport_ok = (
                bool(engine_report.valid)
                and crypto_core_ok
                and crypto_audit["checks"]["witness_mac_valid"]
            )

        ledger_ok = True if ledger_result is None else bool(ledger_result.get("valid"))
        seals_ok = True if seals_result is None else bool(seals_result.get("valid"))
        overall_valid = passport_ok and ledger_ok and seals_ok

        combined_errors = list(
            dict.fromkeys(
                list(engine_report.errors)
                + list(crypto_audit["errors"])
                + (list(ledger_result.get("errors", [])) if ledger_result else [])
                + (list(seals_result.get("errors", [])) if seals_result else [])
            )
        )

        out_payload: dict[str, Any] = {
            "valid": overall_valid,
            "audit_mode": "PARTIAL_NO_WITNESS_KEY" if partial_mode else "FULL_CRYPTOGRAPHIC_AUDIT",
            "allow_partial_audit": args.allow_partial_audit,
            "passport_head_hash": crypto_audit["head_hash"],
            "passport_entries": crypto_audit["entries"],
            "independent_crypto": crypto_audit,
            "engine_checks": engine_report.checks,
            "errors": combined_errors,
        }
        if ledger_result is not None:
            out_payload["external_ledger_verification"] = ledger_result
        if seals_result is not None:
            out_payload["execution_seals_verification"] = seals_result

        rendered = _render_output(out_payload, args.output_format)
        if args.output_file is not None:
            args.output_file.parent.mkdir(parents=True, exist_ok=True)
            args.output_file.write_text(rendered + "\n", encoding="utf-8")

        print(rendered)
        return 0 if overall_valid else 2
    except Exception as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
