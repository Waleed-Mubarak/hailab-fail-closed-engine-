from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from tools.forensic_passport import (
    CERTIFIED_BASELINE,
    _canonical_bytes,
    _sha256_bytes,
)

SCHEMA_VERSION = "hailab.baseline_attestation.v1"
DEFAULT_ATTESTATION_PATH = Path("reports/baseline_attestation.json")

DEFAULT_SCOPE_A_COMMIT = "191928d0e5354d8686c664a9aaa20e7ca2d323df"
DEFAULT_SCOPE_B_COMMIT = "59a98bcf5c9c55454e750fe4d8a136235803717c"


@dataclass(frozen=True)
class AttestationVerificationResult:
    valid: bool
    checks: Dict[str, bool]
    errors: List[str]


def _compute_file_sha256(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_expected_commit(rel_file: str, meta: Dict[str, Any]) -> str:
    raw_commit = meta.get("commit") or meta.get("certified_commit")
    if raw_commit:
        return str(raw_commit)
    if "scope_b" in rel_file.replace("\\", "/"):
        return DEFAULT_SCOPE_B_COMMIT
    return DEFAULT_SCOPE_A_COMMIT


def build_baseline_attestation(
    repo_root: Path,
    witness_key: Optional[bytes] = None,
    issued_at_utc: Optional[str] = None,
    notes: Optional[str] = None,
) -> Dict[str, Any]:
    """يبني شهادة إثبات لبصمات النواة المجمّدة من واقع المستودع الحي دون تعديل أي ملف."""
    root = repo_root.resolve()
    scopes: Dict[str, Any] = {}
    all_matched = True

    for scope_key, meta in CERTIFIED_BASELINE.items():
        rel_file = str(meta["file"])
        expected_sha256 = str(meta["sha256"]).lower()
        expected_commit = _resolve_expected_commit(rel_file, meta)
        actual_sha256 = _compute_file_sha256(root / rel_file)
        matched = actual_sha256 is not None and actual_sha256.lower() == expected_sha256
        if not matched:
            all_matched = False

        scopes[scope_key] = {
            "file": rel_file,
            "expected_commit": expected_commit,
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha256,
            "present_on_disk": actual_sha256 is not None,
            "matched": matched,
        }

    attestation_body: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "issued_at_utc": issued_at_utc or datetime.now(timezone.utc).isoformat(),
        "repo_root": str(root),
        "frozen_core_policy": "ZERO_TOUCH_FROZEN_BASELINE",
        "all_scopes_matched": all_matched,
        "scopes": scopes,
    }
    if notes:
        attestation_body["notes"] = notes

    body_sha256 = _sha256_bytes(_canonical_bytes(attestation_body))
    witness_mac = (
        hmac.new(witness_key, body_sha256.encode("ascii"), hashlib.sha256).hexdigest()
        if witness_key
        else None
    )

    return {
        "attestation": attestation_body,
        "seal": {
            "algorithm": "SHA-256+HMAC-SHA256",
            "attestation_sha256": body_sha256,
            "witness_signed": witness_mac is not None,
            "witness_mac_sha256": witness_mac,
        },
    }


def export_attestation(output_path: Path, doc: Dict[str, Any]) -> Path:
    """يحفظ شهادة الإثبات بصيغة JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return output_path


def verify_baseline_attestation(
    doc: Dict[str, Any],
    *,
    witness_key: Optional[bytes] = None,
    require_witness_signature: bool = False,
    require_all_matched: bool = True,
    live_repo_root: Optional[Path] = None,
) -> AttestationVerificationResult:
    """يتحقق من سلامة شهادة الإثبات، ختمها، توقيع الشاهد، وتطابقها مع القرص الحي."""
    checks: Dict[str, bool] = {
        "schema_valid": False,
        "digest_valid": False,
        "witness_mac_valid": False,
        "baseline_matched": False,
        "live_repo_valid": True,
    }
    errors: List[str] = []

    if not isinstance(doc, dict):
        return AttestationVerificationResult(False, checks, ["DOC_NOT_DICT"])

    body = doc.get("attestation")
    seal = doc.get("seal")
    if not isinstance(body, dict) or not isinstance(seal, dict):
        return AttestationVerificationResult(False, checks, ["MISSING_ATTESTATION_OR_SEAL"])

    if body.get("schema_version") != SCHEMA_VERSION:
        errors.append("UNSUPPORTED_SCHEMA_VERSION")
        return AttestationVerificationResult(False, checks, errors)

    scopes = body.get("scopes")
    if not isinstance(scopes, dict) or set(scopes.keys()) != set(CERTIFIED_BASELINE.keys()):
        errors.append("INVALID_SCOPES_SET")
        return AttestationVerificationResult(False, checks, errors)

    checks["schema_valid"] = True

    expected_digest = _sha256_bytes(_canonical_bytes(body))
    actual_digest = str(seal.get("attestation_sha256") or "")
    if not actual_digest or not hmac.compare_digest(expected_digest, actual_digest):
        errors.append("ATTESTATION_DIGEST_MISMATCH")
    else:
        checks["digest_valid"] = True

    mac_hex = seal.get("witness_mac_sha256")
    has_mac = isinstance(mac_hex, str) and len(mac_hex) > 0
    if has_mac:
        if not witness_key:
            errors.append("MISSING_WITNESS_KEY_FOR_SIGNED_ATTESTATION")
        else:
            expected_mac = hmac.new(
                witness_key, expected_digest.encode("ascii"), hashlib.sha256
            ).hexdigest()
            if hmac.compare_digest(expected_mac, mac_hex):
                checks["witness_mac_valid"] = True
            else:
                errors.append("WITNESS_MAC_MISMATCH")
    else:
        if require_witness_signature:
            errors.append("WITNESS_SIGNATURE_REQUIRED")
        else:
            checks["witness_mac_valid"] = True

    all_matched_flag = bool(body.get("all_scopes_matched"))
    per_scope_ok = True
    for scope_key, meta in CERTIFIED_BASELINE.items():
        s_entry = scopes.get(scope_key)
        if not isinstance(s_entry, dict):
            per_scope_ok = False
            errors.append(f"MISSING_SCOPE_ENTRY:{scope_key}")
            continue
        expected_commit = _resolve_expected_commit(str(meta["file"]), meta)
        if (
            s_entry.get("file") != meta["file"]
            or str(s_entry.get("expected_sha256", "")).lower() != str(meta["sha256"]).lower()
            or str(s_entry.get("expected_commit", "")) != expected_commit
            or not bool(s_entry.get("matched"))
        ):
            per_scope_ok = False
            errors.append(f"SCOPE_BASELINE_MISMATCH:{scope_key}")

    if require_all_matched and (not all_matched_flag or not per_scope_ok):
        errors.append("FROZEN_BASELINE_NOT_FULLY_MATCHED")
    elif all_matched_flag and per_scope_ok:
        checks["baseline_matched"] = True
    elif not require_all_matched:
        checks["baseline_matched"] = True

    if live_repo_root is not None:
        checks["live_repo_valid"] = False
        live_root = live_repo_root.resolve()
        live_ok = True
        for scope_key, meta in CERTIFIED_BASELINE.items():
            live_hash = _compute_file_sha256(live_root / str(meta["file"]))
            if live_hash is None or live_hash.lower() != str(meta["sha256"]).lower():
                live_ok = False
                errors.append(f"LIVE_REPO_DRIFT:{scope_key}")
        if live_ok:
            checks["live_repo_valid"] = True

    valid = all(checks.values()) and len(errors) == 0
    return AttestationVerificationResult(valid, checks, errors)


def _load_key_from_env(env_var: str = "WITNESS_KEY_HEX") -> Optional[bytes]:
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return None
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid hex value in {env_var}") from exc


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Frozen Baseline Attestation Tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_issue = sub.add_parser("issue", help="Issue a signed baseline attestation JSON")
    p_issue.add_argument("--repo-root", type=Path, default=Path("."))
    p_issue.add_argument("--out", type=Path, default=DEFAULT_ATTESTATION_PATH)
    p_issue.add_argument("--notes", type=str, default=None)

    p_verify = sub.add_parser("verify", help="Verify an attestation JSON file")
    p_verify.add_argument("file", type=Path)
    p_verify.add_argument("--live-repo-root", type=Path, default=None)
    p_verify.add_argument("--require-signature", action="store_true")

    args = parser.parse_args(argv)
    witness_key = _load_key_from_env()

    if args.cmd == "issue":
        doc = build_baseline_attestation(
            repo_root=args.repo_root,
            witness_key=witness_key,
            notes=args.notes,
        )
        saved = export_attestation(args.out, doc)
        print(
            json.dumps(
                {
                    "saved_to": str(saved),
                    "attestation_sha256": doc["seal"]["attestation_sha256"],
                    "witness_signed": doc["seal"]["witness_signed"],
                    "all_scopes_matched": doc["attestation"]["all_scopes_matched"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if doc["attestation"]["all_scopes_matched"] else 2

    if args.cmd == "verify":
        loaded = json.loads(args.file.read_text(encoding="utf-8"))
        res = verify_baseline_attestation(
            loaded,
            witness_key=witness_key,
            require_witness_signature=args.require_signature,
            live_repo_root=args.live_repo_root,
        )
        print(
            json.dumps(
                {
                    "valid": res.valid,
                    "checks": res.checks,
                    "errors": res.errors,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if res.valid else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
