from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


PASSPORT_SCHEMA_VERSION = "hailab.forensic_passport.v1"

# بصمات الأساس المجمّد والمعتمد رسمياً (Phase 5 Scope A & Scope B)
CERTIFIED_BASELINE = {
    "scope_a": {
        "certified_commit": "191928d0e5354d8686c664a9aaa20e7ca2d323df",
        "file": "src/engine.py",
        "sha256": "c0f64348d21b5d13f7c3bd492f363ef4089f918f7f64e7e17742cc080ec77578",
    },
    "scope_b": {
        "certified_commit": "59a98bcf5c9c55454e750fe4d8a136235803717c",
        "file": "src/scope_b/engine.py",
        "sha256": "802a45c458ba3d65b0ed73b9615b8636d06437db971b69f4a9f3bd663ad48f69",
    },
}


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class PassportCheckReport:
    valid: bool
    schema_version: str
    checks: dict[str, bool]
    errors: list[str]
    passport_sha256: str


def inspect_frozen_baseline(repo_root: Path) -> dict[str, Any]:
    """يفحص بصمات ملفات src/ المجمّدة دون تعديلها."""
    status: dict[str, Any] = {}
    for scope_key, meta in CERTIFIED_BASELINE.items():
        target = repo_root / meta["file"]
        if not target.exists():
            status[scope_key] = {
                "certified_commit": meta["certified_commit"],
                "file": meta["file"],
                "expected_sha256": meta["sha256"],
                "actual_sha256": None,
                "matched": False,
                "status": "MISSING_FILE",
            }
            continue
        actual = _sha256_file(target)
        matched = hmac.compare_digest(actual, meta["sha256"])
        status[scope_key] = {
            "certified_commit": meta["certified_commit"],
            "file": meta["file"],
            "expected_sha256": meta["sha256"],
            "actual_sha256": actual,
            "matched": matched,
            "status": "FROZEN_VERIFIED" if matched else "HASH_DRIFT_DETECTED",
        }
    return status


def build_forensic_passport(
    *,
    repo_root: Path,
    ephemeral_payload: dict[str, Any],
    bundle_manifest: dict[str, Any] | None = None,
    verification_summary: dict[str, Any] | None = None,
    witness_key: bytes | None = None,
) -> dict[str, Any]:
    """يبني جواز تحقق جنائي محمول ومختوم تشفيرياً."""
    baseline_report = inspect_frozen_baseline(repo_root)

    body: dict[str, Any] = {
        "schema_version": PASSPORT_SCHEMA_VERSION,
        "issued_at_unix_ns": time.time_ns(),
        "certified_baseline": baseline_report,
        "ephemeral_evidence": ephemeral_payload,
        "bundle_manifest": bundle_manifest or {},
        "verification_summary": verification_summary or {},
    }

    passport_digest = _sha256_bytes(_canonical_bytes(body))
    witness_mac = (
        hmac.new(
            witness_key, passport_digest.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if witness_key
        else None
    )

    return {
        "passport": body,
        "seal": {
            "algorithm": "SHA-256" + ("+HMAC-SHA256" if witness_mac else ""),
            "passport_sha256": passport_digest,
            "witness_mac_sha256": witness_mac,
        },
    }


def _verify_refusal_records(
    records: list[dict[str, Any]],
) -> tuple[bool, list[str]]:
    """يتحقق من تسلسل الإيصالات (0-based أو 1-based) وقاعدة التصفير أولاً."""
    errors: list[str] = []
    if not isinstance(records, list) or not records:
        return False, ["EMPTY_OR_INVALID_RECORDS"]

    seqs = [rec["seq"] for rec in records if isinstance(rec, dict) and "seq" in rec]
    start_seq = 1 if (seqs and seqs[0] == 1) else 0

    seen_zeroize = False
    prev_hash: str | None = None

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f"INVALID_RECORD_TYPE_AT_{idx}")
            continue

        expected_seq = start_seq + idx
        if "seq" in rec and rec["seq"] != expected_seq:
            errors.append(f"SEQ_MISMATCH_AT_{idx}:got_{rec['seq']}")

        rtype = rec.get("receipt_type") or rec.get("event_type") or rec.get("kind")
        zeroized_flag = bool(rec.get("zeroized", False))

        if rtype in {"ZEROIZATION_RECEIPT", "ZEROIZE", "ZEROIZED"}:
            seen_zeroize = True
        elif (
            rtype in {"REFUSAL_RECEIPT", "OPERATION_REFUSED"}
            and zeroized_flag
            and not seen_zeroize
        ):
            errors.append(f"REFUSAL_BEFORE_ZEROIZATION_AT_{idx}")

        rec_prev = rec.get("prev_receipt_hash") or rec.get("prev_hash")
        rec_hash = rec.get("receipt_hash") or rec.get("hash")

        if prev_hash is not None:
            if not rec_prev:
                errors.append(f"MISSING_PREV_HASH_AT_{idx}")
            elif not hmac.compare_digest(str(rec_prev), prev_hash):
                errors.append(f"BROKEN_HASH_CHAIN_AT_{idx}")

        if rec_hash is not None:
            prev_hash = str(rec_hash)

    return len(errors) == 0, errors


def verify_forensic_passport(
    passport_doc: dict[str, Any],
    *,
    witness_key: bytes | None = None,
    require_frozen_baseline: bool = True,
    live_repo_root: Path | None = None,
) -> PassportCheckReport:
    """يدقق الجواز الجنائي بشكل مستقل، مع إمكانية إعادة فحص ملفات المستودع الحية."""
    errors: list[str] = []
    checks = {
        "schema_valid": False,
        "seal_digest_valid": False,
        "witness_mac_valid": True,
        "frozen_baseline_valid": False,
        "refusal_chain_valid": False,
    }

    body = passport_doc.get("passport")
    seal = passport_doc.get("seal")
    if not isinstance(body, dict) or not isinstance(seal, dict):
        return PassportCheckReport(
            valid=False,
            schema_version="UNKNOWN",
            checks=checks,
            errors=["MALFORMED_PASSPORT_STRUCTURE"],
            passport_sha256="",
        )

    schema_ver = str(body.get("schema_version", ""))
    if schema_ver == PASSPORT_SCHEMA_VERSION:
        checks["schema_valid"] = True
    else:
        errors.append(f"UNSUPPORTED_SCHEMA:{schema_ver}")

    computed_digest = _sha256_bytes(_canonical_bytes(body))
    claimed_digest = str(seal.get("passport_sha256", ""))
    if hmac.compare_digest(computed_digest, claimed_digest):
        checks["seal_digest_valid"] = True
    else:
        errors.append("PASSPORT_SEAL_DIGEST_MISMATCH")

    claimed_mac = seal.get("witness_mac_sha256")
    if claimed_mac and witness_key is None:
        checks["witness_mac_valid"] = False
        errors.append("WITNESS_KEY_REQUIRED_FOR_SIGNED_PASSPORT")
    elif witness_key is not None:
        if not claimed_mac:
            checks["witness_mac_valid"] = False
            errors.append("MISSING_WITNESS_MAC")
        else:
            expected_mac = hmac.new(
                witness_key, computed_digest.encode("ascii"), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected_mac, str(claimed_mac)):
                checks["witness_mac_valid"] = False
                errors.append("WITNESS_MAC_MISMATCH")

    baseline = body.get("certified_baseline", {})
    scope_a_ok = bool(baseline.get("scope_a", {}).get("matched"))
    scope_b_ok = bool(baseline.get("scope_b", {}).get("matched"))
    baseline_ok = scope_a_ok and scope_b_ok

    if live_repo_root is not None:
        live_status = inspect_frozen_baseline(live_repo_root)
        live_a_ok = bool(live_status.get("scope_a", {}).get("matched"))
        live_b_ok = bool(live_status.get("scope_b", {}).get("matched"))
        if not (live_a_ok and live_b_ok):
            baseline_ok = False
            errors.append("LIVE_REPO_BASELINE_DRIFT_OR_MISSING")

    checks["frozen_baseline_valid"] = baseline_ok
    if require_frozen_baseline and not checks["frozen_baseline_valid"]:
        errors.append("FROZEN_BASELINE_UNVERIFIED_OR_DRIFTED")

    ev = body.get("ephemeral_evidence", {})
    records = ev.get("records", [])
    chain_ok, chain_errors = _verify_refusal_records(records)
    checks["refusal_chain_valid"] = chain_ok
    errors.extend(chain_errors)

    return PassportCheckReport(
        valid=len(errors) == 0,
        schema_version=schema_ver,
        checks=checks,
        errors=errors,
        passport_sha256=computed_digest,
    )


def export_passport(path: Path, passport_doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(passport_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _load_optional_json(path_str: str | None) -> dict[str, Any]:
    if not path_str:
        return {}
    p = Path(path_str)
    if not p.exists():
        raise FileNotFoundError(f"JSON file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in: {p}")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HAI Lab Portable Forensic Passport Tool"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser(
        "create", help="Build and export a forensic passport JSON file"
    )
    p_create.add_argument("--repo-root", type=Path, default=Path("."))
    p_create.add_argument(
        "--output", type=Path, default=Path("reports/forensic_passport.json")
    )
    p_create.add_argument(
        "--evidence-json",
        default=None,
        help="Optional JSON file for ephemeral_evidence",
    )
    p_create.add_argument(
        "--manifest-json",
        default=None,
        help="Optional JSON file for bundle_manifest",
    )
    p_create.add_argument(
        "--summary-json",
        default=None,
        help="Optional JSON file for verification_summary",
    )
    p_create.add_argument(
        "--witness-key-hex",
        default=None,
        help="Optional hex-encoded HMAC witness key",
    )

    p_verify = sub.add_parser(
        "verify", help="Verify an exported forensic passport JSON file"
    )
    p_verify.add_argument("passport_file", type=Path)
    p_verify.add_argument(
        "--witness-key-hex",
        default=None,
        help="Optional hex-encoded HMAC witness key",
    )
    p_verify.add_argument("--allow-unverified-baseline", action="store_true")
    p_verify.add_argument("--live-repo-root", type=Path, default=None)

    args = parser.parse_args(argv)
    try:
        wkey = (
            bytes.fromhex(args.witness_key_hex) if args.witness_key_hex else None
        )

        if args.cmd == "create":
            evidence = _load_optional_json(args.evidence_json)
            if not evidence:
                h0 = _sha256_bytes(b"zeroize_0")
                h1 = _sha256_bytes(b"refusal_1")
                evidence = {
                    "records": [
                        {
                            "seq": 0,
                            "receipt_type": "ZEROIZATION_RECEIPT",
                            "zeroized": True,
                            "prev_receipt_hash": None,
                            "receipt_hash": h0,
                        },
                        {
                            "seq": 1,
                            "receipt_type": "REFUSAL_RECEIPT",
                            "zeroized": True,
                            "prev_receipt_hash": h0,
                            "receipt_hash": h1,
                        },
                    ]
                }

            doc = build_forensic_passport(
                repo_root=args.repo_root.resolve(),
                ephemeral_payload=evidence,
                bundle_manifest=_load_optional_json(args.manifest_json),
                verification_summary=_load_optional_json(args.summary_json),
                witness_key=wkey,
            )
            export_passport(args.output, doc)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "output": str(args.output),
                        "passport_sha256": doc["seal"]["passport_sha256"],
                        "signed": bool(doc["seal"]["witness_mac_sha256"]),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if args.cmd == "verify":
            doc = json.loads(args.passport_file.read_text(encoding="utf-8"))
            report = verify_forensic_passport(
                doc,
                witness_key=wkey,
                require_frozen_baseline=not args.allow_unverified_baseline,
                live_repo_root=(
                    args.live_repo_root.resolve()
                    if args.live_repo_root
                    else None
                ),
            )
            print(json.dumps(asdict(report), indent=2, ensure_ascii=False))
            return 0 if report.valid else 2
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
