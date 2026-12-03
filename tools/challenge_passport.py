import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from passport_verifier import (
    EXPECTED_SCHEMA,
    canonical_hash,
    check_passport,
    sign_mac,
)

DEFAULT_KEY = b"hailab-witness-key-v1-secure"
DEFAULT_BASELINE = "baseline-locked-2026"


def build_sample_passport(
    witness_key: bytes = DEFAULT_KEY,
    baseline: str = DEFAULT_BASELINE,
    seq: int = 1,
    state: str = "verified",
) -> dict[str, Any]:
    payload = {
        "schema": EXPECTED_SCHEMA,
        "seq": seq,
        "frozen_baseline": baseline,
        "state": state,
    }
    digest = canonical_hash(payload)
    return {
        "payload": payload,
        "sha256": digest,
        "witness_mac": sign_mac(digest, witness_key),
    }


def run_builtin_challenge(witness_key: bytes, baseline: str) -> int:
    valid = build_sample_passport(witness_key=witness_key, baseline=baseline, seq=1)

    print(
        json.dumps(
            {
                "schema_version": EXPECTED_SCHEMA,
                "valid": True,
                "sha256": valid["sha256"],
            },
            indent=2,
        )
    )

    tampered_payload = json.loads(json.dumps(valid))
    tampered_payload["payload"]["state"] = "tampered-by-challenger"

    tampered_digest = json.loads(json.dumps(valid))
    tampered_digest["sha256"] = hashlib.sha256(b"forged-digest").hexdigest()

    scenarios = [
        ("01_CLEAN_BASELINE", valid, witness_key, 1, baseline),
        ("02_TAMPERED_PAYLOAD", tampered_payload, witness_key, 1, baseline),
        ("03_FORGED_DIGEST", tampered_digest, witness_key, 1, baseline),
        ("04_WRONG_WITNESS_KEY", valid, b"wrong-witness-key-value-000", 1, baseline),
        ("05_SEQUENCE_DRIFT", valid, witness_key, 2, baseline),
        ("06_BASELINE_DRIFT", valid, witness_key, 1, "baseline-drifted-999"),
    ]

    any_unexpected_pass = False
    for label, record, key, exp_seq, exp_base in scenarios:
        status, reason = check_passport(
            record,
            key,
            expected_seq=exp_seq,
            expected_baseline=exp_base,
        )
        print(f"[{label}] -> {status} ({reason})")
        if label != "01_CLEAN_BASELINE" and status == "ACCEPTED":
            any_unexpected_pass = True

    return 1 if any_unexpected_pass else 0


def verify_external_file(
    file_path: Path,
    witness_key: bytes,
    seq: int | None,
    baseline: str | None,
) -> int:
    if not file_path.exists():
        print(f"[ERROR] File not found: {file_path}", file=sys.stderr)
        return 2

    try:
        record = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[REJECTED] invalid_json ({exc})")
        return 1

    status, reason = check_passport(
        record,
        witness_key,
        expected_seq=seq,
        expected_baseline=baseline,
    )
    sha_preview = record.get("sha256", "") if isinstance(record, dict) else ""

    print(
        json.dumps(
            {
                "schema_version": EXPECTED_SCHEMA,
                "valid": status == "ACCEPTED",
                "sha256": sha_preview,
                "status": status,
                "reason": reason,
            },
            indent=2,
        )
    )
    return 0 if status == "ACCEPTED" else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Forensic Passport tamper & verification challenge."
    )
    parser.add_argument(
        "--export-sample",
        type=Path,
        help="Write a valid signed sample passport JSON to this path.",
    )
    parser.add_argument(
        "--verify-file",
        type=Path,
        help="Verify a passport JSON file (try altering a byte and re-running).",
    )
    parser.add_argument(
        "--key",
        type=str,
        default=DEFAULT_KEY.decode("utf-8"),
        help="Witness key string.",
    )
    parser.add_argument(
        "--seq",
        type=int,
        default=1,
        help="Expected sequence number.",
    )
    parser.add_argument(
        "--baseline",
        type=str,
        default=DEFAULT_BASELINE,
        help="Expected frozen baseline identifier.",
    )
    parser.add_argument(
        "--state",
        type=str,
        default="verified",
        help="State label used when exporting a sample passport.",
    )
    args = parser.parse_args()

    key_bytes = args.key.encode("utf-8")

    if args.export_sample:
        sample = build_sample_passport(
            witness_key=key_bytes,
            baseline=args.baseline,
            seq=args.seq,
            state=args.state,
        )
        args.export_sample.write_text(json.dumps(sample, indent=2), encoding="utf-8")
        print(f"[EXPORTED] {args.export_sample}")
        return 0

    if args.verify_file:
        return verify_external_file(
            file_path=args.verify_file,
            witness_key=key_bytes,
            seq=args.seq,
            baseline=args.baseline,
        )

    return run_builtin_challenge(witness_key=key_bytes, baseline=args.baseline)


if __name__ == "__main__":
    raise SystemExit(main())

