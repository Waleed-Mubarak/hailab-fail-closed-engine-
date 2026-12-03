from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any

from tools.forensic_passport import (
    PASSPORT_SCHEMA_VERSION,
    build_forensic_passport,
    export_passport,
    verify_forensic_passport,
)

DEFAULT_KEY = b"hailab-witness-key-v1-secure"


def _sample_evidence(state: str = "verified") -> dict[str, Any]:
    return {
        "records": [
            {
                "seq": 0,
                "receipt_type": "ZEROIZATION_RECEIPT",
                "zeroized": True,
                "prev_receipt_hash": None,
                "receipt_hash": "h0_zeroize",
            },
            {
                "seq": 1,
                "receipt_type": "REFUSAL_RECEIPT",
                "zeroized": True,
                "prev_receipt_hash": "h0_zeroize",
                "receipt_hash": f"h1_{state}",
            },
        ]
    }


def run_builtin_challenge(repo_root: Path, witness_key: bytes) -> int:
    clean_doc = build_forensic_passport(
        repo_root=repo_root,
        ephemeral_payload=_sample_evidence("verified"),
        witness_key=witness_key,
    )

    print(
        json.dumps(
            {
                "schema_version": PASSPORT_SCHEMA_VERSION,
                "valid": True,
                "passport_sha256": clean_doc["seal"]["passport_sha256"],
            },
            indent=2,
            ensure_ascii=False,
        )
    )

    tampered_payload = copy.deepcopy(clean_doc)
    tampered_payload["passport"]["ephemeral_evidence"]["records"][1]["zeroized"] = False

    tampered_seal = copy.deepcopy(clean_doc)
    tampered_seal["seal"]["passport_sha256"] = "f" * 64

    broken_chain_doc = build_forensic_passport(
        repo_root=repo_root,
        ephemeral_payload={
            "records": [
                {
                    "seq": 0,
                    "receipt_type": "ZEROIZATION_RECEIPT",
                    "zeroized": True,
                    "prev_receipt_hash": None,
                    "receipt_hash": "h0_chain",
                },
                {
                    "seq": 1,
                    "receipt_type": "REFUSAL_RECEIPT",
                    "zeroized": True,
                    "prev_receipt_hash": "wrong_prev_hash",
                    "receipt_hash": "h1_chain",
                },
            ]
        },
        witness_key=witness_key,
    )

    scenarios = [
        ("01_CLEAN_PASSPORT", clean_doc, witness_key, False),
        ("02_TAMPERED_PAYLOAD", tampered_payload, witness_key, False),
        ("03_FORGED_SEAL_DIGEST", tampered_seal, witness_key, False),
        ("04_WRONG_WITNESS_KEY", clean_doc, b"wrong-witness-key-value-000", False),
        ("05_BROKEN_HASH_CHAIN", broken_chain_doc, witness_key, False),
        ("06_STRICT_FROZEN_BASELINE", clean_doc, witness_key, True),
    ]

    unexpected_pass = False
    for idx, (label, doc, key, require_baseline) in enumerate(scenarios):
        rep = verify_forensic_passport(
            doc,
            witness_key=key,
            require_frozen_baseline=require_baseline,
        )
        print(f"[{label}] -> valid={rep.valid} errors={rep.errors}")
        if idx > 0 and rep.valid:
            unexpected_pass = True

    return 1 if unexpected_pass else 0


def verify_external_file(
    file_path: Path,
    witness_key: bytes,
    require_frozen_baseline: bool,
    live_repo_root: Path | None,
) -> int:
    if not file_path.exists():
        print(f"[ERROR] File not found: {file_path}", file=sys.stderr)
        return 2

    try:
        doc = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[REJECTED] invalid_json ({exc})")
        return 1

    if not isinstance(doc, dict):
        print("[REJECTED] invalid_json_root")
        return 1

    rep = verify_forensic_passport(
        doc,
        witness_key=witness_key,
        require_frozen_baseline=require_frozen_baseline,
        live_repo_root=live_repo_root,
    )
    print(
        json.dumps(
            {
                "schema_version": rep.schema_version,
                "valid": rep.valid,
                "passport_sha256": rep.passport_sha256,
                "checks": rep.checks,
                "errors": rep.errors,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if rep.valid else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Forensic Passport tamper & verification challenge."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root path.",
    )
    parser.add_argument(
        "--live-repo-root",
        type=Path,
        default=None,
        help="Optional live repository root to verify frozen baseline files.",
    )
    parser.add_argument(
        "--export-sample",
        type=Path,
        default=None,
        help="Export a signed sample passport JSON to this path.",
    )
    parser.add_argument(
        "--verify-file",
        type=Path,
        default=None,
        help="Verify a passport JSON file.",
    )
    parser.add_argument(
        "--key",
        type=str,
        default=DEFAULT_KEY.decode("utf-8"),
        help="Witness key string.",
    )
    parser.add_argument(
        "--state",
        type=str,
        default="verified",
        help="State label for exported sample evidence.",
    )
    parser.add_argument(
        "--strict-baseline",
        action="store_true",
        help="Require certified baseline hashes to match.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    key_bytes = args.key.encode("utf-8")

    if args.export_sample:
        sample = build_forensic_passport(
            repo_root=repo_root,
            ephemeral_payload=_sample_evidence(args.state),
            witness_key=key_bytes,
        )
        export_passport(args.export_sample, sample)
        print(f"[EXPORTED] {args.export_sample}")
        return 0

    if args.verify_file:
        return verify_external_file(
            file_path=args.verify_file,
            witness_key=key_bytes,
            require_frozen_baseline=args.strict_baseline,
            live_repo_root=args.live_repo_root.resolve() if args.live_repo_root else None,
        )

    return run_builtin_challenge(repo_root=repo_root, witness_key=key_bytes)


if __name__ == "__main__":
    raise SystemExit(main())
