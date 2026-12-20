#!/usr/bin/env python3
"""
Lightweight CI evidence-pack wrapper over court_logs/negative_proof.log,
optional exported Forensic Audit Bundle (.tar.gz), and adversarial fault report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_artifacts_dir(artifacts_dir: Path) -> None:
    if artifacts_dir.exists():
        for entry in artifacts_dir.iterdir():
            if entry.is_file() or entry.is_symlink():
                entry.unlink()
    artifacts_dir.mkdir(parents=True, exist_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build CI evidence pack from log and audit bundle")
    parser.add_argument("log_pos", nargs="?", type=Path, default=None, help="Positional log path (CI compat)")
    parser.add_argument("out_pos", nargs="?", type=Path, default=None, help="Positional out-dir (CI compat)")
    parser.add_argument("--log", type=Path, default=Path("court_logs/negative_proof.log"))
    parser.add_argument("--bundle", type=Path, default=None, help="Optional .tar.gz from export_audit_bundle.py")
    parser.add_argument("--fault-report", type=Path, default=None, help="Optional fault_injection_v3.json")
    parser.add_argument("--out-dir", type=Path, default=Path("court_logs/evidence_pack"))
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any control fails or PUB_FP is invalid",
    )
    args = parser.parse_args(argv)

    log_path = args.log_pos if args.log_pos is not None else args.log
    out_dir = args.out_pos if args.out_pos is not None else args.out_dir

    if not log_path.exists():
        print(f"ERROR: missing log file: {log_path}", file=sys.stderr)
        return 1

    artifacts_dir = out_dir / "artifacts"
    clean_artifacts_dir(artifacts_dir)

    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    (artifacts_dir / "negative_proof.log").write_bytes(log_path.read_bytes())

    bundle_sha256 = None
    if args.bundle is not None:
        if not args.bundle.exists():
            print(f"ERROR: bundle not found: {args.bundle}", file=sys.stderr)
            return 1
        staged_bundle = artifacts_dir / args.bundle.name
        staged_bundle.write_bytes(args.bundle.read_bytes())
        bundle_sha256 = sha256_file(staged_bundle)

    fault_candidates = [
        args.fault_report,
        Path("artifacts/fault-court/fault_injection_v3.json"),
        Path("reports/fault_injection_v3.json"),
        Path("evidence/run-v3/fault_injection_v3.json"),
    ]
    fault_report_sha256 = None
    for cand in fault_candidates:
        if cand is not None and cand.is_file():
            staged_fault = artifacts_dir / "fault_injection_v3.json"
            staged_fault.write_bytes(cand.read_bytes())
            fault_report_sha256 = sha256_file(staged_fault)
            break

    copied_extras: list[str] = []
    for extra in (
        Path("court_logs/unit_guarded_refusal.txt"),
        Path("court_logs/unit_grc_kri.txt"),
        Path("reports/benchmark_summary.txt"),
        Path("reports/standalone_verify_full.json"),
    ):
        if extra.is_file():
            (artifacts_dir / extra.name).write_bytes(extra.read_bytes())
            copied_extras.append(extra.name)

    isr_matches = re.findall(r"\bISR=([A-Z_]+)\b", log_text)
    pub_matches = re.findall(r"\bPUB_FP=([0-9a-f]{16})\b", log_text)
    src_verdict_matches = re.findall(r"\bVERDICT_HASH=([0-9a-f]{64})\b", log_text)

    isr = isr_matches[-1] if isr_matches else "MISSING"
    pub_fp = pub_matches[-1] if pub_matches else "MISSING"
    pub_fp_valid = pub_fp != "MISSING"
    source_verdict_hash = src_verdict_matches[-1] if src_verdict_matches else None

    sum_lines = []
    for item in sorted(artifacts_dir.iterdir()):
        if item.is_file():
            sum_lines.append(f"{sha256_file(item)}  artifacts/{item.name}\n")

    sums_path = out_dir / "SHA256SUMS.txt"
    sums_bytes = "".join(sum_lines).encode("utf-8")
    sums_path.write_bytes(sums_bytes)

    e2e_passed = (
        "ALL E2E FAIL-CLOSED CHECKS PASSED" in log_text
        and isr == "CONSISTENT"
        and pub_fp_valid
        and source_verdict_hash is not None
    )

    manifest = {
        "schema_version": "evidence_pack.v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "repository": os.getenv("GITHUB_REPOSITORY", "local"),
        "commit_sha": os.getenv("GITHUB_SHA", "local"),
        "run_id": os.getenv("GITHUB_RUN_ID", "local"),
        "isr": isr,
        "pub_fp": pub_fp,
        "pub_fp_valid": pub_fp_valid,
        "source_verdict_hash": source_verdict_hash,
        "audit_bundle_sha256": bundle_sha256,
        "fault_report_sha256": fault_report_sha256,
        "included_extras": copied_extras,
        "artifacts_count": len(sum_lines),
        "sha256sums_sha256": hashlib.sha256(sums_bytes).hexdigest(),
        "controls": [
            {
                "id": "FAIL_CLOSED_E2E",
                "framework": "Internal/GRC",
                "status": "PASS" if e2e_passed else "FAIL",
            },
            {
                "id": "LEDGER_INTEGRITY_ISR",
                "framework": "ISO-27001/Forensic",
                "status": "PASS" if isr == "CONSISTENT" else "FAIL",
            },
            {
                "id": "SIGNER_PUB_FP_FORMAT",
                "framework": "Cryptographic-Identity",
                "status": "PASS" if pub_fp_valid else "FAIL",
            },
        ],
    }

    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "manifest.json").write_bytes(manifest_bytes)

    verdict_hash = hashlib.sha256(manifest_bytes + b"\n" + sums_bytes).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", verdict_hash):
        print("ERROR: invalid VERDICT_HASH generated", file=sys.stderr)
        return 1

    (out_dir / "VERDICT_HASH.txt").write_text(verdict_hash + "\n", encoding="utf-8")
    print(f"EVIDENCE_PACK_VERDICT_HASH={verdict_hash}")
    print(f"EVIDENCE_PACK_ISR={isr}")
    print(f"EVIDENCE_PACK_PUB_FP={pub_fp}")
    if source_verdict_hash:
        print(f"SOURCE_VERDICT_HASH={source_verdict_hash}")

    if args.strict and not e2e_passed:
        print("ERROR: evidence pack controls did not all PASS in --strict mode", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
