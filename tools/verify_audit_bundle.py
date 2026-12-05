#!/usr/bin/env python3
"""
Verify integrity of a HAI Lab Forensic Audit Bundle (.tar.gz)
against its internal bundle_manifest.json (file presence, size, and SHA-256).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
import tempfile
from pathlib import Path


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_bundle(bundle_path: Path) -> dict:
    errors: list[str] = []

    if not bundle_path.exists() or not bundle_path.is_file():
        return {"valid": False, "errors": [f"BUNDLE_NOT_FOUND:{bundle_path}"]}

    with tempfile.TemporaryDirectory(prefix="hailab_verify_bundle_") as tmpdir:
        tmp_path = Path(tmpdir)

        try:
            with tarfile.open(bundle_path, "r:gz") as tar:
                for member in tar.getmembers():
                    member_path = (tmp_path / member.name).resolve()
                    if tmp_path.resolve() not in member_path.parents and member_path != tmp_path.resolve():
                        return {
                            "valid": False,
                            "errors": [f"UNSAFE_ARCHIVE_PATH:{member.name}"],
                        }
                tar.extractall(path=tmp_path)
        except Exception as exc:
            return {"valid": False, "errors": [f"ARCHIVE_EXTRACT_FAILED:{exc}"]}

        manifest_path = tmp_path / "bundle_manifest.json"
        if not manifest_path.exists() or not manifest_path.is_file():
            return {"valid": False, "errors": ["MISSING_BUNDLE_MANIFEST"]}

        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"valid": False, "errors": [f"INVALID_MANIFEST_JSON:{exc}"]}

        if not isinstance(manifest, dict):
            return {"valid": False, "errors": ["MANIFEST_NOT_OBJECT"]}

        files = manifest.get("files")
        if not isinstance(files, list) or not files:
            return {"valid": False, "errors": ["MANIFEST_FILES_MISSING_OR_EMPTY"]}

        checked_files: list[str] = []
        for entry in files:
            if not isinstance(entry, dict):
                errors.append("INVALID_MANIFEST_ENTRY")
                continue
            name = entry.get("name")
            expected_sha = entry.get("sha256")
            expected_size = entry.get("size_bytes")

            if not isinstance(name, str) or not name:
                errors.append("MISSING_ENTRY_NAME")
                continue

            target = tmp_path / name
            if not target.exists() or not target.is_file():
                errors.append(f"MISSING_BUNDLED_FILE:{name}")
                continue

            actual_size = target.stat().st_size
            actual_sha = _sha256_file(target)

            if isinstance(expected_size, int) and actual_size != expected_size:
                errors.append(f"SIZE_MISMATCH:{name}:expected={expected_size}:actual={actual_size}")

            if isinstance(expected_sha, str) and actual_sha != expected_sha:
                errors.append(f"SHA256_MISMATCH:{name}")

            checked_files.append(name)

        return {
            "valid": len(errors) == 0,
            "bundle_format": manifest.get("bundle_format"),
            "verifier_valid": manifest.get("verifier_valid"),
            "checked_files": checked_files,
            "errors": errors,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a HAI Lab Forensic Audit Bundle (.tar.gz)"
    )
    parser.add_argument("bundle_tar_gz", type=Path, help="Path to .tar.gz audit bundle")
    args = parser.parse_args(argv)

    result = verify_bundle(args.bundle_tar_gz)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("valid") else 2


if __name__ == "__main__":
    sys.exit(main())
