#!/usr/bin/env python3
"""
Verify integrity of a HAI Lab Forensic Audit Bundle (.tar.gz)
against its internal bundle_manifest.json (file presence, size, and SHA-256),
and optionally verify an Ed25519 signature over bundle_manifest.json using a public key.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import tarfile
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_ed25519_signature(
    manifest_bytes: bytes,
    sig_path: Path,
    public_key_path: Path,
    errors: list[str],
) -> bool:
    if not sig_path.exists() or not sig_path.is_file():
        errors.append("MISSING_BUNDLE_SIGNATURE")
        return False

    try:
        sig_doc = json.loads(sig_path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"INVALID_SIGNATURE_JSON:{exc}")
        return False

    if not isinstance(sig_doc, dict):
        errors.append("SIGNATURE_NOT_OBJECT")
        return False

    if sig_doc.get("algorithm") != "Ed25519":
        errors.append(f"UNSUPPORTED_SIGNATURE_ALGORITHM:{sig_doc.get('algorithm')}")
        return False

    expected_manifest_sha = sig_doc.get("manifest_sha256")
    actual_manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    if expected_manifest_sha != actual_manifest_sha:
        errors.append("MANIFEST_SHA256_SIGNATURE_MISMATCH")
        return False

    sig_b64 = sig_doc.get("signature_b64")
    if not isinstance(sig_b64, str) or not sig_b64:
        errors.append("MISSING_SIGNATURE_B64")
        return False

    try:
        signature_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except Exception as exc:
        errors.append(f"INVALID_SIGNATURE_B64:{exc}")
        return False

    try:
        pub_key = serialization.load_pem_public_key(public_key_path.read_bytes())
    except Exception as exc:
        errors.append(f"INVALID_PUBLIC_KEY_PEM:{exc}")
        return False

    if not isinstance(pub_key, Ed25519PublicKey):
        errors.append("PUBLIC_KEY_NOT_ED25519")
        return False

    try:
        pub_key.verify(signature_bytes, manifest_bytes)
        return True
    except InvalidSignature:
        errors.append("ED25519_SIGNATURE_INVALID")
        return False
    except Exception as exc:
        errors.append(f"ED25519_VERIFY_ERROR:{exc}")
        return False


def verify_bundle(bundle_path: Path, public_key_path: Path | None = None) -> dict:
    errors: list[str] = []

    if not bundle_path.exists() or not bundle_path.is_file():
        return {"valid": False, "errors": [f"BUNDLE_NOT_FOUND:{bundle_path}"]}

    if public_key_path is not None and (not public_key_path.exists() or not public_key_path.is_file()):
        return {"valid": False, "errors": [f"PUBLIC_KEY_NOT_FOUND:{public_key_path}"]}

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

        manifest_bytes = manifest_path.read_bytes()
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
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

        signature_verified: bool | None = None
        if public_key_path is not None:
            signature_verified = _verify_ed25519_signature(
                manifest_bytes=manifest_bytes,
                sig_path=tmp_path / "bundle_signature.json",
                public_key_path=public_key_path,
                errors=errors,
            )

        return {
            "valid": len(errors) == 0,
            "bundle_format": manifest.get("bundle_format"),
            "verifier_valid": manifest.get("verifier_valid"),
            "signature_verified": signature_verified,
            "checked_files": checked_files,
            "errors": errors,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a HAI Lab Forensic Audit Bundle (.tar.gz)"
    )
    parser.add_argument("bundle_tar_gz", type=Path, help="Path to .tar.gz audit bundle")
    parser.add_argument(
        "--public-key-pem",
        type=Path,
        default=None,
        help="Optional Ed25519 public key PEM to verify bundle_signature.json",
    )
    args = parser.parse_args(argv)

    result = verify_bundle(args.bundle_tar_gz, public_key_path=args.public_key_pem)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("valid") else 2


if __name__ == "__main__":
    sys.exit(main())
