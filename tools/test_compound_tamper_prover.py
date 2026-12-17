import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WITNESS_HEX = (
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)


def _run_cli(args: list[str], cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    existing_py_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{REPO_ROOT}{os.pathsep}{existing_py_path}"
        if existing_py_path
        else str(REPO_ROOT)
    )
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )


class TestCompoundTamperProver(unittest.TestCase):
    def _generate_signed_bundle(self, tmp_path: Path) -> tuple[Path, Path]:
        ledger_path = tmp_path / "ledger.jsonl"
        passport_path = tmp_path / "passport.json"
        priv_key = tmp_path / "bundle_priv.pem"
        pub_key = tmp_path / "bundle_pub.pem"
        bundle_path = tmp_path / "bundle.tar.gz"

        gen_priv = subprocess.run(
            ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(priv_key)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(gen_priv.returncode, 0, gen_priv.stderr)

        gen_pub = subprocess.run(
            ["openssl", "pkey", "-in", str(priv_key), "-pubout", "-out", str(pub_key)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(gen_pub.returncode, 0, gen_pub.stderr)

        agent_res = _run_cli(
            [
                "tools/live_guarded_agent.py",
                "--repo-root",
                str(REPO_ROOT),
                "--mock-llm",
                "--ledger",
                str(ledger_path),
                "--passport-out",
                str(passport_path),
            ]
        )
        self.assertEqual(agent_res.returncode, 0, agent_res.stderr)

        export_res = _run_cli(
            [
                "tools/export_audit_bundle.py",
                "--passport",
                str(passport_path),
                "--ledger",
                str(ledger_path),
                "--repo-root",
                str(REPO_ROOT),
                "--witness-key-hex",
                DEFAULT_WITNESS_HEX,
                "--signing-key-pem",
                str(priv_key),
                "--out",
                str(bundle_path),
            ]
        )
        self.assertEqual(export_res.returncode, 0, export_res.stderr)

        valid_verify = _run_cli(
            [
                "tools/verify_audit_bundle.py",
                str(bundle_path),
                "--public-key-pem",
                str(pub_key),
            ]
        )
        self.assertEqual(valid_verify.returncode, 0, valid_verify.stderr)
        return bundle_path, pub_key

    def test_single_byte_tamper_in_signed_bundle_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle_path, pub_key = self._generate_signed_bundle(tmp_path)
            tampered_bundle = tmp_path / "bundle_tampered.tar.gz"

            extract_dir = tmp_path / "unpacked"
            extract_dir.mkdir()
            with tarfile.open(bundle_path, "r:gz") as tf:
                tf.extractall(extract_dir, filter="data")

            candidates = [
                p for p in sorted(extract_dir.rglob("*")) if p.is_file() and p.stat().st_size > 0
            ]
            self.assertTrue(candidates, "Expected at least one non-empty file inside exported bundle")

            preferred = [
                p for p in candidates if p.name in {"passport.json", "ledger.jsonl", "manifest.json"}
            ]
            target = preferred[0] if preferred else candidates[0]

            data = bytearray(target.read_bytes())
            data[-1] ^= 0xFF
            target.write_bytes(bytes(data))

            with tarfile.open(tampered_bundle, "w:gz") as tf:
                for item in sorted(extract_dir.rglob("*")):
                    if item.is_file():
                        tf.add(item, arcname=str(item.relative_to(extract_dir)))

            verify_res = _run_cli(
                [
                    "tools/verify_audit_bundle.py",
                    str(tampered_bundle),
                    "--public-key-pem",
                    str(pub_key),
                ]
            )
            self.assertNotEqual(
                verify_res.returncode,
                0,
                "Tampered audit bundle must fail verification (fail-closed)",
            )

    def test_corrupted_jsonl_line_surfaces_integrity_failure_in_kri(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "corrupted.jsonl"
            ledger_path.write_text(
                '{"event":"init"}\n{CORRUPTED_JSON_LINE\n',
                encoding="utf-8",
            )

            res = _run_cli(
                [
                    "tools/grc_kri_report.py",
                    "--ledger",
                    str(ledger_path),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            raw_counts = payload.get("raw_counts", {})
            integrity_failures = raw_counts.get(
                "integrity_failures",
                raw_counts.get("evidence_integrity_failures", 0),
            )
            self.assertGreaterEqual(
                integrity_failures,
                1,
                f"Corrupted JSONL line must increment integrity failures: {raw_counts}",
            )


if __name__ == "__main__":
    unittest.main()
