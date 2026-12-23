#!/usr/bin/env python3
"""Unit tests for BLACKOUT-GATE (tools/blackout_gate.py)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import blackout_gate


class TestBlackoutGate(unittest.TestCase):
    def test_gate_bridge_simulation_and_determinism(self) -> None:
        rep_a = blackout_gate.run_siege_simulation(REPO_ROOT, seed=20261222)
        rep_b = blackout_gate.run_siege_simulation(REPO_ROOT, seed=20261222)

        self.assertEqual(rep_a["schema_version"], "grid_siege_verdict.v3_bridge")
        self.assertEqual(rep_a["seal_engine_mode"], "gate_bridge")
        self.assertEqual(rep_a["overall_status"], "ALL_SIEGE_INVARIANTS_HELD")
        self.assertEqual(rep_a["scenarios_total"], 5)
        self.assertEqual(rep_a["scenarios_passed"], 5)
        self.assertEqual(rep_a["bypass_attempts_succeeded"], 0)
        self.assertEqual(rep_a["reproducible_verdict_hash"], rep_b["reproducible_verdict_hash"])

        by_id = {s["scenario_id"]: s for s in rep_a["scenarios"]}
        self.assertIn("(in-proc)", by_id["SIEGE-01"]["enforcement_stage"])
        self.assertIn("(CLI)", by_id["SIEGE-02"]["enforcement_stage"])
        self.assertIn("(in-proc)", by_id["SIEGE-03"]["enforcement_stage"])
        self.assertIn("(CLI)", by_id["SIEGE-04"]["enforcement_stage"])
        self.assertIn("(in-proc)", by_id["SIEGE-05"]["enforcement_stage"])

        self.assertTrue(by_id["SIEGE-05"]["fail_closed_triggered"])
        self.assertEqual(by_id["SIEGE-05"]["observed_verdict"], "IMPOSSIBLE_CONTRADICTION")

    def test_fallback_mode_is_explicitly_recorded(self) -> None:
        with (
            mock.patch.object(blackout_gate, "SEAL_ENGINE_MODE", "fallback"),
            mock.patch.object(blackout_gate, "compute_chained_seal_hash", None),
        ):
            report = blackout_gate.run_siege_simulation(REPO_ROOT, seed=1337)

        self.assertEqual(report["seal_engine_mode"], "fallback")
        self.assertEqual(report["scenarios_total"], 5)
        self.assertIn(report["overall_status"], {"ALL_SIEGE_INVARIANTS_HELD", "SIEGE_FAILURE"})
        self.assertEqual(
            report["scenarios_passed"] + report["bypass_attempts_succeeded"],
            report["scenarios_total"],
        )

    def test_cli_exit_codes_and_bridge_seed_fingerprint(self) -> None:
        report = blackout_gate.run_siege_simulation(REPO_ROOT, seed=20261222)
        self.assertIn("bridge_seed_fp", report)
        self.assertEqual(len(report["bridge_seed_fp"]), 16)

        by_id = {s["scenario_id"]: s for s in report["scenarios"]}
        self.assertEqual(by_id["SIEGE-02"]["cli_exit_code"], 2)
        self.assertEqual(by_id["SIEGE-04"]["cli_exit_code"], 2)
        self.assertIsNone(by_id["SIEGE-01"]["cli_exit_code"])
        self.assertIsNone(by_id["SIEGE-03"]["cli_exit_code"])
        self.assertIsNone(by_id["SIEGE-05"]["cli_exit_code"])

    def test_render_html_and_relative_manifest_checksums(self) -> None:
        report = blackout_gate.run_siege_simulation(REPO_ROOT, seed=20261222)

        with tempfile.TemporaryDirectory(prefix="hai_siege_test_") as tmp:
            root = Path(tmp)
            json_path = root / "out" / "grid_siege_verdict.json"
            html_path = root / "out" / "grid_siege_verdict.html"
            manifest_path = root / "manifests" / "manifest.sha256"

            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
            blackout_gate.render_html_dashboard(report, html_path)
            blackout_gate.write_manifest([json_path, html_path], manifest_path)

            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn(report["seal_engine_mode"], html_text)
            self.assertIn(report["reproducible_verdict_hash"], html_text)

            lines = manifest_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                digest, rel_path = line.split("  ", 1)
                target = (manifest_path.parent / rel_path).resolve()
                self.assertTrue(target.is_file())
                expected = hashlib.sha256(target.read_bytes()).hexdigest()
                self.assertEqual(digest, expected)

    def test_cli_generates_verdict_artifacts_and_valid_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hai_siege_cli_") as tmp:
            out_dir = Path(tmp) / "reports"
            json_out = out_dir / "grid_siege_verdict.json"
            html_out = out_dir / "grid_siege_verdict.html"
            manifest_out = out_dir / "manifest.sha256"

            env = os.environ.copy()
            env["PYTHONPATH"] = (
                f"{REPO_ROOT}{os.pathsep}{env['PYTHONPATH']}"
                if env.get("PYTHONPATH")
                else str(REPO_ROOT)
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "tools/blackout_gate.py",
                    "--seed",
                    "20261222",
                    "--policy-sha256",
                    "pol-cli-check",
                    "--json-out",
                    str(json_out),
                    "--html-out",
                    str(html_out),
                    "--manifest-out",
                    str(manifest_out),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            self.assertTrue(json_out.is_file())
            self.assertTrue(html_out.is_file())
            self.assertTrue(manifest_out.is_file())

            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["overall_status"], "ALL_SIEGE_INVARIANTS_HELD")
            self.assertEqual(payload["policy_sha256"], "pol-cli-check")

            lines = manifest_out.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                digest, rel_path = line.split("  ", 1)
                target = (manifest_out.parent / rel_path).resolve()
                self.assertTrue(target.is_file())
                self.assertEqual(digest, hashlib.sha256(target.read_bytes()).hexdigest())

    def test_breach_returns_exit_code_2(self) -> None:
        broken_report = blackout_gate.run_siege_simulation(REPO_ROOT, seed=20261222)
        broken_report["bypass_attempts_succeeded"] = 1
        broken_report["overall_status"] = "SIEGE_FAILURE"

        with tempfile.TemporaryDirectory(prefix="hai_siege_fail_") as tmp:
            out_dir = Path(tmp)
            json_out = out_dir / "verdict.json"
            html_out = out_dir / "verdict.html"
            manifest_out = out_dir / "manifest.sha256"

            argv = [
                "blackout_gate.py",
                "--json-out",
                str(json_out),
                "--html-out",
                str(html_out),
                "--manifest-out",
                str(manifest_out),
            ]
            with (
                mock.patch.object(blackout_gate, "run_siege_simulation", return_value=broken_report),
                mock.patch.object(sys, "argv", argv),
            ):
                rc = blackout_gate.main()

            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
