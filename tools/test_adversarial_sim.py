from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tools.adversarial_sim import (
    MUTATION_VECTORS,
    run_multi_level_simulation,
    save_simulation_report,
)


class TestMultiLevelAdversarialSim(unittest.TestCase):
    def test_multi_level_simulation_rejects_all_mutations_without_writing_default_report(self) -> None:
        low_rounds = 1
        medium_rounds = 2
        high_rounds = 3
        expected_per_vector = low_rounds + medium_rounds + high_rounds
        expected_total = len(MUTATION_VECTORS) * expected_per_vector

        result = run_multi_level_simulation(
            target_profile="test_isolated_settlement_sim",
            low_rounds=low_rounds,
            medium_rounds=medium_rounds,
            high_rounds=high_rounds,
            high_workers=4,
            output_path=None,
        )

        self.assertEqual(result["schema_version"], "hailab.multilevel_adversarial_sim.v1")
        self.assertEqual(result["mode"], "LAB_SANDBOX_REAL_VERIFIER")
        self.assertEqual(result["target_profile"], "test_isolated_settlement_sim")
        self.assertNotIn("saved_to", result)

        summary = result["overall_summary"]
        self.assertEqual(summary["total_attempts"], expected_total)
        self.assertEqual(summary["blocked_fail_closed"], expected_total)
        self.assertTrue(summary["all_levels_fail_closed"])

        levels = {lvl["level"]: lvl for lvl in result["levels"]}
        self.assertEqual(set(levels.keys()), {"low", "medium", "high_burst"})

        self.assertEqual(levels["low"]["total_attempts"], len(MUTATION_VECTORS) * low_rounds)
        self.assertEqual(levels["medium"]["total_attempts"], len(MUTATION_VECTORS) * medium_rounds)
        self.assertEqual(levels["high_burst"]["total_attempts"], len(MUTATION_VECTORS) * high_rounds)

        for lvl in result["levels"]:
            self.assertEqual(lvl["blocked_fail_closed"], lvl["total_attempts"])
            self.assertTrue(lvl["all_rejected"])

            elapsed_ms = lvl.get("wall_elapsed_ms", lvl.get("total_elapsed_ms"))
            self.assertIsNotNone(elapsed_ms)
            self.assertGreaterEqual(elapsed_ms, 0.0)
            self.assertGreaterEqual(lvl["avg_verify_latency_ms"], 0.0)
            self.assertGreaterEqual(lvl["max_verify_latency_ms"], 0.0)

            for spec in MUTATION_VECTORS:
                vec_stats = lvl["by_vector"][spec.name]
                self.assertEqual(vec_stats["attempts"], lvl["rounds_per_vector"])
                self.assertEqual(vec_stats["blocked_fail_closed"], lvl["rounds_per_vector"])

    def test_save_simulation_report_writes_json_inside_temp_dir(self) -> None:
        result = run_multi_level_simulation(
            low_rounds=1,
            medium_rounds=1,
            high_rounds=1,
            high_workers=2,
            output_path=None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "nested" / "sim_report.json"
            saved_path = save_simulation_report(result, out_file)
            self.assertEqual(saved_path, out_file)
            self.assertTrue(out_file.is_file())
            content = out_file.read_text(encoding="utf-8")
            self.assertIn("hailab.multilevel_adversarial_sim.v1", content)


if __name__ == "__main__":
    unittest.main()

