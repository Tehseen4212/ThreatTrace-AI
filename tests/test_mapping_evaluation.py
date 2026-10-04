import unittest
import json
from pathlib import Path
from scripts.eval.evaluate_mapping import run_evaluation, GROUND_TRUTH_FILE


class TestMappingEvaluation(unittest.TestCase):
    """Test suite for MITRE ATT&CK Mapping Evaluation Benchmark & CI regression testing."""

    def test_ground_truth_file_exists_and_valid(self):
        """Verify that ground_truth.json exists and has valid structure and annotations."""
        self.assertTrue(GROUND_TRUTH_FILE.exists(), f"Ground truth file missing at {GROUND_TRUTH_FILE}")

        with GROUND_TRUTH_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertIn("reports", data)
        reports = data["reports"]
        self.assertGreaterEqual(len(reports), 12, "Ground truth benchmark should contain at least 12 reports")

        total_annotations = 0
        for report in reports:
            self.assertIn("eval_id", report)
            self.assertIn("report_title", report)
            self.assertIn("report_text", report)
            self.assertIn("annotations", report)
            self.assertTrue(len(report["report_text"]) > 50)

            for ann in report["annotations"]:
                total_annotations += 1
                self.assertIn("technique_id", ann)
                self.assertIn("technique_name", ann)
                self.assertIn("evidence_span", ann)
                self.assertIn("mention_type", ann)
                self.assertIn(ann["mention_type"], ["explicit", "behavioural"])
                self.assertTrue(ann["technique_id"].startswith("T"))

        self.assertGreaterEqual(total_annotations, 50, "Benchmark should contain 50-100 annotated instances")

    def test_run_evaluation_computes_valid_metrics(self):
        """Verify that run_evaluation executes successfully and calculates valid metrics."""
        results = run_evaluation()

        self.assertIn("overall_metrics", results)
        self.assertIn("mention_type_breakdown", results)
        self.assertIn("false_positives", results)
        self.assertIn("per_report_breakdown", results)

        om = results["overall_metrics"]
        self.assertGreaterEqual(om["precision"], 0.0)
        self.assertLessEqual(om["precision"], 1.0)

        self.assertGreaterEqual(om["recall"], 0.0)
        self.assertLessEqual(om["recall"], 1.0)

        self.assertGreaterEqual(om["f1_score"], 0.0)
        self.assertLessEqual(om["f1_score"], 1.0)

        # Confirm performance gap: explicit recall > behavioural recall on regex baseline
        mb = results["mention_type_breakdown"]
        self.assertGreater(
            mb["explicit_named"]["recall"],
            mb["behavioural_described"]["recall"],
            "Regex mapper should have significantly higher recall on explicit mentions vs behavioural descriptions"
        )


if __name__ == "__main__":
    unittest.main()
