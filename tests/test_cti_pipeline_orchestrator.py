import unittest
from pathlib import Path
import tempfile
import json
from unittest.mock import patch

from scripts.cti.run_pipeline import (
    run_pipeline,
    verify_stage_output,
    EXTRACTED_REPORTS_FILE,
    CLEANED_REPORTS_FILE,
    NORMALIZED_REPORTS_FILE,
    MAPPED_REPORTS_FILE
)


class TestCTIPipelineOrchestrator(unittest.TestCase):
    """Test suite for the End-to-End CTI Pipeline Orchestrator."""

    def test_verify_stage_output_valid(self):
        """Test that verify_stage_output successfully loads valid JSON."""
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json", encoding="utf-8") as tmp:
            json.dump({"total_reports": 1, "reports": []}, tmp)
            tmp_path = Path(tmp.name)

        try:
            data = verify_stage_output(tmp_path, "Test Stage")
            self.assertIsInstance(data, dict)
            self.assertEqual(data["total_reports"], 1)
        finally:
            if tmp_path.exists():
                tmp_path.unlink()

    def test_verify_stage_output_missing_file_raises(self):
        """Test that verify_stage_output raises FileNotFoundError for missing file."""
        non_existent = Path("data/non_existent_output_test.json")
        with self.assertRaises(FileNotFoundError) as ctx:
            verify_stage_output(non_existent, "Missing Stage")
        self.assertIn("Missing Stage", str(ctx.exception))

    def test_verify_stage_output_corrupted_json_raises(self):
        """Test that verify_stage_output raises ValueError for corrupted JSON file."""
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json", encoding="utf-8") as tmp:
            tmp.write("{ invalid json corrupted ...")
            tmp_path = Path(tmp.name)

        try:
            with self.assertRaises(ValueError) as ctx:
                verify_stage_output(tmp_path, "Corrupt Stage")
            self.assertIn("Corrupt Stage", str(ctx.exception))
        finally:
            if tmp_path.exists():
                tmp_path.unlink()

    def test_pipeline_execution_end_to_end(self):
        """Test that the full orchestrator runs all 4 stages and produces summary."""
        summary = run_pipeline()

        self.assertEqual(summary["status"], "success")
        self.assertGreaterEqual(summary["raw_pdfs_found"], 1)
        self.assertGreaterEqual(summary["reports_extracted"], 1)
        self.assertGreaterEqual(summary["reports_cleaned"], 1)
        self.assertGreaterEqual(summary["reports_normalized"], 10)
        self.assertGreaterEqual(summary["reports_with_techniques"], 1)
        self.assertGreaterEqual(summary["total_mapped_techniques"], 3)
        self.assertTrue(Path(summary["final_output_file"]).exists())

    def test_pipeline_halts_on_stage_error(self):
        """Test that pipeline stops immediately and raises RuntimeError if a stage fails."""
        with patch("scripts.cti.pdf_ingestion.main", side_effect=Exception("Disk full")):
            with self.assertRaises(RuntimeError) as ctx:
                run_pipeline()
            self.assertIn("Stage 1 (PDF Ingestion) encountered an error", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
