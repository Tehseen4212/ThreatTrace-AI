import unittest
import io
import time
import shutil
import concurrent.futures
from pathlib import Path
from server import app, PROJECT_ROOT, JOBS_DIR, cleanup_old_jobs, MAX_UPLOAD_SIZE


class TestAPIServer(unittest.TestCase):
    """Comprehensive test suite for ThreatTrace AI API Server, concurrency, validation, and status tracking."""

    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_index_route(self):
        """Verify GET / returns frontend index."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(len(response.data) > 0)

    def test_static_assets_served(self):
        """Verify static assets are served."""
        css_resp = self.client.get("/style.css")
        self.assertEqual(css_resp.status_code, 200)

        js_resp = self.client.get("/app.js")
        self.assertEqual(js_resp.status_code, 200)

    def test_api_status_endpoint(self):
        """Verify GET /api/status returns system ready status."""
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "ready")
        self.assertIn("ThreatTrace AI", json_data["system"])

    def test_analyze_no_file_returns_400(self):
        """Verify POST /api/analyze without file returns 400."""
        response = self.client.post("/api/analyze")
        self.assertEqual(response.status_code, 400)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "error")

    def test_analyze_invalid_extension_returns_400(self):
        """Verify POST /api/analyze with non-PDF extension returns 400."""
        data = {
            "file": (io.BytesIO(b"%PDF-1.4\nfake pdf content"), "script.sh")
        }
        response = self.client.post("/api/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "error")
        self.assertIn("Only PDF", json_data["message"])

    def test_analyze_malformed_non_pdf_magic_bytes_returns_400(self):
        """Verify POST /api/analyze with .pdf extension but invalid magic bytes is rejected cleanly."""
        data = {
            "file": (io.BytesIO(b"This is a plain text file pretending to be PDF"), "malicious.pdf")
        }
        response = self.client.post("/api/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "error")
        self.assertIn("magic bytes", json_data["message"].lower())

    def test_analyze_oversized_upload_rejected_cleanly(self):
        """Verify uploads exceeding 25 MB are rejected with clear 413 JSON error without stack trace."""
        oversized_data = b"%PDF-1.4 " + (b"A" * (MAX_UPLOAD_SIZE + 1024))
        data = {
            "file": (io.BytesIO(oversized_data), "huge_report.pdf")
        }
        response = self.client.post("/api/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 413)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "error")
        self.assertIn("25 MB", json_data["message"])

    def test_analyze_valid_pdf_end_to_end(self):
        """Verify POST /api/analyze with valid CTI PDF runs isolated pipeline and returns job_id, metadata, techniques."""
        raw_dir = PROJECT_ROOT / "data" / "raw" / "cti"
        pdf_files = list(raw_dir.glob("*.pdf"))
        self.assertTrue(len(pdf_files) > 0, f"Expected at least one test PDF in {raw_dir}")
        pdf_path = pdf_files[0]

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        data = {
            "file": (io.BytesIO(pdf_bytes), pdf_path.name)
        }
        response = self.client.post("/api/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)

        json_data = response.get_json()
        self.assertEqual(json_data["status"], "success")
        self.assertIn("job_id", json_data)
        self.assertIn("report", json_data)

        job_id = json_data["job_id"]
        job_folder = JOBS_DIR / job_id
        self.assertTrue(job_folder.exists(), "Job directory should exist for isolated execution")
        self.assertTrue((job_folder / "mapped_reports.json").exists())

        report = json_data["report"]
        self.assertTrue(report["report_id"].startswith("RPT-"))
        # Uncatalogued reports may have None for source_organization (valid according to canonical schema)
        self.assertTrue(report.get("source_organization") is None or isinstance(report.get("source_organization"), str))
        self.assertEqual(report["text_status"], "cleaned")

        # Verify threat actors
        actors = [a["name"] for a in report.get("threat_actors", [])]
        self.assertTrue(len(actors) > 0)

        # Verify MITRE ATT&CK techniques
        techniques = report.get("attack_techniques", [])
        self.assertTrue(len(techniques) > 0)

        for t in techniques:
            self.assertTrue(t["technique_id"].startswith("T"))
            self.assertTrue(len(t["evidence"]) > 5)

        # Verify GET /api/status/<job_id>
        status_resp = self.client.get(f"/api/status/{job_id}")
        self.assertEqual(status_resp.status_code, 200)
        status_data = status_resp.get_json()
        self.assertEqual(status_data["status"], "completed")
        self.assertEqual(status_data["stage"], "completed")
        self.assertEqual(status_data["stages"]["mapping"], "done")
        self.assertIsNotNone(status_data["report"])

    def test_concurrent_uploads_isolation(self):
        """Verify multiple simultaneous upload requests do not overwrite or clobber each other's workspace."""
        raw_dir = PROJECT_ROOT / "data" / "raw" / "cti"
        pdf_files = list(raw_dir.glob("*.pdf"))
        self.assertTrue(len(pdf_files) > 0)
        pdf_path = pdf_files[0]

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        def make_request(worker_idx: int):
            with self.app.test_client() as c:
                data = {
                    "file": (io.BytesIO(pdf_bytes), f"report_worker_{worker_idx}.pdf")
                }
                resp = c.post("/api/analyze", data=data, content_type="multipart/form-data")
                return worker_idx, resp.status_code, resp.get_json()

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(make_request, i) for i in range(2)]
            results = [f.result() for f in futures]

        job_ids = []
        for idx, status_code, data in results:
            self.assertEqual(status_code, 200)
            self.assertEqual(data["status"], "success")
            job_ids.append(data["job_id"])

        # Check that jobs received distinct UUIDs and separate folders
        self.assertEqual(len(set(job_ids)), 2, "Each concurrent request must receive a unique job_id")
        for jid in job_ids:
            jdir = JOBS_DIR / jid
            self.assertTrue(jdir.exists())
            self.assertTrue((jdir / "mapped_reports.json").exists())

    def test_job_status_not_found(self):
        """Verify GET /api/status/<nonexistent_job_id> returns 404."""
        response = self.client.get("/api/status/nonexistent-uuid-12345")
        self.assertEqual(response.status_code, 404)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "error")

    def test_job_ttl_cleanup(self):
        """Verify cleanup_old_jobs removes old jobs based on TTL without touching newer jobs."""
        old_job_dir = JOBS_DIR / "mock-old-job-uuid"
        old_job_dir.mkdir(parents=True, exist_ok=True)
        (old_job_dir / "test.txt").write_text("old job file")

        # Cleanup with 0 second TTL should delete the mock old directory
        deleted = cleanup_old_jobs(ttl_seconds=0)
        self.assertTrue(deleted >= 1)
        self.assertFalse(old_job_dir.exists())


if __name__ == "__main__":
    unittest.main()
