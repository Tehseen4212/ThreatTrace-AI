import unittest
import io
from pathlib import Path
from server import app, PROJECT_ROOT


class TestAPIServer(unittest.TestCase):
    """Test suite for ThreatTrace AI API Server and static frontend routes."""

    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_index_route(self):
        """Verify GET / returns the HTML5 frontend."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"THREATTRACE AI", response.data)
        self.assertIn(b"Cyber Threat Intelligence", response.data)

    def test_static_assets_served(self):
        """Verify style.css and app.js are served."""
        css_resp = self.client.get("/style.css")
        self.assertEqual(css_resp.status_code, 200)
        self.assertIn(b"--bg-base", css_resp.data)

        js_resp = self.client.get("/app.js")
        self.assertEqual(js_resp.status_code, 200)
        self.assertIn(b"ThreatTrace AI", js_resp.data)

    def test_api_status_endpoint(self):
        """Verify GET /api/status returns ready status."""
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
        """Verify POST /api/analyze with non-PDF returns 400."""
        data = {
            "file": (io.BytesIO(b"dummy text content"), "script.sh")
        }
        response = self.client.post("/api/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)
        json_data = response.get_json()
        self.assertEqual(json_data["status"], "error")
        self.assertIn("Only PDF", json_data["message"])

    def test_analyze_valid_pdf_end_to_end(self):
        """Verify POST /api/analyze with valid CTI PDF runs pipeline and returns metadata + techniques."""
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
        self.assertIn("report", json_data)
        
        report = json_data["report"]
        self.assertTrue(report["report_id"].startswith("RPT-"))
        self.assertIsNotNone(report["source_organization"])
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


if __name__ == "__main__":
    unittest.main()
