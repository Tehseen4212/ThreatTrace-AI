"""
Unit and integration tests for ThreatTrace AI interoperability export services:
STIX 2.1, MITRE ATT&CK Navigator Layer v4.5, and Sigma detection rule generation.
"""

import unittest
import json
import yaml
from pathlib import Path
from server import app, save_job_state, JOBS_DIR
from scripts.export import (
    export_report_to_stix21,
    validate_stix_bundle,
    export_report_to_navigator_layer,
    validate_navigator_layer,
    generate_sigma_rules_for_report,
    generate_sigma_rule_for_technique,
    validate_sigma_yaml
)

MOCK_REPORT = {
    "report_title": "CISA Advisory AA23-347A: Iranian Cyber Actors",
    "source_url": "https://cisa.gov/news-events/cybersecurity-advisories/aa23-347a",
    "source_name": "CISA AA23-347A",
    "published_date": "2023-12-13T12:00:00Z",
    "notes": "Advisory on Iranian state-sponsored cyber operations targeting critical infrastructure.",
    "attack_techniques": [
        {
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution",
            "confidence": 0.94,
            "match_source": "both",
            "reason": "Corroborated keyword match and semantic similarity (0.75)",
            "evidence": "Actors executed powershell.exe -NoProfile -ExecutionPolicy Bypass to run backdoor."
        },
        {
            "technique_id": "T1021.001",
            "technique_name": "Remote Desktop Protocol",
            "tactic": "Lateral Movement",
            "confidence": 0.82,
            "match_source": "keyword_match",
            "reason": "Direct keyword match with network movement context",
            "evidence": "Lateral movement via RDP connections across domain joined endpoints."
        },
        {
            "technique_id": "T1003.001",
            "technique_name": "LSASS Memory",
            "tactic": "Credential Access",
            "confidence": 0.76,
            "match_source": "semantic_match",
            "reason": "Semantic similarity 0.69 to credential dumping",
            "evidence": "Dumped process memory of lsass.exe to extract NTLM hashes."
        }
    ]
}


class TestSTIX21Export(unittest.TestCase):
    """Test STIX 2.1 bundle creation, schema compliance, and object linkage."""

    def test_stix_bundle_structure_and_types(self):
        bundle = export_report_to_stix21(MOCK_REPORT, job_id="test-job-001")
        self.assertEqual(bundle.get("type"), "bundle")
        self.assertTrue(bundle.get("id").startswith("bundle--"))

        objects = bundle.get("objects", [])
        self.assertTrue(len(objects) >= 5)  # 1 identity + 3 attack patterns + 1 report

        types = [o["type"] for o in objects]
        self.assertIn("identity", types)
        self.assertIn("attack-pattern", types)
        self.assertIn("report", types)

    def test_stix_attack_pattern_mitre_ids(self):
        bundle = export_report_to_stix21(MOCK_REPORT)
        attack_patterns = [o for o in bundle["objects"] if o["type"] == "attack-pattern"]
        self.assertEqual(len(attack_patterns), 3)

        # Check PowerShell has official MITRE STIX ID
        ps_pattern = next((ap for ap in attack_patterns if "T1059.001" in ap["name"]), None)
        self.assertIsNotNone(ps_pattern)
        self.assertEqual(ps_pattern["id"], "attack-pattern--970a3432-3237-47ad-bcca-7d8cbb217736")
        self.assertTrue(len(ps_pattern["external_references"]) > 0)
        self.assertEqual(ps_pattern["external_references"][0]["external_id"], "T1059.001")

        # Check custom provenance
        self.assertEqual(ps_pattern["x_threattrace_match_source"], "both")
        self.assertAlmostEqual(ps_pattern["x_threattrace_confidence"], 0.94, places=2)

    def test_stix_report_object_linkage(self):
        bundle = export_report_to_stix21(MOCK_REPORT)
        report_objs = [o for o in bundle["objects"] if o["type"] == "report"]
        self.assertEqual(len(report_objs), 1)
        rep = report_objs[0]
        self.assertEqual(rep["name"], MOCK_REPORT["report_title"])
        self.assertIn("threat-report", rep["report_types"])

        # All other objects must be in object_refs
        all_ids = {o["id"] for o in bundle["objects"] if o["id"] != rep["id"]}
        self.assertTrue(all_ids.issubset(set(rep["object_refs"])))

    def test_stix_validation_passes(self):
        bundle = export_report_to_stix21(MOCK_REPORT)
        self.assertTrue(validate_stix_bundle(bundle))

    def test_stix_validation_fails_on_corrupted_data(self):
        corrupted = {"type": "not_a_bundle", "objects": []}
        with self.assertRaises(ValueError):
            validate_stix_bundle(corrupted)


class TestATTACKNavigatorExport(unittest.TestCase):
    """Test MITRE ATT&CK Navigator Layer v4.5 creation, scores, and spec compliance."""

    def test_navigator_layer_structure(self):
        layer = export_report_to_navigator_layer(MOCK_REPORT)
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"]["navigator"], "4.5")
        self.assertEqual(layer["versions"]["layer"], "4.5")
        self.assertTrue("ThreatTrace AI" in layer["name"])
        self.assertTrue(len(layer["techniques"]) >= 3)
        self.assertIn("gradient", layer)
        self.assertIn("legendItems", layer)

    def test_navigator_technique_scores_and_comments(self):
        layer = export_report_to_navigator_layer(MOCK_REPORT)
        techniques = layer["techniques"]
        tech_ids = [t["techniqueID"] for t in techniques]
        self.assertIn("T1059.001", tech_ids)
        self.assertIn("T1021.001", tech_ids)
        self.assertIn("T1003.001", tech_ids)

        ps_entry = next(t for t in techniques if t["techniqueID"] == "T1059.001")
        self.assertAlmostEqual(ps_entry["score"], 0.94, places=2)
        self.assertEqual(ps_entry["tactic"], "execution")
        self.assertIn("ThreatTrace AI Confidence", ps_entry["comment"])
        self.assertIn("powershell.exe", ps_entry["comment"])

    def test_navigator_validation_passes(self):
        layer = export_report_to_navigator_layer(MOCK_REPORT)
        self.assertTrue(validate_navigator_layer(layer))

    def test_navigator_validation_fails_on_invalid_data(self):
        with self.assertRaises(ValueError):
            validate_navigator_layer({"domain": "mobile-attack"})


class TestSigmaRuleExport(unittest.TestCase):
    """Test Sigma detection rule template generation, YAML syntax, and required fields."""

    def test_curated_sigma_rule_generation(self):
        ps_rule = generate_sigma_rule_for_technique(
            technique_id="T1059.001",
            technique_name="PowerShell",
            tactic="Execution",
            evidence="powershell.exe -enc AAAA"
        )
        self.assertEqual(ps_rule["technique_id"], "T1059.001")
        self.assertEqual(ps_rule["level"], "high")
        self.assertTrue(ps_rule["yaml"].startswith("title:"))

        # Check YAML parsing
        parsed = yaml.safe_load(ps_rule["yaml"])
        self.assertEqual(parsed["status"], "experimental")
        self.assertIn("NOTE: This is a starter template", parsed["description"])
        self.assertIn("attack.execution", parsed["tags"])
        self.assertIn("attack.t1059.001", parsed["tags"])
        self.assertEqual(parsed["logsource"]["product"], "windows")
        self.assertIn("condition", parsed["detection"])

    def test_sigma_rules_for_report(self):
        res = generate_sigma_rules_for_report(MOCK_REPORT)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["count"], 3)
        self.assertTrue(len(res["rules"]) == 3)
        self.assertTrue(validate_sigma_yaml(res["combined_yaml"]))

    def test_generic_sigma_fallback_for_other_techniques(self):
        rule = generate_sigma_rule_for_technique(
            technique_id="T1547.001",
            technique_name="Registry Run Keys",
            tactic="Persistence",
            evidence="Added run key"
        )
        self.assertTrue(validate_sigma_yaml(rule["yaml"]))
        parsed = yaml.safe_load(rule["yaml"])
        self.assertEqual(parsed["status"], "experimental")
        self.assertIn("NOTE: This is a starter template", parsed["description"])


class TestExportAPIEndpoints(unittest.TestCase):
    """Test Flask REST endpoints for STIX, Navigator, and Sigma exports."""

    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

        # Seed a completed job in JOBS_DIR
        self.job_id = "test-export-job-uuid-12345"
        self.job_dir = JOBS_DIR / self.job_id
        self.job_dir.mkdir(parents=True, exist_ok=True)
        save_job_state(self.job_id, self.job_dir, {
            "job_id": self.job_id,
            "filename": "cisa_advisory.pdf",
            "status": "completed",
            "stage": "completed",
            "report": MOCK_REPORT,
            "summary": {"total_techniques": 3}
        })

    def tearDown(self):
        import shutil
        if self.job_dir.exists():
            shutil.rmtree(self.job_dir, ignore_errors=True)

    def test_api_export_stix_json(self):
        resp = self.client.post(f"/api/export/stix/{self.job_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["format"], "stix-2.1")
        self.assertEqual(data["bundle"]["type"], "bundle")

    def test_api_export_stix_download(self):
        resp = self.client.get(f"/api/export/stix/{self.job_id}?download=true")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.content_type, "application/json")
        self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))

    def test_api_export_navigator_json(self):
        resp = self.client.post(f"/api/export/navigator/{self.job_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["layer"]["domain"], "enterprise-attack")

    def test_api_export_navigator_download(self):
        resp = self.client.get(f"/api/export/navigator/{self.job_id}?download=true")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.content_type, "application/json")
        self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))

    def test_api_export_sigma_json(self):
        resp = self.client.post(f"/api/export/sigma/{self.job_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["count"], 3)
        self.assertIn("rules", data)
        self.assertIn("combined_yaml", data)

    def test_api_export_sigma_download_yaml(self):
        resp = self.client.get(f"/api/export/sigma/{self.job_id}?download=true")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("yaml", resp.content_type)
        self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))
        self.assertTrue(resp.data.decode("utf-8").startswith("title:"))

    def test_api_export_missing_job_returns_404(self):
        resp = self.client.post("/api/export/stix/non-existent-job-999")
        self.assertEqual(resp.status_code, 404)

    def test_api_export_direct_payload(self):
        resp = self.client.post("/api/export/stix", json={"report": MOCK_REPORT})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["bundle"]["type"], "bundle")


if __name__ == "__main__":
    unittest.main()
