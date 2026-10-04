"""
ThreatTrace AI - Automated Cross-Report Correlation & Hidden Campaign Link Discovery Test Suite
Validates rarity-weighted multi-entity correlation, hidden campaign link detection,
confirming link verification, negative control suppression, and REST API contracts.
"""

import json
import unittest
from pathlib import Path

import sys
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.correlation import (
    get_correlation_engine,
    LinkClassification,
    DEFAULT_CORRELATION_THRESHOLD
)
from server import app


class TestReportCorrelationEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = get_correlation_engine()
        cls.corpus = cls.engine.load_system_corpus()
        cls.app_client = app.test_client()

    def test_corpus_loaded_successfully(self):
        """Verify the system corpus contains benchmark multi-vendor campaign reports."""
        self.assertGreaterEqual(len(self.corpus), 10)
        report_ids = [r.get("report_id") for r in self.corpus]
        self.assertIn("CORR-SOLARWINDS-MANDIANT", report_ids)
        self.assertIn("CORR-SOLARWINDS-CISA", report_ids)
        self.assertIn("CORR-VOLTTYPHOON-CISA", report_ids)
        self.assertIn("CORR-BLACKCAT-UNIT42", report_ids)

    def test_multi_vendor_solarwinds_hidden_link(self):
        """
        Critical Ground Truth Test:
        Mandiant UNC2452 vs CISA SVR (AA20-352A).
        Different vendor actor names (UNC2452 vs APT29/SVR) must be detected as a HIDDEN CAMPAIGN LINK
        with high composite correlation (> 0.65) driven by signature TTPs.
        """
        mandiant_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-MANDIANT")
        cisa_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-CISA")

        result = self.engine.compare_report_pair(mandiant_sw, cisa_sw)

        self.assertGreaterEqual(result["composite_score"], 0.65)
        self.assertEqual(result["classification"], LinkClassification.HIDDEN_CAMPAIGN_LINK.value)
        self.assertTrue(result["is_hidden_link"])
        self.assertFalse(result["is_confirming"])

        # Check driver techniques
        driver_ids = [d["technique_id"] for d in result["driver_techniques"]]
        self.assertIn("T1574.002", driver_ids)  # DLL Side-Loading
        self.assertIn("T1195.002", driver_ids)  # Software Supply Chain
        self.assertIn("T1078.004", driver_ids)  # Cloud Accounts

        # Check shared entities
        self.assertIn("CVE-2020-10148", result["shared_entities"]["shared_cves"])
        self.assertIn("sunburst", result["shared_entities"]["shared_malware"])

    def test_confirming_attribution_link_volt_typhoon(self):
        """
        Confirming Link Test:
        CISA Volt Typhoon vs Microsoft Volt Typhoon.
        Both explicitly name Volt Typhoon -> Must be classified as CONFIRMING_LINK.
        """
        cisa_vt = next(r for r in self.corpus if r.get("report_id") == "CORR-VOLTTYPHOON-CISA")
        ms_vt = next(r for r in self.corpus if r.get("report_id") == "CORR-VOLTTYPHOON-MICROSOFT")

        result = self.engine.compare_report_pair(cisa_vt, ms_vt)

        self.assertGreaterEqual(result["composite_score"], 0.45)
        self.assertEqual(result["classification"], LinkClassification.CONFIRMING_LINK.value)
        self.assertFalse(result["is_hidden_link"])
        self.assertTrue(result["is_confirming"])
        self.assertIn("volt typhoon", result["shared_entities"]["shared_actors"])

    def test_negative_control_ransomware_vs_espionage(self):
        """
        Negative Control Test:
        BlackCat / ALPHV Ransomware vs Mandiant UNC2452 (SolarWinds).
        Fundamentally different operations must yield correlation score < 0.10 and INSUFFICIENT_CORRELATION.
        """
        mandiant_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-MANDIANT")
        blackcat = next(r for r in self.corpus if r.get("report_id") == "CORR-BLACKCAT-UNIT42")

        result = self.engine.compare_report_pair(mandiant_sw, blackcat)

        self.assertLess(result["composite_score"], 0.10)
        self.assertEqual(result["classification"], LinkClassification.INSUFFICIENT_CORRELATION.value)
        self.assertFalse(result["is_hidden_link"])
        self.assertFalse(result["is_confirming"])

    def test_commodity_negative_control_suppressed_below_threshold(self):
        """
        Commodity Negative Control Test:
        Two synthetic phishing reports sharing ONLY PowerShell + Spearphishing.
        Because both techniques are ubiquitous commodity TTPs, the distinctiveness calibration
        must keep the score below the 0.22 correlation threshold.
        """
        comm_a = next(r for r in self.corpus if r.get("report_id") == "CORR-GENERIC-COMMODITY-A")
        comm_b = next(r for r in self.corpus if r.get("report_id") == "CORR-GENERIC-COMMODITY-B")

        result = self.engine.compare_report_pair(comm_a, comm_b)

        self.assertLess(result["composite_score"], DEFAULT_CORRELATION_THRESHOLD)
        self.assertEqual(result["classification"], LinkClassification.INSUFFICIENT_CORRELATION.value)

    def test_rarity_weighted_separation_benchmark(self):
        """
        Mathematical Benchmark Test:
        Compare 2 reports sharing 2 Signature Techniques (e.g. Extra Window Memory Injection + Port Knocking)
        vs 2 reports sharing 2 Commodity Techniques (PowerShell + Spearphishing).
        Signature overlap must score at least 2.5x higher.
        """
        sig_report_a = {
            "report_id": "SYNTH-SIG-A",
            "report_title": "Synthetic Signature Operation A",
            "threat_actors": [],
            "attack_techniques": [
                {"technique_id": "T1055.011", "confidence": 0.90},  # Extra Window Memory Injection (IDF ~ 5.48)
                {"technique_id": "T1205.002", "confidence": 0.90}   # Port Knocking (IDF ~ 5.48)
            ]
        }
        sig_report_b = {
            "report_id": "SYNTH-SIG-B",
            "report_title": "Synthetic Signature Operation B",
            "threat_actors": [],
            "attack_techniques": [
                {"technique_id": "T1055.011", "confidence": 0.90},
                {"technique_id": "T1205.002", "confidence": 0.90}
            ]
        }

        comm_report_a = {
            "report_id": "SYNTH-COMM-A",
            "report_title": "Synthetic Commodity Operation A",
            "threat_actors": [],
            "attack_techniques": [
                {"technique_id": "T1059.001", "confidence": 0.90},  # PowerShell (IDF ~ 1.72)
                {"technique_id": "T1566.001", "confidence": 0.90}   # Spearphishing (IDF ~ 1.81)
            ]
        }
        comm_report_b = {
            "report_id": "SYNTH-COMM-B",
            "report_title": "Synthetic Commodity Operation B",
            "threat_actors": [],
            "attack_techniques": [
                {"technique_id": "T1059.001", "confidence": 0.90},
                {"technique_id": "T1566.001", "confidence": 0.90}
            ]
        }

        res_sig = self.engine.compare_report_pair(sig_report_a, sig_report_b)
        res_comm = self.engine.compare_report_pair(comm_report_a, comm_report_b)

        self.assertGreaterEqual(res_sig["composite_score"], 0.85)
        self.assertLess(res_comm["composite_score"], 0.20)
        self.assertGreater(res_sig["composite_score"], res_comm["composite_score"] * 3.0)

    def test_mathematical_driver_contribution_percentages(self):
        """Verify driver techniques percentages sum to ~100%."""
        mandiant_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-MANDIANT")
        cisa_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-CISA")

        result = self.engine.compare_report_pair(mandiant_sw, cisa_sw)
        drivers = result["driver_techniques"]
        self.assertGreater(len(drivers), 0)

        total_pct = sum(d["contribution_percentage"] for d in drivers)
        self.assertAlmostEqual(total_pct, 100.0, delta=1.5)

    def test_find_correlated_reports_ranking(self):
        """Verify ranked retrieval of correlated reports from corpus."""
        mandiant_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-MANDIANT")
        search_res = self.engine.find_correlated_reports(mandiant_sw, top_k=5)

        self.assertEqual(search_res["status"], "success")
        self.assertGreaterEqual(search_res["correlated_reports_count"], 2)
        top_cand_ids = [m["candidate_report_id"] for m in search_res["correlated_reports"]]
        self.assertIn("CORR-SOLARWINDS-CISA", top_cand_ids)
        self.assertIn("CORR-SOLARWINDS-MICROSOFT", top_cand_ids)

    def test_api_get_correlate_job(self):
        """Test GET /api/correlate/<job_id> endpoint."""
        resp = self.app_client.get("/api/correlate/CORR-SOLARWINDS-MANDIANT?top_k=3")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("correlation", data)
        self.assertGreaterEqual(data["correlation"]["correlated_reports_count"], 1)

    def test_api_post_correlate_match(self):
        """Test POST /api/correlate/match endpoint."""
        payload = {
            "report": {
                "report_id": "TEST-RPT-001",
                "report_title": "Test Cloud Supply Chain Intrusion",
                "attack_techniques": [
                    {"technique_id": "T1195.002", "confidence": 0.95},
                    {"technique_id": "T1574.002", "confidence": 0.90},
                    {"technique_id": "T1078.004", "confidence": 0.92}
                ],
                "cves": ["CVE-2020-10148"]
            },
            "top_k": 3,
            "threshold": 0.20
        }
        resp = self.app_client.post("/api/correlate/match", json=payload)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("correlation", data)
        matches = data["correlation"]["correlated_reports"]
        self.assertGreater(len(matches), 0)

    def test_api_post_compare_pair(self):
        """Test POST /api/correlate/compare_pair endpoint."""
        mandiant_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-MANDIANT")
        cisa_sw = next(r for r in self.corpus if r.get("report_id") == "CORR-SOLARWINDS-CISA")

        payload = {
            "report_a": mandiant_sw,
            "report_b": cisa_sw
        }
        resp = self.app_client.post("/api/correlate/compare_pair", json=payload)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("pair_correlation", data)
        self.assertGreater(data["pair_correlation"]["composite_score"], 0.60)

    def test_api_get_correlate_corpus(self):
        """Test GET /api/correlate/corpus endpoint."""
        resp = self.app_client.get("/api/correlate/corpus")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("reports", data)
        self.assertGreaterEqual(data["total_reports"], 10)


if __name__ == "__main__":
    unittest.main()
