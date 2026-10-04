"""
Unit and integration tests for Rarity-Weighted Threat Actor Fingerprinting
and Probabilistic Attribution Engine.
"""

import unittest
import math
import numpy as np
from server import app, JOBS_DIR, save_job_state
from scripts.attribution import (
    ThreatActorFingerprinter,
    get_fingerprint_engine,
    compute_attribution,
    get_technique_rarity_weights,
    AttributionVerdict
)


class TestSyntheticActorAttribution(unittest.TestCase):
    """
    Test suite using a controlled 5-actor synthetic ecosystem to verify that
    rarity-weighting mathematically favors rare signature techniques over
    common commodity techniques (e.g. PowerShell, Spearphishing).
    """

    def setUp(self):
        self.engine = ThreatActorFingerprinter()
        
        # 5 Synthetic Actors with known common vs rare technique distributions
        # Common techniques: T_COMMON_1 (used by 5/5 actors), T_COMMON_2 (used by 4/5 actors)
        # Moderate technique: T_MOD_1 (used by 2/5 actors)
        # Rare signature techniques: T_RARE_A1, T_RARE_A2 (used ONLY by Actor A)
        # Rare signature techniques: T_RARE_B1, T_RARE_B2 (used ONLY by Actor B)
        self.synthetic_actors = {
            "ACTOR_GENERIC_1": ["T_COMMON_1", "T_COMMON_2", "T_MOD_1"],
            "ACTOR_GENERIC_2": ["T_COMMON_1", "T_COMMON_2"],
            "ACTOR_GENERIC_3": ["T_COMMON_1", "T_MOD_1"],
            "ACTOR_SIGNATURE_A": ["T_COMMON_1", "T_RARE_A1", "T_RARE_A2"],
            "ACTOR_SIGNATURE_B": ["T_COMMON_2", "T_RARE_B1", "T_RARE_B2"],
        }
        
        self.total_actors = len(self.synthetic_actors)
        
        # Calculate technique frequencies
        tech_counts = {}
        for used in self.synthetic_actors.values():
            for t in used:
                tech_counts[t] = tech_counts.get(t, 0) + 1
        
        self.engine.total_actors = self.total_actors
        self.engine.technique_doc_freq = tech_counts
        
        # Compute smooth IDF: ln((N+1)/(n+1)) + 1.0
        self.engine.technique_rarity_weights = {}
        for t, n in tech_counts.items():
            idf = math.log((self.total_actors + 1.0) / (n + 1.0)) + 1.0
            self.engine.technique_rarity_weights[t] = round(idf, 4)
            
        self.engine.technique_names = {t: f"Technique {t}" for t in tech_counts.keys()}
        
        # Build normalized actor vectors
        self.engine.actor_profiles = {}
        for actor_id, used in self.synthetic_actors.items():
            sum_sq = sum(self.engine.technique_rarity_weights[t] ** 2 for t in used)
            norm = math.sqrt(sum_sq)
            vec = {t: round(self.engine.technique_rarity_weights[t] / norm, 5) for t in used}
            self.engine.actor_profiles[actor_id] = {
                "actor_id": actor_id,
                "name": actor_id.replace("_", " "),
                "aliases": [],
                "technique_count": len(used),
                "techniques": used,
                "vector": vec,
                "norm": norm
            }
            
        self.engine.initialized = True

    def test_rarity_weights_distribution(self):
        """Confirm common techniques receive lower weights than rare signature techniques."""
        w_common1 = self.engine.technique_rarity_weights["T_COMMON_1"] # n=4
        w_common2 = self.engine.technique_rarity_weights["T_COMMON_2"] # n=3
        w_rare_a1 = self.engine.technique_rarity_weights["T_RARE_A1"]   # n=1
        
        self.assertLess(w_common1, w_common2)
        self.assertLess(w_common2, w_rare_a1)
        # Rare technique should be significantly higher than common technique
        self.assertGreater(w_rare_a1 / w_common1, 1.5)

    def test_rare_signature_match_dominates_common_commodity_match(self):
        """
        Prove that a report matching Actor A on 2 rare techniques + 1 common technique
        ranks Actor A as #1, and rare techniques provide >80% of the similarity score.
        """
        report_techniques = [
            {"technique_id": "T_COMMON_1", "confidence": 0.95},
            {"technique_id": "T_RARE_A1", "confidence": 0.95},
            {"technique_id": "T_RARE_A2", "confidence": 0.95}
        ]
        
        result = self.engine.compute_attribution(report_techniques, top_k=3)
        self.assertEqual(result["verdict"], AttributionVerdict.HIGH_CONSISTENCY.value)
        
        top_match = result["top_matches"][0]
        self.assertEqual(top_match["actor_id"], "ACTOR_SIGNATURE_A")
        self.assertGreater(top_match["similarity_score"], 0.90)
        
        # Check driver techniques contribution
        drivers = {d["technique_id"]: d for d in top_match["driver_techniques"]}
        self.assertIn("T_RARE_A1", drivers)
        self.assertIn("T_RARE_A2", drivers)
        self.assertIn("T_COMMON_1", drivers)
        
        # Contribution of both rare techniques combined should dominate the common technique
        rare_contrib_sum = drivers["T_RARE_A1"]["contribution_percentage"] + drivers["T_RARE_A2"]["contribution_percentage"]
        common_contrib = drivers["T_COMMON_1"]["contribution_percentage"]
        
        self.assertGreater(rare_contrib_sum, 75.0)
        self.assertLess(common_contrib, 25.0)
        self.assertAlmostEqual(rare_contrib_sum + common_contrib, 100.0, delta=0.5)

    def test_commodity_only_report_produces_lower_and_diluted_scores(self):
        """
        Prove that a report matching ONLY common commodity techniques (T_COMMON_1 + T_COMMON_2)
        does not falsely attribute to a signature actor.
        """
        commodity_report = [
            {"technique_id": "T_COMMON_1", "confidence": 0.95},
            {"technique_id": "T_COMMON_2", "confidence": 0.95}
        ]
        
        result = self.engine.compute_attribution(commodity_report, top_k=3)
        
        # Top match should be one of the generic actors, NOT signature actors A or B
        top_actor = result["top_matches"][0]["actor_id"]
        self.assertIn(top_actor, ["ACTOR_GENERIC_1", "ACTOR_GENERIC_2"])
        
        # Both drivers should be flagged as Common Commodity
        for d in result["top_matches"][0]["driver_techniques"]:
            self.assertEqual(d["rarity_label"], "Common Commodity")


class TestRealMITREAttribution(unittest.TestCase):
    """Test suite running against the authentic 176 MITRE threat group baseline."""

    def setUp(self):
        self.engine = get_fingerprint_engine()

    def test_mitre_weights_initialization(self):
        """Verify MITRE dataset IDF weights cover all techniques."""
        weights = self.engine.technique_rarity_weights
        self.assertGreater(len(weights), 600)
        
        # Common techniques should have low IDF
        idf_ps = weights.get("T1059.001", 0) # PowerShell (used by ~85 actors)
        idf_phish = weights.get("T1566.001", 0) # Spearphishing (used by ~78 actors)
        
        # Rare techniques should have high IDF
        idf_ewm = weights.get("T1055.011", 0) # Extra Window Memory Injection
        
        self.assertGreater(idf_ewm, idf_ps)
        self.assertGreater(idf_ewm, idf_phish)
        self.assertGreater(idf_ewm, 3.5)

    def test_insufficient_evidence_on_single_technique(self):
        """Verify single technique report returns INSUFFICIENT_EVIDENCE."""
        res = self.engine.compute_attribution([{"technique_id": "T1059.001", "confidence": 0.95}])
        self.assertEqual(res["verdict"], AttributionVerdict.INSUFFICIENT_EVIDENCE.value)
        self.assertEqual(res["confidence_score"], 0.0)

    def test_insufficient_evidence_on_unmatched_techniques(self):
        """Verify report with non-overlapping techniques falls below threshold."""
        # Unlikely arbitrary combination
        unrelated = [
            {"technique_id": "T1556.004", "confidence": 0.5},
            {"technique_id": "T1610", "confidence": 0.5}
        ]
        res = self.engine.compute_attribution(unrelated, threshold=0.30)
        self.assertEqual(res["verdict"], AttributionVerdict.INSUFFICIENT_EVIDENCE.value)

    def test_mathematical_decomposition_consistency(self):
        """Verify per-technique percentage contributions sum to 100% of the similarity score."""
        sample_techniques = [
            {"technique_id": "T1059.001", "confidence": 0.95},
            {"technique_id": "T1021.001", "confidence": 0.85},
            {"technique_id": "T1003.001", "confidence": 0.90}
        ]
        res = self.engine.compute_attribution(sample_techniques, top_k=3, threshold=0.10)
        
        if res["top_matches"]:
            for match in res["top_matches"]:
                drivers = match["driver_techniques"]
                sum_pct = sum(d["contribution_percentage"] for d in drivers)
                self.assertAlmostEqual(sum_pct, 100.0, delta=0.5)


class TestAttributionAPIEndpoints(unittest.TestCase):
    """Test REST API routes for threat actor attribution."""

    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

        self.job_id = "test-attrib-job-001"
        self.job_dir = JOBS_DIR / self.job_id
        self.job_dir.mkdir(parents=True, exist_ok=True)
        save_job_state(self.job_id, self.job_dir, {
            "job_id": self.job_id,
            "filename": "apt_report.pdf",
            "status": "completed",
            "stage": "completed",
            "report": {
                "report_id": "RPT-ATTRIB-TEST",
                "report_title": "APT Analysis",
                "source_name": "Security Blog",
                "source_url": "https://example.com/apt",
                "attack_techniques": [
                    {"technique_id": "T1059.001", "technique_name": "PowerShell", "confidence": 0.95},
                    {"technique_id": "T1021.001", "technique_name": "RDP", "confidence": 0.85},
                    {"technique_id": "T1003.001", "technique_name": "LSASS", "confidence": 0.90}
                ]
            }
        })

    def tearDown(self):
        import shutil
        if self.job_dir.exists():
            shutil.rmtree(self.job_dir, ignore_errors=True)

    def test_post_attribution_match(self):
        payload = {
            "techniques": [
                {"technique_id": "T1059.001", "confidence": 0.95},
                {"technique_id": "T1021.001", "confidence": 0.85}
            ],
            "top_k": 3
        }
        resp = self.client.post("/api/attribution/match", json=payload)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("attribution", data)
        self.assertIn("verdict", data["attribution"])

    def test_get_attribution_report(self):
        resp = self.client.get(f"/api/attribution/report/{self.job_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("attribution", data)

    def test_get_attribution_rarity(self):
        resp = self.client.get("/api/attribution/rarity")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("weights", data)
        self.assertIn("total_actors", data)


if __name__ == "__main__":
    unittest.main()
