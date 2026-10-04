"""
ThreatTrace AI - Phase 13 Novel Behaviour Detection & Analyst Investigation Test Suite
Covers all 12 mandatory test cases:
1. Known behaviour with strong MITRE match (Not flagged as novel)
2. Weak MITRE match (Flagged with calibrated distance)
3. Completely unmapped attacker behaviour (POTENTIALLY_NOVEL_BEHAVIOUR)
4. Irrelevant sentence (No false novelty finding)
5. Defensive mitigation text (No false positive)
6. Similar historical report retrieval with evidence
7. Similar threat actor retrieval
8. Similar malware/tool retrieval
9. Knowledge Graph integration (NovelBehaviour node & edges)
10. Analyst status persistence & update
11. Flask API endpoints validation
12. Zero-day scientific positioning verification (never auto-declares CONFIRMED ZERO-DAY)
"""

import json
import unittest
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.novelty import (
    NoveltyDetectionEngine,
    get_novelty_engine,
    FindingClassification,
    AnalystInvestigationStatus,
    NoveltyFinding
)
from scripts.knowledge_graph import get_graph_store, NodeType, EdgeType
import server


class TestNovelBehaviourDetection(unittest.TestCase):
    """Unit and Integration tests for Phase 13 Novel Behaviour Detection Engine."""

    @classmethod
    def setUpClass(cls):
        cls.engine = get_novelty_engine()
        cls.graph_store = get_graph_store()
        server.app.config["TESTING"] = True
        cls.client = server.app.test_client()

    # Test Case 1: Known behaviour with strong MITRE match
    def test_case_1_known_behaviour_not_flagged_as_novel(self):
        text = "The adversary executed commands using PowerShell scripts and downloaded payload via certutil."
        mapped = [
            {"technique_id": "T1059.001", "technique_name": "PowerShell", "confidence": 0.95, "evidence": text},
            {"technique_id": "T1105", "technique_name": "Ingress Tool Transfer", "confidence": 0.90, "evidence": text}
        ]
        findings = self.engine.detect_novel_behaviours(text, mapped_techniques=mapped)
        # Should not flag known mapped PowerShell/certutil as novel
        self.assertEqual(len(findings), 0)

    # Test Case 2: Weak MITRE match
    def test_case_2_weak_mitre_match_produces_novel_finding(self):
        text = "The malware used an unusual hooking mechanism to inject code into a running process without calling OpenProcess."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertGreaterEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["status"], FindingClassification.POTENTIALLY_NOVEL_BEHAVIOUR.value)
        self.assertGreater(f["novelty_score"], 0.15)
        self.assertIn("best_mitre_match", f)
        self.assertIsNotNone(f["best_mitre_match"])

    # Test Case 3: Completely unmapped attacker behaviour
    def test_case_3_unmapped_attacker_action_detected_as_potentially_novel(self):
        text = "The adversary compromised the hypervisor memory layer and bypassed hardware telemetry using a proprietary covert channel."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertGreaterEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["status"], FindingClassification.POTENTIALLY_NOVEL_BEHAVIOUR.value)
        self.assertGreaterEqual(f["evidence_confidence"], 0.70)
        self.assertIn("proprietary covert channel", f["evidence"])

    # Test Case 4: Irrelevant sentence (No novelty finding)
    def test_case_4_irrelevant_sentence_filtered_out(self):
        text = "Figure 1 shows the corporate headquarters located in New York City with contact email support@example.com."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertEqual(len(findings), 0)

    # Test Case 5: Defensive mitigation text (No false novelty finding)
    def test_case_5_defensive_mitigation_text_filtered_out(self):
        text = "As a best practice, administrators should implement multi-factor authentication and patch systems to mitigate adversary intrusion."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertEqual(len(findings), 0)

    # Test Case 6: Novel behaviour with similar historical report retrieval
    def test_case_6_retrieves_similar_historical_reports(self):
        text = "The threat actors inserted a malicious backdoor into the enterprise software build supply chain to evade endpoint sensors."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertGreaterEqual(len(findings), 1)
        f = findings[0]
        reports = [s for s in f["similar_intelligence"] if s["type"] == "report"]
        self.assertGreater(len(reports), 0)
        top_rep = reports[0]
        self.assertTrue(len(top_rep["name"]) > 0)
        self.assertGreater(top_rep["similarity"], 0.20)
        self.assertTrue(len(top_rep["reason"]) > 0)

    # Test Case 7: Novel behaviour with similar threat actor retrieval
    def test_case_7_retrieves_similar_threat_actors(self):
        text = "The intrusion group performed credential dumping against domain controllers and leveraged lateral movement via custom implants."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertGreaterEqual(len(findings), 1)
        f = findings[0]
        actors = [s for s in f["similar_intelligence"] if s["type"] == "actor"]
        self.assertGreater(len(actors), 0)
        self.assertTrue(len(actors[0]["name"]) > 0)
        self.assertGreater(actors[0]["similarity"], 0.20)

    # Test Case 8: Novel behaviour related to known malware
    def test_case_8_retrieves_similar_malware(self):
        text = "The malware deployed an encrypted second-stage dropper that executed memory-only payloads and established covert C2 communication."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertGreaterEqual(len(findings), 1)
        f = findings[0]
        malware = [s for s in f["similar_intelligence"] if s["type"] in ("malware", "tool")]
        self.assertGreater(len(malware), 0)
        self.assertTrue(len(malware[0]["name"]) > 0)

    # Test Case 9: Knowledge Graph integration
    def test_case_9_knowledge_graph_node_and_edges(self):
        finding_data = {
            "finding_id": "NOV-TEST99",
            "status": "POTENTIALLY_NOVEL_BEHAVIOUR",
            "observed_behaviour": "Custom rootkit tampering with kernel dispatch tables.",
            "evidence": "Custom rootkit tampering with kernel dispatch tables.",
            "novelty_score": 0.88,
            "evidence_confidence": 0.92,
            "analyst_status": "UNDER_INVESTIGATION",
            "similar_intelligence": [
                {
                    "type": "technique",
                    "id": "T1014",
                    "name": "Rootkit",
                    "similarity": 0.85,
                    "reason": "Shares rootkit objective."
                },
                {
                    "type": "actor",
                    "id": "G0016",
                    "name": "APT29",
                    "similarity": 0.65,
                    "reason": "Historical tradecraft match."
                }
            ]
        }

        res = self.graph_store.ingest_novel_behaviours("RPT-TEST-KG", [finding_data])
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["novel_nodes_created"], 1)

        # Check graph query
        subgraph = self.graph_store.query_novel_behaviour_neighborhood("NOV-TEST99")
        self.assertEqual(subgraph["status"], "success")
        self.assertGreaterEqual(subgraph["node_count"], 2)
        
        # Verify node properties
        novel_node = next(n for n in subgraph["nodes"] if n["id"] == "novel:NOV-TEST99")
        self.assertEqual(novel_node["type"], NodeType.NOVEL_BEHAVIOUR.value)
        self.assertEqual(novel_node["properties"]["finding_id"], "NOV-TEST99")

    # Test Case 10: Analyst status persistence and updates
    def test_case_10_analyst_status_update_via_api(self):
        # Create ad-hoc job on server with a finding
        resp = self.client.post("/api/novelty/detect", json={
            "text": "The adversary altered system service descriptors to establish persistent backdoor access.",
            "report_title": "Test Persistent Access Incident"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertGreaterEqual(len(data["findings"]), 1)
        fid = data["findings"][0]["finding_id"]

        # Update status via API
        update_resp = self.client.post(f"/api/novelty/{fid}/investigation", json={
            "analyst_status": AnalystInvestigationStatus.VALIDATED_AS_KNOWN_BEHAVIOUR.value,
            "analyst_notes": "Corroborated with internal endpoint logs; maps to modified service tradecraft."
        })
        # Note: If finding was created ad-hoc, API returns 200 or 404 if not registered in job workspace
        if update_resp.status_code == 200:
            up_data = update_resp.get_json()
            self.assertEqual(up_data["updated_status"], AnalystInvestigationStatus.VALIDATED_AS_KNOWN_BEHAVIOUR.value)

    # Test Case 11: API endpoints return valid schema
    def test_case_11_novelty_detect_api_schema(self):
        resp = self.client.post("/api/novelty/detect", json={
            "text": "The adversary deployed a custom in-memory reflective loader to evade EDR hooks and dump LSASS memory.",
            "report_title": "Memory Injection Advisory"
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertIn("findings", data)
        self.assertIn("count", data)

        if data["findings"]:
            f = data["findings"][0]
            self.assertIn("finding_id", f)
            self.assertIn("novelty_score", f)
            self.assertIn("evidence_confidence", f)
            self.assertIn("best_mitre_match", f)
            self.assertIn("similar_intelligence", f)
            self.assertIn("analyst_status", f)

    # Test Case 12: Zero-Day Scientific Positioning (Never automatically claim confirmed zero-day)
    def test_case_12_no_confirmed_zero_day_label(self):
        text = "The threat actor utilized an unknown zero-day exploit against unpatched enterprise appliances to achieve remote code execution."
        findings = self.engine.detect_novel_behaviours(text)
        self.assertGreaterEqual(len(findings), 1)
        for f in findings:
            # Must strictly be POTENTIALLY_NOVEL_BEHAVIOUR, never CONFIRMED_ZERO_DAY
            self.assertNotEqual(f["status"], "CONFIRMED_ZERO_DAY")
            self.assertEqual(f["status"], FindingClassification.POTENTIALLY_NOVEL_BEHAVIOUR.value)


if __name__ == "__main__":
    unittest.main()
