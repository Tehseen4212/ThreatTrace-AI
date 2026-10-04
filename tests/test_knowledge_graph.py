"""
Unit and integration tests for ThreatTrace AI Threat Intelligence Knowledge Graph
and Graph Query REST API endpoints.
"""

import unittest
import json
from server import app, JOBS_DIR, save_job_state
from scripts.knowledge_graph import (
    get_graph_store,
    ThreatKnowledgeGraph,
    NodeType,
    EdgeType
)

SAMPLE_CTI_REPORT = {
    "report_id": "RPT-SANDWORM-TEST",
    "report_title": "Sandworm Disruption of Energy Infrastructure",
    "source_name": "Mandiant Threat Intelligence",
    "source_url": "https://mandiant.com/sandworm-energy",
    "published_date": "2024-02-10",
    "threat_actors": [
        {"name": "Sandworm Team", "mitre_group_id": "G0034", "aliases": ["TeleBots", "Voodoo Bear"]}
    ],
    "attack_techniques": [
        {
            "technique_id": "T1059.001",
            "technique_name": "PowerShell",
            "tactic": "Execution",
            "confidence": 0.94,
            "match_source": "both",
            "reason": "Corroborated keyword and semantic match",
            "evidence": "Executed malicious PowerShell scripts to compromise domain controller."
        },
        {
            "technique_id": "T1021.001",
            "technique_name": "Remote Desktop Protocol",
            "tactic": "Lateral Movement",
            "confidence": 0.85,
            "match_source": "keyword_match",
            "reason": "Direct keyword match with lateral movement context",
            "evidence": "Adversaries traversed hosts via Remote Desktop Protocol."
        }
    ],
    "notes": "Targeted ICS relays and exploited CVE-2023-38831."
}


class TestKnowledgeGraph(unittest.TestCase):
    """Test suite for NetworkX-based Threat Intelligence Knowledge Graph."""

    def setUp(self):
        self.kg = ThreatKnowledgeGraph()
        self.kg.initialize()

    def test_mitre_graph_initialization(self):
        """Verify MITRE baseline nodes and relationships are properly pre-loaded."""
        stats = self.kg.get_graph_stats()
        self.assertGreater(stats["total_nodes"], 1000)
        self.assertGreater(stats["total_edges"], 5000)

        # Check node types
        nodes_by_type = stats["nodes_by_type"]
        self.assertIn(NodeType.THREAT_ACTOR.value, nodes_by_type)
        self.assertIn(NodeType.TECHNIQUE.value, nodes_by_type)
        self.assertIn(NodeType.MALWARE.value, nodes_by_type)
        self.assertIn(NodeType.TOOL.value, nodes_by_type)

        # Check known technique node
        self.assertTrue(self.kg.graph.has_node("technique:T1059.001"))
        tech_data = self.kg.graph.nodes["technique:T1059.001"]
        self.assertEqual(tech_data["technique_id"], "T1059.001")
        self.assertIn("execution", [t.lower() for t in tech_data.get("tactics", [])])

    def test_cti_report_ingestion(self):
        """Verify CTI report ingestion properly constructs entities and typed edges."""
        res = self.kg.ingest_cti_report(SAMPLE_CTI_REPORT, job_id="test-job-graph-001")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["evidence_nodes_created"], 2)
        self.assertEqual(res["technique_links_created"], 2)
        self.assertEqual(res["vulnerabilities_found"], 1)

        # 1. Check CTIReport node
        rep_node = "report:RPT-SANDWORM-TEST"
        self.assertTrue(self.kg.graph.has_node(rep_node))
        rep_data = self.kg.graph.nodes[rep_node]
        self.assertEqual(rep_data["report_title"], SAMPLE_CTI_REPORT["report_title"])

        # 2. Check Evidence nodes connected to CTIReport
        out_edges = list(self.kg.graph.out_edges(rep_node, data=True))
        edge_types = [d.get("edge_type") for _, _, d in out_edges]
        self.assertIn(EdgeType.CONTAINS.value, edge_types)
        self.assertIn(EdgeType.ASSOCIATED_WITH.value, edge_types)

        # 3. Check Evidence --SUPPORTS--> Technique
        ev_nodes = [v for _, v, d in out_edges if d.get("edge_type") == EdgeType.CONTAINS.value and "evidence:" in v]
        self.assertEqual(len(ev_nodes), 2)
        for ev in ev_nodes:
            ev_out = list(self.kg.graph.out_edges(ev, data=True))
            self.assertTrue(any(d.get("edge_type") == EdgeType.SUPPORTS.value for _, _, d in ev_out))

        # 4. Check Vulnerability Node CVE-2023-38831
        self.assertTrue(self.kg.graph.has_node("vuln:CVE-2023-38831"))

    def test_idempotent_ingestion(self):
        """Verify ingesting the same report twice updates/preserves without duplicating nodes."""
        self.kg.ingest_cti_report(SAMPLE_CTI_REPORT, job_id="test-job-graph-001")
        count_after_first = self.kg.graph.number_of_nodes()

        # Ingest again
        self.kg.ingest_cti_report(SAMPLE_CTI_REPORT, job_id="test-job-graph-001")
        count_after_second = self.kg.graph.number_of_nodes()

        self.assertEqual(count_after_first, count_after_second)

    def test_query_report_neighborhood(self):
        """Verify neighborhood query extracts subgraph for an ingested report."""
        self.kg.ingest_cti_report(SAMPLE_CTI_REPORT, job_id="test-job-graph-001")
        subgraph = self.kg.query_report_neighborhood("RPT-SANDWORM-TEST", depth=2)
        self.assertEqual(subgraph["status"], "success")
        self.assertGreater(subgraph["node_count"], 4)
        self.assertGreater(subgraph["edge_count"], 4)

        node_types = {n["type"] for n in subgraph["nodes"]}
        self.assertIn(NodeType.CTI_REPORT.value, node_types)
        self.assertIn(NodeType.EVIDENCE.value, node_types)
        self.assertIn(NodeType.TECHNIQUE.value, node_types)

    def test_query_actor_techniques(self):
        """Verify query returns techniques used by a threat actor."""
        subgraph = self.kg.query_actor_techniques("Sandworm Team")
        self.assertEqual(subgraph["status"], "success")
        self.assertGreater(subgraph["node_count"], 1)
        self.assertGreater(subgraph["edge_count"], 1)

    def test_query_technique_reports(self):
        """Verify query returns reports supporting a given technique."""
        self.kg.ingest_cti_report(SAMPLE_CTI_REPORT, job_id="test-job-graph-001")
        subgraph = self.kg.query_technique_reports("T1059.001")
        self.assertEqual(subgraph["status"], "success")
        self.assertGreater(subgraph["node_count"], 1)


class TestGraphAPIEndpoints(unittest.TestCase):
    """Test REST API routes for graph querying and stats."""

    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

        # Ensure global graph store has sample report ingested
        get_graph_store().ingest_cti_report(SAMPLE_CTI_REPORT, job_id="graph-api-job-001")

        self.job_id = "graph-api-job-001"
        self.job_dir = JOBS_DIR / self.job_id
        self.job_dir.mkdir(parents=True, exist_ok=True)
        save_job_state(self.job_id, self.job_dir, {
            "job_id": self.job_id,
            "filename": "sandworm.pdf",
            "status": "completed",
            "stage": "completed",
            "report": SAMPLE_CTI_REPORT
        })

    def tearDown(self):
        import shutil
        if self.job_dir.exists():
            shutil.rmtree(self.job_dir, ignore_errors=True)

    def test_get_graph_stats(self):
        resp = self.client.get("/api/graph/stats")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("total_nodes", data)
        self.assertIn("total_edges", data)

    def test_get_graph_query_report_neighborhood(self):
        resp = self.client.get(f"/api/graph/query?type=report_neighborhood&report_id={SAMPLE_CTI_REPORT['report_id']}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertIn("nodes", data)
        self.assertIn("edges", data)

    def test_get_graph_query_actor_techniques(self):
        resp = self.client.get("/api/graph/query?type=actor_techniques&actor=APT28")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")

    def test_get_graph_report_convenience_endpoint(self):
        resp = self.client.get(f"/api/graph/report/{self.job_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "success")
        self.assertGreater(data["node_count"], 0)


if __name__ == "__main__":
    unittest.main()
