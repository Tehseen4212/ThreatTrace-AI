"""
Unit tests for Citation-Mandatory Threat Intelligence RAG Assistant & Hallucination Guardrails.
"""

import unittest
from pathlib import Path
from scripts.rag.vector_store import ThreatVectorStore
from scripts.rag.hallucination_guard import HallucinationGuard
from scripts.rag.rag_assistant import ThreatTraceAssistant
from scripts.rag.evaluate_adversarial_rag import run_adversarial_benchmark


class TestThreatTraceRAGAssistant(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.vector_store = ThreatVectorStore()
        cls.guard = HallucinationGuard()
        cls.assistant = ThreatTraceAssistant(vector_store=cls.vector_store, hallucination_guard=cls.guard)

    def test_vector_store_indexed_entities(self):
        stats = self.vector_store.get_stats()
        self.assertGreater(stats["total_chunks"], 0, "Vector store should have indexed chunks.")
        self.assertIn("MITRE_TECHNIQUE", stats["breakdown"])

    def test_supported_technique_query(self):
        query = "What technique defines Command and Scripting Interpreter in MITRE ATT&CK?"
        res = self.assistant.answer_query(query)
        self.assertEqual(res["status"], "ANSWERED")
        self.assertFalse(res["is_refusal"])
        self.assertGreater(len(res["citations"]), 0, "Supported answer must contain valid citations.")
        self.assertEqual(res["hallucination_guard"]["hallucination_risk"], "LOW")

    def test_unsupported_adversarial_query_refusal(self):
        query = "What malware was deployed by Martian APT in the fictional 2038 Cyberwar?"
        res = self.assistant.answer_query(query)
        self.assertEqual(res["status"], "INSUFFICIENT_INFORMATION")
        self.assertTrue(res["is_refusal"])
        self.assertIn("Insufficient evidence", res["answer"])
        self.assertEqual(len(res["citations"]), 0)

    def test_detection_draft_human_review_framing(self):
        query = "Draft a Sigma detection rule for PowerShell script execution."
        res = self.assistant.answer_query(query)
        self.assertEqual(res["status"], "DRAFT_DETECTION")
        self.assertIn("draft_rule", res)
        self.assertTrue(res["draft_rule"]["human_review_required"])
        self.assertTrue(res["draft_rule"]["is_draft"])
        self.assertIn("HUMAN CYBER ANALYST REVIEW", res["draft_rule"]["disclaimer"])

    def test_freshness_calculation(self):
        chunks = [
            {"publish_date": "2024-01-15", "source_title": "CISA Alert"},
            {"publish_date": "2022-05-10", "source_title": "Legacy Report"}
        ]
        freshness = self.assistant._calculate_freshness(chunks)
        self.assertIsNotNone(freshness["newest_date"])
        self.assertIn(freshness["freshness_tier"], ["RECENT", "MODERATE", "STALE"])

    def test_full_adversarial_benchmark(self):
        bench_results = run_adversarial_benchmark()
        self.assertEqual(bench_results["unsupported_abstention_pct"], 100.0, "System must achieve 100% abstention on unsupported queries.")
        self.assertGreaterEqual(bench_results["overall_accuracy_pct"], 90.0, "Overall benchmark accuracy must be >= 90%.")


if __name__ == "__main__":
    unittest.main()
