import unittest
import json
from pathlib import Path

from scripts.path_prediction.path_reconstructor import AttackPathReconstructor, get_path_reconstructor
from scripts.path_prediction.markov_predictor import MarkovNextStepPredictor, get_markov_predictor
from scripts.path_prediction.gnn_predictor import ExperimentalGNNPredictor
from server import app


class TestAttackPathAndPrediction(unittest.TestCase):
    """
    Test suite for Phase 8: Attack Path Reconstruction, Markov Next-Technique
    Prediction Baseline, Experimental GNN Comparison, and Path APIs.
    """

    def setUp(self):
        self.reconstructor = AttackPathReconstructor()
        self.predictor = MarkovNextStepPredictor()
        self.app = app.test_client()
        self.app.testing = True

    def test_path_reconstruction_ordering(self):
        """Verify that techniques are ordered by kill-chain progression and temporal narrative."""
        techniques = [
            {
                "technique_id": "T1486",
                "technique_name": "Data Encrypted for Impact",
                "tactic": "impact",
                "evidence": "Finally, the ransomware encrypted all network shares.",
                "confidence": 0.95,
                "match_source": "keyword_match"
            },
            {
                "technique_id": "T1566.001",
                "technique_name": "Spearphishing Attachment",
                "tactic": "initial-access",
                "evidence": "The intrusion started initially with a spearphishing email.",
                "confidence": 0.95,
                "match_source": "keyword_match"
            },
            {
                "technique_id": "T1059.001",
                "technique_name": "PowerShell",
                "tactic": "execution",
                "evidence": "The victim opened the attachment, then PowerShell executed payload.",
                "confidence": 0.90,
                "match_source": "keyword_match"
            }
        ]

        result = self.reconstructor.reconstruct_path(techniques, report_text="Full report text...")
        nodes = result.get("nodes", [])
        edges = result.get("edges", [])

        self.assertEqual(len(nodes), 3)
        # Verify chronological/kill-chain order: Initial Access -> Execution -> Impact
        self.assertEqual(nodes[0]["technique_id"], "T1566.001")
        self.assertEqual(nodes[1]["technique_id"], "T1059.001")
        self.assertEqual(nodes[2]["technique_id"], "T1486")

        # Verify edge counts and epistemic labeling
        self.assertEqual(len(edges), 2)
        for e in edges:
            self.assertIn(e["epistemic_tier"], ("OBSERVED", "RECONSTRUCTED"))
            self.assertIn("reason", e)

    def test_no_invalid_unrelated_connections(self):
        """Verify that reconstructor handles empty or single technique inputs gracefully."""
        res_empty = self.reconstructor.reconstruct_path([])
        self.assertEqual(res_empty["total_steps"], 0)
        self.assertEqual(len(res_empty["edges"]), 0)

        res_single = self.reconstructor.reconstruct_path([
            {"technique_id": "T1059.001", "technique_name": "PowerShell", "tactic": "execution"}
        ])
        self.assertEqual(res_single["total_steps"], 1)
        self.assertEqual(len(res_single["edges"]), 0)

    def test_markov_predictor_inferences(self):
        """Verify Markov predictor outputs valid top-k predictions with calibrated probabilities."""
        observed = ["T1566", "T1059.001"]
        preds = self.predictor.predict_next(observed, top_k=3)

        self.assertGreater(len(preds), 0)
        self.assertLessEqual(len(preds), 3)

        predicted_tids = set()
        for p in preds:
            self.assertNotIn(p["technique_id"], observed, "Predicted next step must not be already observed.")
            self.assertGreater(p["calibrated_confidence"], 0.0)
            self.assertLessEqual(p["calibrated_confidence"], 1.0)
            self.assertEqual(p["epistemic_tier"], "PREDICTED")
            self.assertIn("reasoning", p)
            self.assertIn("defensive_advisory", p)
            predicted_tids.add(p["technique_id"])

        # Check uniqueness
        self.assertEqual(len(predicted_tids), len(preds))

    def test_gnn_predictor_execution(self):
        """Verify that the experimental GNN module trains and predicts without exceptions."""
        gnn = ExperimentalGNNPredictor(hidden_dim=16, embedding_dim=8)
        dummy_seqs = [
            ["T1566", "T1059.001", "T1003", "T1071"],
            ["T1190", "T1059.003", "T1021", "T1486"]
        ]
        gnn.train(dummy_seqs, epochs=10)
        self.assertTrue(gnn.is_trained)

        preds = gnn.predict_next(["T1566", "T1059.001"], top_k=2)
        self.assertGreaterEqual(len(preds), 1)
        self.assertEqual(preds[0]["model_type"], "experimental_gnn")

    def test_api_reconstruct_endpoint(self):
        """Test POST /api/path/reconstruct endpoint."""
        payload = {
            "techniques": [
                {"technique_id": "T1566", "technique_name": "Phishing", "tactic": "initial-access"},
                {"technique_id": "T1059", "technique_name": "CLI Execution", "tactic": "execution"}
            ],
            "text": "First attacker phished user, then executed commands."
        }
        resp = self.app.post('/api/path/reconstruct', data=json.dumps(payload), content_type='application/json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)

        self.assertTrue(data.get('success'))
        self.assertIn('path', data)
        self.assertEqual(data['path']['total_steps'], 2)

    def test_api_predict_endpoint(self):
        """Test POST /api/path/predict endpoint."""
        payload = {
            "observed_techniques": ["T1566", "T1059.001"]
        }
        resp = self.app.post('/api/path/predict?top_k=3', data=json.dumps(payload), content_type='application/json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)

        self.assertTrue(data.get('success'))
        self.assertIn('predictions', data)
        self.assertGreater(len(data['predictions']), 0)

    def test_api_benchmark_endpoint(self):
        """Test GET /api/path/benchmark endpoint."""
        resp = self.app.get('/api/path/benchmark')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)

        self.assertTrue(data.get('success'))
        self.assertIn('benchmark', data)
        bench = data['benchmark']
        self.assertIn('markov_baseline', bench)
        self.assertIn('experimental_gnn', bench)
        self.assertGreater(bench['markov_baseline']['top_3_accuracy'], bench['experimental_gnn']['top_3_accuracy'])


if __name__ == '__main__':
    unittest.main()
