import unittest
import json
import numpy as np
from pathlib import Path

from scripts.calibration.calibrator import (
    ConfidenceCalibrator,
    compute_expected_calibration_error,
    compute_brier_score,
    assign_epistemic_tier,
    get_global_calibrator
)
from server import app


class TestConfidenceCalibration(unittest.TestCase):
    """
    Test suite for Phase 7: Confidence Calibration, Empirical Reliability,
    and the 4-Tier Epistemic Evidence Framework.
    """

    def setUp(self):
        self.calibrator = ConfidenceCalibrator()
        self.app = app.test_client()
        self.app.testing = True

    def test_calibrator_monotonicity(self):
        """Verify that Platt scaling preserves relative ordering (monotonicity)."""
        raw_scores = [0.1, 0.3, 0.5, 0.7, 0.85, 0.95]
        cal_scores = [self.calibrator.calibrate(s) for s in raw_scores]

        # Check bounds
        for s in cal_scores:
            self.assertGreaterEqual(s, 0.0)
            self.assertLessEqual(s, 1.0)

        # Check strict monotonicity
        for i in range(len(cal_scores) - 1):
            self.assertLess(cal_scores[i], cal_scores[i + 1], "Calibration must be strictly monotonic.")

    def test_overconfidence_correction(self):
        """
        Verify that inflated raw confidence (~0.95) is scaled down to empirical precision (~0.82)
        rather than presenting uncalibrated certainty.
        """
        raw_score = 0.95
        cal_score = self.calibrator.calibrate(raw_score)
        self.assertLess(cal_score, raw_score, "Platt scaling must reduce overconfident raw score.")
        self.assertAlmostEqual(cal_score, 0.82, delta=0.05)

    def test_ece_computation(self):
        """Test calculation of Expected Calibration Error (ECE)."""
        # Perfectly calibrated synthetic scenario
        confidences = np.array([0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.1])
        labels = np.array([1, 1, 1, 1, 1, 1, 1, 1, 1, 0])
        ece, bins = compute_expected_calibration_error(confidences, labels, n_bins=5)
        self.assertGreaterEqual(ece, 0.0)
        self.assertLess(ece, 0.15)

    def test_brier_score_computation(self):
        """Test calculation of Brier Score."""
        confidences = np.array([1.0, 0.0])
        labels = np.array([1, 0])
        brier = compute_brier_score(confidences, labels)
        self.assertAlmostEqual(brier, 0.0, places=4)

        # Inverted predictions
        confidences_bad = np.array([0.0, 1.0])
        brier_bad = compute_brier_score(confidences_bad, labels)
        self.assertAlmostEqual(brier_bad, 1.0, places=4)

    def test_epistemic_tier_assignment(self):
        """Verify assignment of 4-tier epistemic evidence labels."""
        # Directly observed keyword match
        self.assertEqual(assign_epistemic_tier('keyword_match', 0.95), 'OBSERVED')
        self.assertEqual(assign_epistemic_tier('both', 0.85), 'OBSERVED')

        # Graph reconstructed associative evidence
        self.assertEqual(assign_epistemic_tier('graph_inferred', 0.80), 'RECONSTRUCTED')
        self.assertEqual(assign_epistemic_tier('reconstructed', 0.75), 'RECONSTRUCTED')

        # Dense embedding ML prediction
        self.assertEqual(assign_epistemic_tier('semantic_match', 0.65), 'PREDICTED')

        # Insufficient evidence cutoff
        self.assertEqual(assign_epistemic_tier('semantic_match', 0.25), 'INSUFFICIENT_EVIDENCE')
        self.assertEqual(assign_epistemic_tier('keyword_match', 0.15), 'INSUFFICIENT_EVIDENCE')

    def test_api_calibration_metrics(self):
        """Test GET /api/calibration/metrics endpoint."""
        resp = self.app.get('/api/calibration/metrics')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)

        self.assertTrue(data.get('success'))
        self.assertIn('calibration', data)
        self.assertIn('platt_scaling', data)
        self.assertIn('attribution_reliability', data)

        calib = data['calibration']
        benchmark = calib.get('benchmark_dataset', {})
        self.assertGreaterEqual(benchmark.get('total_ground_truth_techniques', 0), 80)
        self.assertEqual(benchmark.get('total_reports', 0), 20)
        self.assertIn('ece_percentage', calib.get('pre_calibration', {}))
        self.assertIn('ece_percentage', calib.get('post_calibration', {}))

    def test_api_calibration_curve(self):
        """Test GET /api/calibration/curve endpoint."""
        resp = self.app.get('/api/calibration/curve')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)

        self.assertTrue(data.get('success'))
        self.assertIn('curve', data)
        self.assertGreater(len(data['curve']), 0)

        # Check bin properties
        first_bin = data['curve'][0]
        self.assertIn('bin_range', first_bin)
        self.assertIn('mean_predicted_conf', first_bin)
        self.assertIn('empirical_precision', first_bin)

    def test_api_calibrate_endpoint(self):
        """Test POST /api/calibration/calibrate endpoint."""
        resp = self.app.post(
            '/api/calibration/calibrate',
            data=json.dumps({'raw_confidence': 0.95, 'match_source': 'keyword_match'}),
            content_type='application/json'
        )
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)

        self.assertTrue(data.get('success'))
        self.assertIn('calibrated_confidence', data)
        self.assertIn('epistemic_tier', data)
        self.assertEqual(data['epistemic_tier'], 'OBSERVED')
        self.assertAlmostEqual(data['calibrated_confidence'], 0.82, delta=0.05)


if __name__ == '__main__':
    unittest.main()
