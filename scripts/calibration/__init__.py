"""
ThreatTrace AI - Confidence Calibration & Epistemic Framework
"""

from .calibrator import (
    ConfidenceCalibrator,
    EpistemicTier,
    get_calibrator,
    get_global_calibrator,
    calibrate_confidence,
    assign_epistemic_tier,
    compute_expected_calibration_error,
    compute_brier_score
)

__all__ = [
    "ConfidenceCalibrator",
    "EpistemicTier",
    "get_calibrator",
    "get_global_calibrator",
    "calibrate_confidence",
    "assign_epistemic_tier",
    "compute_expected_calibration_error",
    "compute_brier_score"
]

