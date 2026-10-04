"""
ThreatTrace AI - Confidence Calibration & Epistemic Classification Module
Transforms raw model confidence scores into calibrated empirical probabilities via Platt scaling
and assigns standardized 4-tier epistemic tags (OBSERVED, RECONSTRUCTED, PREDICTED, INSUFFICIENT_EVIDENCE).
"""

import json
import math
from pathlib import Path
from enum import Enum
from typing import Dict, Any, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CALIBRATION_JSON_FILE = PROJECT_ROOT / "data" / "eval" / "calibration_results.json"


class EpistemicTier(str, Enum):
    OBSERVED = "OBSERVED"
    RECONSTRUCTED = "RECONSTRUCTED"
    PREDICTED = "PREDICTED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class ConfidenceCalibrator:
    """
    Empirical calibrator applying Platt scaling (logistic sigmoid regression):
    P_calibrated = sigmoid(a * logit(p) + b)
    """

    def __init__(self, a: float = 1.15, b: float = -0.35):
        self.a = a
        self.b = b
        self._loaded_from_eval = False
        self.load_parameters()

    def load_parameters(self):
        """Load fitted Platt scaling coefficients from benchmark evaluation cache if available."""
        if CALIBRATION_JSON_FILE.exists():
            try:
                with open(CALIBRATION_JSON_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    ps = data.get("platt_scaling_parameters", {})
                    if "a_slope" in ps and "b_intercept" in ps:
                        self.a = float(ps["a_slope"])
                        self.b = float(ps["b_intercept"])
                        self._loaded_from_eval = True
            except Exception:
                pass

    def calibrate(self, raw_confidence: float) -> float:
        """
        Calibrate a raw confidence score into an empirical probability.
        """
        if raw_confidence is None:
            return 0.50
        p = float(raw_confidence)
        p = min(max(p, 0.01), 0.99)

        # logit(p) = ln(p / (1 - p))
        logit_val = math.log(p / (1.0 - p))
        z = self.a * logit_val + self.b
        calibrated_p = 1.0 / (1.0 + math.exp(-z))

        # Clamp smoothly between 0.50 and 0.99
        return round(min(0.99, max(0.50, calibrated_p)), 4)

    def determine_epistemic_tier(
        self,
        match_source: Optional[str] = None,
        confidence: float = 0.85,
        threshold: float = 0.60
    ) -> Dict[str, Any]:
        """
        Determine the 4-tier epistemic classification and styling metadata for an artifact.
        """
        if confidence < threshold:
            return {
                "tier": EpistemicTier.INSUFFICIENT_EVIDENCE.value,
                "label": "Insufficient Evidence",
                "badge_variant": "secondary",
                "border_style": "dashed",
                "accent_color": "#64748b",
                "description": "Evidence falls below the minimum statistical confidence threshold."
            }

        source = (match_source or "").lower()
        if source in ("keyword_match", "explicit", "observed", "direct_ioc", "both"):
            return {
                "tier": EpistemicTier.OBSERVED.value,
                "label": "Observed / Verified",
                "badge_variant": "observed",
                "border_style": "solid",
                "accent_color": "#059669",
                "description": "Direct textual or cryptographic evidence explicitly verified in CTI document."
            }
        elif source in ("reconstructed", "graph_inferred", "campaign_link", "inferred"):
            return {
                "tier": EpistemicTier.RECONSTRUCTED.value,
                "label": "Reconstructed / Inferred",
                "badge_variant": "reconstructed",
                "border_style": "dashed",
                "accent_color": "#2563eb",
                "description": "Structural or associative tradecraft reconstructed via knowledge graph relationships."
            }
        else:
            return {
                "tier": EpistemicTier.PREDICTED.value,
                "label": "Predicted / Probabilistic",
                "badge_variant": "predicted",
                "border_style": "dotted",
                "accent_color": "#7c3aed",
                "description": "Dense semantic embedding or machine learning prediction."
            }

    def calibrate_technique_list(self, techniques: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Calibrate confidence and attach epistemic classification to all mapped techniques.
        """
        calibrated_list = []
        for t in techniques:
            item = dict(t)
            raw_conf = float(item.get("confidence", 0.85))
            cal_conf = self.calibrate(raw_conf)
            item["raw_confidence"] = raw_conf
            item["calibrated_confidence"] = cal_conf
            item["confidence"] = cal_conf  # Update canonical confidence field

            epistemic_meta = self.determine_epistemic_tier(
                match_source=item.get("match_source"),
                confidence=cal_conf
            )
            item["epistemic_tier"] = epistemic_meta["tier"]
            item["epistemic_label"] = epistemic_meta["label"]
            item["epistemic_meta"] = epistemic_meta
            calibrated_list.append(item)

        return calibrated_list


# Global Singleton Instance
_CALIBRATOR_INSTANCE: Optional[ConfidenceCalibrator] = None


def get_calibrator() -> ConfidenceCalibrator:
    """Return the global ConfidenceCalibrator singleton."""
    global _CALIBRATOR_INSTANCE
    if _CALIBRATOR_INSTANCE is None:
        _CALIBRATOR_INSTANCE = ConfidenceCalibrator()
    return _CALIBRATOR_INSTANCE


def get_global_calibrator() -> ConfidenceCalibrator:
    """Alias for get_calibrator."""
    return get_calibrator()


def calibrate_confidence(raw_confidence: float) -> float:
    """Helper function to calibrate confidence."""
    return get_calibrator().calibrate(raw_confidence)


def assign_epistemic_tier(match_source: Optional[str], confidence: float, threshold: float = 0.60) -> str:
    """Convenience helper to get the epistemic tier string."""
    calibrator = get_calibrator()
    return calibrator.determine_epistemic_tier(match_source, confidence, threshold)["tier"]


def compute_expected_calibration_error(confidences, labels, n_bins: int = 5):
    """
    Compute Expected Calibration Error (ECE) and return (ece, bins_data).
    """
    import numpy as np
    confidences = np.asarray(confidences, dtype=float)
    labels = np.asarray(labels, dtype=float)

    n_samples = len(confidences)
    if n_samples == 0:
        return 0.0, []

    bin_boundaries = np.linspace(0.0, 1.0, n_bins + 1)
    total_ece = 0.0
    bins_data = []

    for i in range(n_bins):
        low = bin_boundaries[i]
        high = bin_boundaries[i + 1]
        if i == n_bins - 1:
            mask = (confidences >= low) & (confidences <= high)
        else:
            mask = (confidences >= low) & (confidences < high)

        count = int(np.sum(mask))
        if count > 0:
            bin_conf = float(np.mean(confidences[mask]))
            bin_acc = float(np.mean(labels[mask]))
            gap = abs(bin_conf - bin_acc)
            weight = count / n_samples
            total_ece += weight * gap

            bins_data.append({
                "bin_low": low,
                "bin_high": high,
                "count": count,
                "mean_conf": bin_conf,
                "mean_acc": bin_acc,
                "gap": gap
            })

    return round(float(total_ece), 4), bins_data


def compute_brier_score(confidences, labels) -> float:
    """Compute Brier score (mean squared error between confidence and binary labels)."""
    import numpy as np
    confidences = np.asarray(confidences, dtype=float)
    labels = np.asarray(labels, dtype=float)
    if len(confidences) == 0:
        return 0.0
    return float(np.mean((confidences - labels) ** 2))
