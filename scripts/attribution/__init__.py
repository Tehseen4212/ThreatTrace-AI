"""
ThreatTrace AI - Rarity-Weighted Threat Actor Fingerprinting & Probabilistic Attribution
"""

from .fingerprint_engine import (
    ThreatActorFingerprinter,
    get_fingerprint_engine,
    compute_attribution,
    get_technique_rarity_weights,
    AttributionVerdict
)

__all__ = [
    "ThreatActorFingerprinter",
    "get_fingerprint_engine",
    "compute_attribution",
    "get_technique_rarity_weights",
    "AttributionVerdict",
]
