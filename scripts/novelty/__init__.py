"""
ThreatTrace AI - Phase 13 Novel Behaviour Detection & Analyst Investigation Module
"""

from .schema import (
    FindingClassification,
    AnalystInvestigationStatus,
    SimilarIntelligenceItem,
    NoveltyFinding
)
from .novelty_engine import (
    NoveltyDetectionEngine,
    get_novelty_engine
)

__all__ = [
    "FindingClassification",
    "AnalystInvestigationStatus",
    "SimilarIntelligenceItem",
    "NoveltyFinding",
    "NoveltyDetectionEngine",
    "get_novelty_engine"
]
