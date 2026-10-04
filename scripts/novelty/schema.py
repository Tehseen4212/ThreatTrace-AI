"""
ThreatTrace AI - Novel / Unknown Behaviour Schema Definitions (Phase 13)
Defines standardized data models, enums, and structures for detected novel attack behaviours,
similarity retrieval results, and human analyst investigation states.
"""

from enum import Enum
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone


class FindingClassification(str, Enum):
    """Primary triage status for an extracted behavioural evidence span."""
    KNOWN_BEHAVIOUR = "KNOWN_BEHAVIOUR"
    POTENTIALLY_NOVEL_BEHAVIOUR = "POTENTIALLY_NOVEL_BEHAVIOUR"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class AnalystInvestigationStatus(str, Enum):
    """Human-in-the-loop analyst review and validation states."""
    UNDER_INVESTIGATION = "UNDER_INVESTIGATION"
    RELATED_TO_KNOWN_TECHNIQUE = "RELATED_TO_KNOWN_TECHNIQUE"
    POTENTIALLY_NEW_TECHNIQUE = "POTENTIALLY_NEW_TECHNIQUE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    VALIDATED_AS_KNOWN_BEHAVIOUR = "VALIDATED_AS_KNOWN_BEHAVIOUR"


@dataclass
class SimilarIntelligenceItem:
    """Individual entity retrieved via multi-hop similarity search."""
    type: str                               # technique | report | actor | malware | tool | campaign | vulnerability
    id: Optional[str] = None                # T1055 | RPT-001 | G0016 | S0002 | CVE-2020-1472
    name: str = ""                          # Process Injection | Cozy Bear | SUNBURST
    similarity: float = 0.0                 # 0.0 to 1.0 cosine / composite similarity
    reason: str = ""                        # Grounded explanation of similarity
    source: str = ""                        # MITRE ATT&CK | Mandiant | CISA KEV
    evidence: Optional[str] = None          # Supporting excerpt or matched text
    details: Dict[str, Any] = field(default_factory=dict) # Extra metadata (e.g. tactic, date, aliases)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NoveltyFinding:
    """Standardized finding container for an unmapped or weakly mapped attacker behaviour."""
    finding_id: str
    status: str                             # FindingClassification value
    observed_behaviour: str                 # Extracted core behavioural sentence/span
    evidence: str                           # Contextual evidence excerpt
    source_report: str                      # Report title or ID
    novelty_score: float                    # 0.0 to 1.0 (higher = more distant from known ATT&CK)
    evidence_confidence: float              # 0.0 to 1.0 extraction / action quality
    best_mitre_match: Optional[Dict[str, Any]] = None # Closest MITRE technique if any
    similar_intelligence: List[Dict[str, Any]] = field(default_factory=list)
    analyst_status: str = AnalystInvestigationStatus.UNDER_INVESTIGATION.value
    analyst_notes: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
