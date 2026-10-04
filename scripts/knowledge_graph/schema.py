"""
ThreatTrace AI - Knowledge Graph Schema Definitions
Defines standardized node types, edge types, and property schemas for the
threat intelligence knowledge graph connecting CTI reports to MITRE ATT&CK.
"""

from enum import Enum
from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field


class NodeType(str, Enum):
    """Supported entity categories in the threat intelligence graph."""
    THREAT_ACTOR = "ThreatActor"
    CTI_REPORT = "CTIReport"
    TECHNIQUE = "Technique"
    MALWARE = "Malware"
    TOOL = "Tool"
    TARGET = "Target"
    VULNERABILITY = "Vulnerability"
    EVIDENCE = "Evidence"
    NOVEL_BEHAVIOUR = "NovelBehaviour"
    CAMPAIGN = "Campaign"


class EdgeType(str, Enum):
    """Standard relationship types connecting entities in the threat graph."""
    USES = "USES"                          # ThreatActor/Malware -> Technique / Tool
    DEPLOYS = "DEPLOYS"                    # ThreatActor -> Malware
    EXPLOITS = "EXPLOITS"                  # ThreatActor/Malware -> Vulnerability
    TARGETS = "TARGETS"                    # ThreatActor -> Target
    CONTAINS = "CONTAINS"                  # CTIReport -> Evidence / Vulnerability
    SUPPORTS = "SUPPORTS"                  # Evidence -> Technique
    ASSOCIATED_WITH = "ASSOCIATED_WITH"    # CTIReport -> ThreatActor
    SUBTECHNIQUE_OF = "SUBTECHNIQUE_OF"    # Technique -> Parent Technique
    SIMILAR_TO = "SIMILAR_TO"              # NovelBehaviour -> Technique / Actor / Malware
    OBSERVED_IN = "OBSERVED_IN"            # NovelBehaviour -> CTIReport
    RELATED_TO = "RELATED_TO"              # NovelBehaviour -> Campaign


# Visual style mapping for UI rendering
NODE_TYPE_STYLES = {
    NodeType.THREAT_ACTOR: {
        "color": "#e02424",        # Crimson
        "bgColor": "#fde8e8",
        "borderColor": "#f05252",
        "icon": "UserCheck",
        "shape": "diamond",
        "badge": "Threat Actor"
    },
    NodeType.CTI_REPORT: {
        "color": "#183D3D",        # Dark Teal
        "bgColor": "#EEF5F3",
        "borderColor": "#93B1A6",
        "icon": "FileText",
        "shape": "roundrectangle",
        "badge": "CTI Report"
    },
    NodeType.TECHNIQUE: {
        "color": "#d97706",        # Amber / Orange
        "bgColor": "#fef3c7",
        "borderColor": "#f59e0b",
        "icon": "Target",
        "shape": "rectangle",
        "badge": "ATT&CK Technique"
    },
    NodeType.MALWARE: {
        "color": "#7e22ce",        # Purple
        "bgColor": "#f3e8ff",
        "borderColor": "#a855f7",
        "icon": "Binary",
        "shape": "hexagon",
        "badge": "Malware"
    },
    NodeType.TOOL: {
        "color": "#0284c7",        # Sky Blue
        "bgColor": "#e0f2fe",
        "borderColor": "#38bdf8",
        "icon": "Wrench",
        "shape": "hexagon",
        "badge": "Tool"
    },
    NodeType.EVIDENCE: {
        "color": "#059669",        # Emerald Green
        "bgColor": "#d1fae5",
        "borderColor": "#34d399",
        "icon": "Search",
        "shape": "ellipse",
        "badge": "Evidence Excerpt"
    },
    NodeType.VULNERABILITY: {
        "color": "#dc2626",        # Red
        "bgColor": "#fee2e2",
        "borderColor": "#f87171",
        "icon": "AlertTriangle",
        "shape": "triangle",
        "badge": "CVE Vulnerability"
    },
    NodeType.TARGET: {
        "color": "#4b5563",        # Slate
        "bgColor": "#f3f4f6",
        "borderColor": "#9ca3af",
        "icon": "Globe",
        "shape": "octagon",
        "badge": "Target Sector"
    },
    NodeType.NOVEL_BEHAVIOUR: {
        "color": "#8b5cf6",        # Vivid Violet / Purple
        "bgColor": "#ede9fe",
        "borderColor": "#a78bfa",
        "icon": "AlertCircle",
        "shape": "hexagon",
        "badge": "Novel Behaviour"
    },
    NodeType.CAMPAIGN: {
        "color": "#0ea5e9",        # Cyan / Blue
        "bgColor": "#e0f2fe",
        "borderColor": "#38bdf8",
        "icon": "Flag",
        "shape": "roundrectangle",
        "badge": "Campaign"
    }
}
