"""
ThreatTrace AI - Attack Path Reconstruction Engine
Reconstructs ordered adversary attack paths from report-mapped MITRE ATT&CK techniques
using explicit textual sequence markers, text position flow, and kill-chain tactic progression.
Assigns 4-tier epistemic labels to transitions ('OBSERVED' vs 'RECONSTRUCTED').
"""

import re
from typing import Dict, Any, List, Optional, Tuple, Set

# Standard MITRE Enterprise ATT&CK 14 Tactics ordered by kill-chain progression
MITRE_TACTIC_ORDER = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact"
]

TACTIC_STAGE_MAP = {tactic: idx for idx, tactic in enumerate(MITRE_TACTIC_ORDER)}

# Explicit sequential and temporal regex cues in threat intelligence text
TEMPORAL_MARKERS = [
    (r"\b(?:first|initially|starting with|at the outset|stage 1|phase 1)\b", "initial"),
    (r"\b(?:then|followed by|subsequently|next|afterwards|thereafter|in turn)\b", "subsequent"),
    (r"\b(?:prior to|before|preceded by|leading up to)\b", "prior"),
    (r"\b(?:finally|ultimately|in the final stage|concluded with|culminating in)\b", "final"),
    (r"\b(?:later|after obtaining|once inside|after gaining access)\b", "lateral_or_c2")
]


class AttackPathReconstructor:
    """
    Reconstructs evidence-backed attack paths from mapped techniques in a CTI report.
    Guarantees that technique nodes are connected only when explicit or structural reasons exist.
    """

    def __init__(self):
        self.tactic_order = TACTIC_STAGE_MAP

    def _get_tactic_stage(self, tactic: Optional[str]) -> int:
        """Return integer order of a MITRE tactic (0-13), default 6 (defense-evasion) if unknown."""
        if not tactic:
            return 6
        norm = tactic.lower().replace(" ", "-").replace("_", "-")
        return self.tactic_order.get(norm, 6)

    def _find_text_offset(self, text: str, query: str) -> int:
        """Find the earliest character index where evidence or technique name appears."""
        if not text or not query:
            return 999999
        pos = text.lower().find(query.lower())
        return pos if pos != -1 else 999999

    def _detect_temporal_cue(self, snippet: str) -> Optional[str]:
        """Detect if an evidence snippet contains explicit sequence language."""
        if not snippet:
            return None
        text_lower = snippet.lower()
        for pattern, marker_type in TEMPORAL_MARKERS:
            if re.search(pattern, text_lower):
                return marker_type
        return None

    def reconstruct_path(
        self,
        techniques: List[Dict[str, Any]],
        report_text: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Reconstruct the ordered attack path DAG from a list of mapped techniques.
        
        Ordering Criteria:
        1. Explicit temporal marker in supporting evidence text.
        2. Text appearance offset within the document.
        3. Standard MITRE ATT&CK tactic kill-chain progression stage.
        """
        if not techniques:
            return {
                "nodes": [],
                "edges": [],
                "total_steps": 0,
                "observed_edges_count": 0,
                "reconstructed_edges_count": 0,
                "kill_chain_coverage": [],
                "verdict": "INSUFFICIENT_EVIDENCE",
                "summary": "No attack techniques available to reconstruct attack path."
            }

        # Deduplicate techniques by technique_id, keeping the highest confidence instance
        unique_techs: Dict[str, Dict[str, Any]] = {}
        for t in techniques:
            tid = t.get("technique_id")
            if not tid:
                continue
            if tid not in unique_techs or float(t.get("confidence", 0.8)) > float(unique_techs[tid].get("confidence", 0.8)):
                unique_techs[tid] = dict(t)

        tech_list = list(unique_techs.values())
        doc_text = report_text or ""

        # Step 1: Enrich each technique node with ordering metadata
        enriched_nodes = []
        for t in tech_list:
            tid = t.get("technique_id")
            tname = t.get("technique_name", "")
            tactic = t.get("tactic", "")
            evidence = t.get("evidence", "")
            conf = float(t.get("confidence", 0.85))

            tactic_stage = self._get_tactic_stage(tactic)
            text_pos = self._find_text_offset(doc_text, evidence or tname or tid)
            temporal_cue = self._detect_temporal_cue(evidence)

            enriched_nodes.append({
                "id": tid,
                "technique_id": tid,
                "technique_name": tname,
                "tactic": tactic,
                "tactic_stage": tactic_stage,
                "confidence": conf,
                "epistemic_tier": t.get("epistemic_tier", "OBSERVED" if t.get("match_source") in ("keyword_match", "both") else "PREDICTED"),
                "evidence": evidence,
                "reason": t.get("reason", ""),
                "match_source": t.get("match_source", "keyword_match"),
                "text_offset": text_pos,
                "temporal_cue": temporal_cue
            })

        # Step 2: Sort techniques along the attack progression
        # Primary sort: tactic kill-chain stage (unless explicit 'initial' temporal cue overrides)
        # Secondary sort: textual appearance offset
        # Tertiary sort: confidence descending
        def sort_key(node):
            stage = node["tactic_stage"]
            if node["temporal_cue"] == "initial":
                stage = -1
            elif node["temporal_cue"] == "final":
                stage = 99
            return (stage, node["text_offset"], -node["confidence"])

        sorted_nodes = sorted(enriched_nodes, key=sort_key)

        # Assign step indices
        for idx, node in enumerate(sorted_nodes):
            node["step_number"] = idx + 1

        # Step 3: Construct evidence-backed directed edges
        # Rules for valid transitions:
        # A) Explicit Temporal Edge: Both techniques in proximity with sequence words -> OBSERVED (solid)
        # B) Tactic Progression Edge: From earlier kill-chain stage to next available stage -> RECONSTRUCTED (dashed)
        # C) Subtechnique Edge: T1059 -> T1059.001 -> RECONSTRUCTED (dashed)
        # Reject invalid backwards jumps or disconnected arbitrary pairings.
        edges = []
        observed_count = 0
        reconstructed_count = 0

        for i in range(len(sorted_nodes) - 1):
            src = sorted_nodes[i]
            tgt = sorted_nodes[i + 1]

            src_id = src["id"]
            tgt_id = tgt["id"]
            src_stage = src["tactic_stage"]
            tgt_stage = tgt["tactic_stage"]

            # Edge Reason and Epistemic Tier Determination
            is_explicit_sequence = (
                src.get("temporal_cue") is not None or
                tgt.get("temporal_cue") in ("subsequent", "final", "lateral_or_c2") or
                (src.get("match_source") in ("keyword_match", "both") and tgt.get("match_source") in ("keyword_match", "both") and src["text_offset"] < tgt["text_offset"] < 999999)
            )

            # Subtechnique parent-child relationship check
            is_subtechnique = (
                src_id.split(".")[0] == tgt_id.split(".")[0] and ("." in src_id or "." in tgt_id)
            )

            if is_explicit_sequence:
                edge_tier = "OBSERVED"
                edge_style = "solid"
                edge_color = "#059669"  # Emerald
                reason = "Explicit sequence marker or chronological document narrative."
                observed_count += 1
            elif is_subtechnique:
                edge_tier = "RECONSTRUCTED"
                edge_style = "dashed"
                edge_color = "#2563eb"  # Royal Blue
                reason = "Hierarchical sub-technique execution relationship."
                reconstructed_count += 1
            elif tgt_stage >= src_stage:
                edge_tier = "RECONSTRUCTED"
                edge_style = "dashed"
                edge_color = "#2563eb"  # Royal Blue
                stage_diff = tgt_stage - src_stage
                reason = f"Kill-chain tactic progression ({src.get('tactic') or 'stage'} -> {tgt.get('tactic') or 'stage'})."
                reconstructed_count += 1
            else:
                # Disparate backwards tactic jump without explicit narrative evidence -> do not connect
                continue

            edges.append({
                "id": f"edge-{src_id}->{tgt_id}",
                "source": src_id,
                "target": tgt_id,
                "source_technique": src_id,
                "target_technique": tgt_id,
                "epistemic_tier": edge_tier,
                "style": edge_style,
                "color": edge_color,
                "reason": reason,
                "confidence": round(min(src["confidence"], tgt["confidence"]) * (0.95 if edge_tier == "OBSERVED" else 0.82), 4)
            })

        # Calculate kill-chain tactic coverage
        covered_tactics = list(dict.fromkeys([n["tactic"] for n in sorted_nodes if n.get("tactic")]))

        return {
            "nodes": sorted_nodes,
            "edges": edges,
            "total_steps": len(sorted_nodes),
            "observed_edges_count": observed_count,
            "reconstructed_edges_count": reconstructed_count,
            "kill_chain_coverage": covered_tactics,
            "verdict": "RECONSTRUCTED_PATH" if len(sorted_nodes) >= 2 else "SINGLE_STAGE",
            "summary": f"Reconstructed {len(sorted_nodes)}-step attack path with {observed_count} observed and {reconstructed_count} inferred tactic transitions spanning {len(covered_tactics)} kill-chain phases."
        }


# Singleton accessor
_RECONSTRUCTOR_INSTANCE = None

def get_path_reconstructor() -> AttackPathReconstructor:
    global _RECONSTRUCTOR_INSTANCE
    if _RECONSTRUCTOR_INSTANCE is None:
        _RECONSTRUCTOR_INSTANCE = AttackPathReconstructor()
    return _RECONSTRUCTOR_INSTANCE
