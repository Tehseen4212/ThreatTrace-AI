"""
ThreatTrace AI - In-Memory Threat Intelligence Knowledge Graph Store
Built on NetworkX to integrate pre-loaded MITRE Enterprise ATT&CK baseline knowledge
with dynamically ingested CTI analysis reports, evidence nodes, and threat actors.
"""

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Set, Tuple

import networkx as nx

from .schema import NodeType, EdgeType, NODE_TYPE_STYLES

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
STIX_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "mitre" / "enterprise-attack.json"
TECHNIQUES_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "techniques.csv"
THREAT_GROUPS_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "threat_groups.csv"
SOFTWARE_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "software.csv"


class ThreatKnowledgeGraph:
    """
    Thread-safe knowledge graph encapsulating MITRE ATT&CK ground truth
    and ingested CTI reports.
    """

    def __init__(self):
        self.graph = nx.MultiDiGraph()
        self._lock = threading.RLock()
        self._initialized = False
        self._stix_id_map: Dict[str, str] = {}  # stix_id -> graph_node_id
        self._name_lookup: Dict[str, str] = {}   # alias/name_lower -> graph_node_id

    def initialize(self, force: bool = False):
        """Load MITRE baseline ontology from STIX / CSV files into NetworkX graph."""
        with self._lock:
            if self._initialized and not force:
                return

            t0 = time.time()
            self.graph.clear()
            self._stix_id_map.clear()
            self._name_lookup.clear()

            if STIX_RAW_PATH.exists():
                self._load_from_stix_bundle(STIX_RAW_PATH)
            else:
                self._load_from_processed_csvs()

            self._initialized = True
            duration = time.time() - t0
            print(f"[KnowledgeGraph] Initialized {self.graph.number_of_nodes()} nodes and {self.graph.number_of_edges()} edges in {duration:.2f}s.")

    def _load_from_stix_bundle(self, stix_path: Path):
        """Parse official MITRE ATT&CK Enterprise STIX 2.1 bundle."""
        try:
            with open(stix_path, "r", encoding="utf-8") as f:
                bundle = json.load(f)
        except Exception as e:
            print(f"[KnowledgeGraph] Error reading STIX bundle: {e}. Falling back to CSVs.")
            self._load_from_processed_csvs()
            return

        objects = bundle.get("objects", [])

        # 1. Threat Groups (intrusion-set)
        for obj in objects:
            if obj.get("type") == "intrusion-set" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                stix_id = obj["id"]
                mitre_id = next(
                    (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    obj.get("name")
                )
                name = obj.get("name", mitre_id)
                node_id = f"actor:{mitre_id}"
                aliases = obj.get("aliases", [])

                self.graph.add_node(
                    node_id,
                    label=name,
                    node_type=NodeType.THREAT_ACTOR.value,
                    mitre_id=mitre_id,
                    stix_id=stix_id,
                    name=name,
                    aliases=aliases,
                    description=obj.get("description", "")
                )
                self._stix_id_map[stix_id] = node_id
                self._name_lookup[name.lower()] = node_id
                for alias in aliases:
                    self._name_lookup[alias.lower()] = node_id

        # 2. Techniques (attack-pattern)
        for obj in objects:
            if obj.get("type") == "attack-pattern" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                stix_id = obj["id"]
                mitre_id = next(
                    (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    None
                )
                if not mitre_id:
                    continue

                name = obj.get("name", mitre_id)
                node_id = f"technique:{mitre_id}"
                tactics = [p.get("phase_name") for p in obj.get("kill_chain_phases", []) if p.get("phase_name")]

                self.graph.add_node(
                    node_id,
                    label=f"{mitre_id}: {name}",
                    node_type=NodeType.TECHNIQUE.value,
                    technique_id=mitre_id,
                    mitre_id=mitre_id,
                    stix_id=stix_id,
                    name=name,
                    tactics=tactics,
                    is_subtechnique=obj.get("x_mitre_is_subtechnique", False),
                    description=obj.get("description", "")
                )
                self._stix_id_map[stix_id] = node_id
                self._name_lookup[mitre_id.lower()] = node_id
                self._name_lookup[name.lower()] = node_id

        # 3. Software (malware / tool)
        for obj in objects:
            if obj.get("type") in ("malware", "tool") and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                stix_id = obj["id"]
                mitre_id = next(
                    (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    obj.get("name")
                )
                name = obj.get("name", mitre_id)
                node_type = NodeType.MALWARE.value if obj["type"] == "malware" else NodeType.TOOL.value
                node_id = f"software:{mitre_id}"
                aliases = obj.get("x_mitre_aliases", [])

                self.graph.add_node(
                    node_id,
                    label=name,
                    node_type=node_type,
                    mitre_id=mitre_id,
                    stix_id=stix_id,
                    name=name,
                    aliases=aliases,
                    description=obj.get("description", "")
                )
                self._stix_id_map[stix_id] = node_id
                self._name_lookup[name.lower()] = node_id
                for alias in aliases:
                    self._name_lookup[alias.lower()] = node_id

        # 4. Relationships
        for obj in objects:
            if obj.get("type") == "relationship" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                src_stix = obj.get("source_ref")
                tgt_stix = obj.get("target_ref")
                rel_type = obj.get("relationship_type", "related-to")

                if src_stix in self._stix_id_map and tgt_stix in self._stix_id_map:
                    src_node = self._stix_id_map[src_stix]
                    tgt_node = self._stix_id_map[tgt_stix]

                    src_type = self.graph.nodes[src_node].get("node_type")
                    tgt_type = self.graph.nodes[tgt_node].get("node_type")

                    # Map to standardized edge types
                    if rel_type == "uses":
                        if src_type == NodeType.THREAT_ACTOR.value and tgt_type == NodeType.MALWARE.value:
                            edge_type = EdgeType.DEPLOYS.value
                        else:
                            edge_type = EdgeType.USES.value
                    elif rel_type == "subtechnique-of":
                        edge_type = EdgeType.SUBTECHNIQUE_OF.value
                    else:
                        edge_type = rel_type.upper().replace("-", "_")

                    self.graph.add_edge(
                        src_node,
                        tgt_node,
                        key=f"{edge_type}:{src_node}:{tgt_node}",
                        edge_type=edge_type,
                        relationship_type=rel_type,
                        source="mitre_stix_baseline",
                        description=obj.get("description", "")
                    )

    def _load_from_processed_csvs(self):
        """Fallback loader from CSV files."""
        # Simple loader if STIX json isn't present
        import csv
        if TECHNIQUES_CSV_PATH.exists():
            with open(TECHNIQUES_CSV_PATH, "r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    tid = row.get("technique_id")
                    if tid:
                        node_id = f"technique:{tid}"
                        self.graph.add_node(
                            node_id,
                            label=f"{tid}: {row.get('name', '')}",
                            node_type=NodeType.TECHNIQUE.value,
                            technique_id=tid,
                            name=row.get("name", ""),
                            description=row.get("description", "")
                        )
                        self._name_lookup[tid.lower()] = node_id

    def resolve_threat_actor_node(self, name_or_alias: str) -> Optional[str]:
        """Look up existing ThreatActor node ID by name, ID, or alias."""
        if not name_or_alias:
            return None
        clean = name_or_alias.strip().lower()
        if clean in self._name_lookup:
            target = self._name_lookup[clean]
            if self.graph.nodes[target].get("node_type") == NodeType.THREAT_ACTOR.value:
                return target
        if f"actor:{name_or_alias.upper()}" in self.graph:
            return f"actor:{name_or_alias.upper()}"
        return None

    def resolve_technique_node(self, tech_id: str) -> Optional[str]:
        """Look up Technique node ID."""
        if not tech_id:
            return None
        clean = tech_id.strip().upper()
        node_id = f"technique:{clean}"
        if node_id in self.graph:
            return node_id
        if clean.lower() in self._name_lookup:
            return self._name_lookup[clean.lower()]
        return None

    def ingest_cti_report(
        self,
        report_data: Dict[str, Any],
        job_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Ingest a processed CTI report into the knowledge graph:
        1. Adds/updates CTIReport node
        2. Adds Evidence nodes for each mapped technique
        3. Links CTIReport --CONTAINS--> Evidence --SUPPORTS--> Technique
        4. Links CTIReport --ASSOCIATED_WITH--> ThreatActor (and ThreatActor --USES--> Technique)
        5. Detects CVE vulnerabilities and links CTIReport --CONTAINS--> Vulnerability
        """
        self.initialize()

        with self._lock:
            report_id = report_data.get("report_id") or (f"RPT-{job_id[:8]}" if job_id else f"RPT-{int(time.time())}")
            report_node_id = f"report:{report_id}"
            report_title = report_data.get("report_title") or report_data.get("source_name") or "CTI Report"

            # 1. CTIReport Node
            self.graph.add_node(
                report_node_id,
                label=report_title,
                node_type=NodeType.CTI_REPORT.value,
                report_id=report_id,
                report_title=report_title,
                source_name=report_data.get("source_name", ""),
                source_url=report_data.get("source_url", ""),
                publication_date=report_data.get("publication_date", ""),
                job_id=job_id or "",
                notes=report_data.get("notes", "")
            )
            self._name_lookup[report_id.lower()] = report_node_id

            new_evidence_count = 0
            new_actor_links = 0
            new_technique_links = 0
            new_vulnerabilities = 0

            # 2. Link Threat Actors
            associated_actor_nodes = []
            for actor in report_data.get("threat_actors", []):
                actor_name = actor.get("name") if isinstance(actor, dict) else str(actor)
                actor_node_id = self.resolve_threat_actor_node(actor_name)
                
                # If actor not in MITRE baseline, create custom ThreatActor node
                if not actor_node_id and actor_name:
                    actor_node_id = f"actor:{actor_name.replace(' ', '_')}"
                    self.graph.add_node(
                        actor_node_id,
                        label=actor_name,
                        node_type=NodeType.THREAT_ACTOR.value,
                        name=actor_name,
                        custom=True
                    )
                    self._name_lookup[actor_name.lower()] = actor_node_id

                if actor_node_id:
                    associated_actor_nodes.append(actor_node_id)
                    edge_key = f"ASSOCIATED_WITH:{report_node_id}:{actor_node_id}"
                    if not self.graph.has_edge(report_node_id, actor_node_id, key=edge_key):
                        self.graph.add_edge(
                            report_node_id,
                            actor_node_id,
                            key=edge_key,
                            edge_type=EdgeType.ASSOCIATED_WITH.value,
                            label="ASSOCIATED_WITH",
                            source="cti_report_ingestion"
                        )
                        new_actor_links += 1

            # 3. Techniques & Evidence Ingestion
            for tech in report_data.get("attack_techniques", []):
                tech_id = tech.get("technique_id")
                if not tech_id:
                    continue

                tech_node_id = self.resolve_technique_node(tech_id)
                if not tech_node_id:
                    # Synthetic technique node if not in MITRE index
                    tech_node_id = f"technique:{tech_id.upper()}"
                    self.graph.add_node(
                        tech_node_id,
                        label=f"{tech_id}: {tech.get('technique_name', tech_id)}",
                        node_type=NodeType.TECHNIQUE.value,
                        technique_id=tech_id.upper(),
                        name=tech.get("technique_name", tech_id),
                        tactics=[tech.get("tactic")] if tech.get("tactic") else []
                    )

                evidence_text = tech.get("evidence", "") or ""
                conf_score = float(tech.get("confidence", 0.8))
                match_source = tech.get("match_source", "keyword_match")
                reason = tech.get("reason", "")

                # Deterministic Evidence Node ID
                ev_hash = hashlib.md5(f"{report_id}:{tech_id}:{evidence_text}".encode("utf-8")).hexdigest()[:8]
                evidence_node_id = f"evidence:{report_id}:{tech_id}:{ev_hash}"

                ev_label = f"Evidence ({tech_id})"
                self.graph.add_node(
                    evidence_node_id,
                    label=ev_label,
                    node_type=NodeType.EVIDENCE.value,
                    evidence_text=evidence_text,
                    confidence=conf_score,
                    match_source=match_source,
                    reason=reason,
                    technique_id=tech_id,
                    report_id=report_id
                )
                new_evidence_count += 1

                # CTIReport --CONTAINS--> Evidence
                contains_edge_key = f"CONTAINS:{report_node_id}:{evidence_node_id}"
                if not self.graph.has_edge(report_node_id, evidence_node_id, key=contains_edge_key):
                    self.graph.add_edge(
                        report_node_id,
                        evidence_node_id,
                        key=contains_edge_key,
                        edge_type=EdgeType.CONTAINS.value,
                        label="CONTAINS",
                        source="cti_report_ingestion"
                    )

                # Evidence --SUPPORTS--> Technique
                supports_edge_key = f"SUPPORTS:{evidence_node_id}:{tech_node_id}"
                if not self.graph.has_edge(evidence_node_id, tech_node_id, key=supports_edge_key):
                    self.graph.add_edge(
                        evidence_node_id,
                        tech_node_id,
                        key=supports_edge_key,
                        edge_type=EdgeType.SUPPORTS.value,
                        label="SUPPORTS",
                        confidence=conf_score,
                        match_source=match_source,
                        source="cti_report_ingestion"
                    )
                    new_technique_links += 1

                # Link associated actors directly to techniques supported by this report
                for actor_node_id in associated_actor_nodes:
                    uses_key = f"USES:{actor_node_id}:{tech_node_id}:{report_id}"
                    if not self.graph.has_edge(actor_node_id, tech_node_id, key=uses_key):
                        self.graph.add_edge(
                            actor_node_id,
                            tech_node_id,
                            key=uses_key,
                            edge_type=EdgeType.USES.value,
                            label="USES",
                            confidence=conf_score,
                            source=f"inferred_from_{report_id}"
                        )

            # 4. Extract CVE Vulnerabilities mentioned in report text or notes
            report_text = f"{report_data.get('notes', '')} {report_title}"
            cve_matches = set(re.findall(r"CVE-\d{4}-\d{4,7}", report_text, re.IGNORECASE))
            for cve in cve_matches:
                cve_clean = cve.upper()
                cve_node_id = f"vuln:{cve_clean}"
                if cve_node_id not in self.graph:
                    self.graph.add_node(
                        cve_node_id,
                        label=cve_clean,
                        node_type=NodeType.VULNERABILITY.value,
                        cve_id=cve_clean
                    )
                    new_vulnerabilities += 1

                cve_edge_key = f"CONTAINS:{report_node_id}:{cve_node_id}"
                if not self.graph.has_edge(report_node_id, cve_node_id, key=cve_edge_key):
                    self.graph.add_edge(
                        report_node_id,
                        cve_node_id,
                        key=cve_edge_key,
                        edge_type=EdgeType.CONTAINS.value,
                        label="CONTAINS"
                    )

            # 5. Ingest Novel / Unmapped Behaviours if present
            novel_count = 0
            if "novel_behaviours" in report_data and isinstance(report_data["novel_behaviours"], list):
                novel_res = self.ingest_novel_behaviours(report_id, report_data["novel_behaviours"])
                novel_count = novel_res.get("novel_nodes_created", 0)

            return {
                "status": "success",
                "report_id": report_id,
                "report_node": report_node_id,
                "evidence_nodes_created": new_evidence_count,
                "actor_links_created": new_actor_links,
                "technique_links_created": new_technique_links,
                "vulnerabilities_found": new_vulnerabilities,
                "novel_behaviours_created": novel_count,
                "total_graph_nodes": self.graph.number_of_nodes(),
                "total_graph_edges": self.graph.number_of_edges()
            }

    def ingest_novel_behaviours(
        self,
        report_id: str,
        novel_findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Ingest detected Novel / Unknown Behaviour findings into the knowledge graph:
        1. Adds NovelBehaviour nodes with novelty_score, evidence, and status
        2. Links NovelBehaviour --OBSERVED_IN--> CTIReport
        3. Links NovelBehaviour --SIMILAR_TO--> Technique for top matching techniques
        4. Links NovelBehaviour --SIMILAR_TO--> ThreatActor / Malware where supported
        """
        self.initialize()
        with self._lock:
            report_node_id = f"report:{report_id}"
            if report_node_id not in self.graph:
                # Find matching report node by report_id
                matched = [n for n, d in self.graph.nodes(data=True) if d.get("node_type") == NodeType.CTI_REPORT.value and (report_id in d.get("report_id", "") or report_id in d.get("job_id", ""))]
                if matched:
                    report_node_id = matched[0]
                else:
                    report_node_id = f"report:{report_id}"
                    self.graph.add_node(
                        report_node_id,
                        label=f"Report {report_id}",
                        node_type=NodeType.CTI_REPORT.value,
                        report_id=report_id
                    )

            novel_nodes_created = 0
            edges_created = 0

            for finding in novel_findings:
                fid = finding.get("finding_id") or f"NOV-{hashlib.md5(str(finding.get('observed_behaviour', '')).encode('utf-8')).hexdigest()[:8].upper()}"
                node_id = f"novel:{fid}"
                label = f"Novel Behaviour ({fid})"
                
                self.graph.add_node(
                    node_id,
                    label=label,
                    node_type=NodeType.NOVEL_BEHAVIOUR.value,
                    finding_id=fid,
                    observed_behaviour=finding.get("observed_behaviour", ""),
                    evidence=finding.get("evidence", ""),
                    novelty_score=float(finding.get("novelty_score", 0.8)),
                    evidence_confidence=float(finding.get("evidence_confidence", 0.85)),
                    analyst_status=finding.get("analyst_status", "UNDER_INVESTIGATION"),
                    status=finding.get("status", "POTENTIALLY_NOVEL_BEHAVIOUR"),
                    report_id=report_id
                )
                self._name_lookup[fid.lower()] = node_id
                novel_nodes_created += 1

                # NovelBehaviour --OBSERVED_IN--> CTIReport
                obs_key = f"OBSERVED_IN:{node_id}:{report_node_id}"
                if not self.graph.has_edge(node_id, report_node_id, key=obs_key):
                    self.graph.add_edge(
                        node_id,
                        report_node_id,
                        key=obs_key,
                        edge_type=EdgeType.OBSERVED_IN.value,
                        label="OBSERVED_IN",
                        source="novelty_detection"
                    )
                    edges_created += 1

                # Connect similar intelligence items
                for sim in finding.get("similar_intelligence", []):
                    stype = sim.get("type", "")
                    sid = sim.get("id", "")
                    sim_score = float(sim.get("similarity", 0.0))

                    target_node = None
                    if stype == "technique" and sid:
                        target_node = self.resolve_technique_node(sid)
                    elif stype == "actor" and sid:
                        target_node = self.resolve_threat_actor_node(sid) or self.resolve_threat_actor_node(sim.get("name", ""))
                    elif stype in ("malware", "tool") and sid:
                        if f"software:{sid.upper()}" in self.graph:
                            target_node = f"software:{sid.upper()}"
                        elif sid.lower() in self._name_lookup:
                            target_node = self._name_lookup[sid.lower()]

                    if target_node and target_node in self.graph:
                        sim_key = f"SIMILAR_TO:{node_id}:{target_node}"
                        if not self.graph.has_edge(node_id, target_node, key=sim_key):
                            self.graph.add_edge(
                                node_id,
                                target_node,
                                key=sim_key,
                                edge_type=EdgeType.SIMILAR_TO.value,
                                label="SIMILAR_TO",
                                similarity=sim_score,
                                reason=sim.get("reason", ""),
                                source="semantic_retrieval"
                            )
                            edges_created += 1

            return {
                "status": "success",
                "novel_nodes_created": novel_nodes_created,
                "edges_created": edges_created
            }

    # =========================================================================
    # QUERY API IMPLEMENTATIONS
    # =========================================================================

    def query_actor_techniques(self, actor: str) -> Dict[str, Any]:
        """Return all techniques used by an actor (baseline + report inferred)."""
        self.initialize()
        actor_node = self.resolve_threat_actor_node(actor)
        if not actor_node:
            return {"status": "error", "message": f"Threat Actor '{actor}' not found in knowledge graph.", "nodes": [], "edges": []}

        nodes_set: Set[str] = {actor_node}
        edges_list: List[Dict[str, Any]] = []

        # Find out-edges from actor
        for u, v, k, data in self.graph.out_edges(actor_node, keys=True, data=True):
            if data.get("edge_type") in (EdgeType.USES.value, EdgeType.DEPLOYS.value):
                nodes_set.add(v)
                edges_list.append(self._format_edge(u, v, k, data))

                # Also grab supporting evidence if any
                for ev_u, ev_v, ev_k, ev_data in self.graph.in_edges(v, keys=True, data=True):
                    if ev_data.get("edge_type") == EdgeType.SUPPORTS.value:
                        nodes_set.add(ev_u)
                        edges_list.append(self._format_edge(ev_u, ev_v, ev_k, ev_data))

        return self._build_subgraph_response(nodes_set, edges_list, root_id=actor_node)

    def query_technique_reports(self, technique_id: str) -> Dict[str, Any]:
        """Return reports, evidence, and actors connected to a given technique."""
        self.initialize()
        tech_node = self.resolve_technique_node(technique_id)
        if not tech_node:
            return {"status": "error", "message": f"Technique '{technique_id}' not found in knowledge graph.", "nodes": [], "edges": []}

        nodes_set: Set[str] = {tech_node}
        edges_list: List[Dict[str, Any]] = []

        # Find in-edges (Evidence supporting it, or Actors using it)
        for u, v, k, data in self.graph.in_edges(tech_node, keys=True, data=True):
            nodes_set.add(u)
            edges_list.append(self._format_edge(u, v, k, data))

            # If node u is Evidence, grab the parent CTIReport
            if self.graph.nodes[u].get("node_type") == NodeType.EVIDENCE.value:
                for rep_u, rep_v, rep_k, rep_data in self.graph.in_edges(u, keys=True, data=True):
                    if rep_data.get("edge_type") == EdgeType.CONTAINS.value:
                        nodes_set.add(rep_u)
                        edges_list.append(self._format_edge(rep_u, rep_v, rep_k, rep_data))

        return self._build_subgraph_response(nodes_set, edges_list, root_id=tech_node)

    def query_report_neighborhood(self, report_id: str, depth: int = 1) -> Dict[str, Any]:
        """Return the complete graph neighborhood for a given CTI report."""
        self.initialize()
        clean = report_id.strip()
        report_node = f"report:{clean}" if not clean.startswith("report:") else clean

        if report_node not in self.graph:
            # Try searching by job_id or report_id substring
            matched = [n for n, d in self.graph.nodes(data=True) if d.get("node_type") == NodeType.CTI_REPORT.value and (clean in d.get("report_id", "") or clean in d.get("job_id", ""))]
            if matched:
                report_node = matched[0]
            else:
                return {"status": "error", "message": f"Report '{report_id}' not found in graph.", "nodes": [], "edges": []}

        nodes_set: Set[str] = {report_node}
        edges_list: List[Dict[str, Any]] = []

        # Hop 1: Report -> (Evidence, Actors, Vulnerabilities)
        hop1_nodes = set()
        for u, v, k, data in self.graph.out_edges(report_node, keys=True, data=True):
            hop1_nodes.add(v)
            nodes_set.add(v)
            edges_list.append(self._format_edge(u, v, k, data))

        # Hop 2: Evidence -> Techniques, Actors -> Techniques
        if depth >= 2:
            for n in hop1_nodes:
                for u, v, k, data in self.graph.out_edges(n, keys=True, data=True):
                    nodes_set.add(v)
                    edges_list.append(self._format_edge(u, v, k, data))

        return self._build_subgraph_response(nodes_set, edges_list, root_id=report_node)

    def query_novel_behaviour_neighborhood(self, finding_id: str, depth: int = 2) -> Dict[str, Any]:
        """Return the subgraph neighborhood centered on a detected Novel Behaviour finding."""
        self.initialize()
        clean = finding_id.strip()
        novel_node = f"novel:{clean}" if not clean.startswith("novel:") else clean

        if novel_node not in self.graph:
            # Search by finding_id property
            matched = [n for n, d in self.graph.nodes(data=True) if d.get("node_type") == NodeType.NOVEL_BEHAVIOUR.value and clean.lower() in d.get("finding_id", "").lower()]
            if matched:
                novel_node = matched[0]
            else:
                return {"status": "error", "message": f"Novel behaviour finding '{finding_id}' not found in graph.", "nodes": [], "edges": []}

        nodes_set: Set[str] = {novel_node}
        edges_list: List[Dict[str, Any]] = []

        # Hop 1: Outgoing from NovelBehaviour (SIMILAR_TO -> Technique/Actor/Malware, OBSERVED_IN -> CTIReport)
        hop1_nodes = set()
        for u, v, k, data in self.graph.out_edges(novel_node, keys=True, data=True):
            hop1_nodes.add(v)
            nodes_set.add(v)
            edges_list.append(self._format_edge(u, v, k, data))

        # Hop 1 (incoming): Any edges pointing to NovelBehaviour
        for u, v, k, data in self.graph.in_edges(novel_node, keys=True, data=True):
            hop1_nodes.add(u)
            nodes_set.add(u)
            edges_list.append(self._format_edge(u, v, k, data))

        # Hop 2: For connected techniques/actors/reports, get their immediate baseline connections
        if depth >= 2:
            for n in list(hop1_nodes):
                ntype = self.graph.nodes[n].get("node_type")
                if ntype in (NodeType.TECHNIQUE.value, NodeType.THREAT_ACTOR.value):
                    for u, v, k, data in list(self.graph.out_edges(n, keys=True, data=True))[:5]:
                        nodes_set.add(v)
                        edges_list.append(self._format_edge(u, v, k, data))

        return self._build_subgraph_response(nodes_set, edges_list, root_id=novel_node)

    def get_graph_stats(self) -> Dict[str, Any]:
        """Return aggregate entity and relationship metrics."""
        self.initialize()
        node_counts: Dict[str, int] = {}
        for _, d in self.graph.nodes(data=True):
            ntype = d.get("node_type", "Unknown")
            node_counts[ntype] = node_counts.get(ntype, 0) + 1

        edge_counts: Dict[str, int] = {}
        for _, _, d in self.graph.edges(data=True):
            etype = d.get("edge_type", "RELATED_TO")
            edge_counts[etype] = edge_counts.get(etype, 0) + 1

        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "nodes_by_type": node_counts,
            "edges_by_type": edge_counts
        }

    # =========================================================================
    # HELPERS
    # =========================================================================

    def _format_edge(self, u: str, v: str, k: str, data: dict) -> Dict[str, Any]:
        edge_type = data.get("edge_type", "RELATED_TO")
        return {
            "id": str(k),
            "source": u,
            "target": v,
            "type": edge_type,
            "label": data.get("label", edge_type),
            "confidence": data.get("confidence"),
            "properties": {k_: v_ for k_, v_ in data.items() if k_ not in ("label", "edge_type")}
        }

    def _build_subgraph_response(
        self,
        node_ids: Set[str],
        edges_list: List[Dict[str, Any]],
        root_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Construct Cytoscape and React Flow compatible JSON response."""
        nodes_data = []
        for nid in node_ids:
            if nid not in self.graph:
                continue
            ndata = self.graph.nodes[nid]
            ntype = ndata.get("node_type", "Unknown")
            style_info = NODE_TYPE_STYLES.get(NodeType(ntype) if ntype in NodeType.__members__.values() else NodeType.TECHNIQUE, {})

            nodes_data.append({
                "id": nid,
                "label": ndata.get("label", nid),
                "type": ntype,
                "is_root": (nid == root_id),
                "style": style_info,
                "data": {
                    "label": ndata.get("label", nid),
                    "type": ntype,
                    "isRoot": (nid == root_id),
                    **ndata
                },
                "properties": ndata
            })

        return {
            "status": "success",
            "root_id": root_id,
            "node_count": len(nodes_data),
            "edge_count": len(edges_list),
            "nodes": nodes_data,
            "edges": edges_list
        }


# Global Singleton Instance
_GRAPH_STORE_INSTANCE: Optional[ThreatKnowledgeGraph] = None


def get_graph_store() -> ThreatKnowledgeGraph:
    """Return the global ThreatKnowledgeGraph instance."""
    global _GRAPH_STORE_INSTANCE
    if _GRAPH_STORE_INSTANCE is None:
        _GRAPH_STORE_INSTANCE = ThreatKnowledgeGraph()
        _GRAPH_STORE_INSTANCE.initialize()
    return _GRAPH_STORE_INSTANCE
