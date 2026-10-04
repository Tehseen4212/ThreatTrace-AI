"""
ThreatTrace AI - Novel / Unknown Behaviour Detection & Similarity Retrieval Engine (Phase 13)
Detects attacker behaviour that cannot be confidently mapped to canonical MITRE ATT&CK,
calculates an explainable novelty score, retrieves closest known intelligence across
techniques, historical reports, actors, malware, campaigns, and vulnerabilities,
and provides structured findings for human analyst investigation.
"""

import os
import sys
import re
import csv
import json
import uuid
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Set
import numpy as np

# Project root setup
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.novelty.schema import (
    FindingClassification,
    AnalystInvestigationStatus,
    SimilarIntelligenceItem,
    NoveltyFinding
)
from scripts.cti.semantic_technique_matcher import get_semantic_matcher, SemanticTechniqueMatcher
from scripts.cti.map_mitre_techniques import score_evidence_context
from scripts.risk import get_vuln_connector

SOFTWARE_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "software.csv"
THREAT_GROUPS_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "threat_groups.csv"
CAMPAIGN_CORPUS_PATH = PROJECT_ROOT / "data" / "eval" / "campaign_correlation_corpus.json"
MAPPED_REPORTS_PATH = PROJECT_ROOT / "data" / "processed" / "cti" / "mapped_reports.json"
GROUND_TRUTH_PATH = PROJECT_ROOT / "data" / "eval" / "ground_truth.json"

CACHE_NOVELTY_FILE = PROJECT_ROOT / "data" / "processed" / "mitre" / "novelty_catalogs_mpnet.npz"

# Tuned thresholds for novelty detection
NOVELTY_SEMANTIC_THRESHOLD = float(os.environ.get("NOVELTY_SEMANTIC_THRESHOLD", 0.76))
MIN_NOVELTY_CONFIDENCE_THRESHOLD = 0.55

# Active adversarial action verbs & indicators
ADVERSARY_ACTION_PATTERNS = [
    r"\b(?:inject(?:ed|s|ing)?|hook(?:ed|s|ing)?|tamper(?:ed|s|ing)?|hijack(?:ed|s|ing)?)\b",
    r"\b(?:bypass(?:ed|es|ing)?|evade(?:d|s|ing)?|obfuscat(?:ed|es|ing)?|hizack)\b",
    r"\b(?:exfiltrat(?:ed|es|ing)?|harvest(?:ed|es|ing)?|siphon(?:ed|s|ing)?|dump(?:ed|s|ing)?)\b",
    r"\b(?:infiltrat(?:ed|es|ing)?|compromis(?:ed|es|ing)?|injected code|unusual mechanism)\b",
    r"\b(?:custom backdoor|dropper|payload|implant|loader|shellcode|c2 communication)\b",
    r"\b(?:persisted via|scheduled task|registry modification|dll sideloading|process hollowing)\b",
    r"\b(?:lateral movement|credential dumping|privilege escalation|rootkit|covert channel)\b",
    r"\b(?:memory execution|unregistered service|spoofed header|custom protocol)\b"
]


class NoveltyDetectionEngine:
    """
    Engine for detecting unmapped/novel attacker tradecraft, computing novelty scores,
    and performing multi-faceted similarity search across MITRE intelligence and historical reports.
    """

    def __init__(
        self,
        semantic_threshold: float = NOVELTY_SEMANTIC_THRESHOLD,
        min_confidence: float = MIN_NOVELTY_CONFIDENCE_THRESHOLD,
        cache_file: Path = CACHE_NOVELTY_FILE
    ):
        self.semantic_threshold = semantic_threshold
        self.min_confidence = min_confidence
        self.cache_file = Path(cache_file)
        self.matcher: SemanticTechniqueMatcher = get_semantic_matcher()

        # Cached entity datasets and embeddings
        self._software_catalog: List[Dict[str, Any]] = []
        self._software_embeddings: Optional[np.ndarray] = None
        
        self._actor_catalog: List[Dict[str, Any]] = []
        self._actor_embeddings: Optional[np.ndarray] = None

        self._historical_reports: List[Dict[str, Any]] = []
        self._report_embeddings: Optional[np.ndarray] = None

        self._campaign_catalog: List[Dict[str, Any]] = []
        self._campaign_embeddings: Optional[np.ndarray] = None

        self._initialize_catalogs()

    def _initialize_catalogs(self):
        """Lazy index software, threat groups, and historical reports with disk caching."""
        self._load_software_catalog()
        self._load_actor_catalog()
        self._load_historical_reports()

        # Try loading precomputed embeddings from disk cache
        if self.cache_file.exists():
            try:
                data = np.load(str(self.cache_file), allow_pickle=True)
                if "software_embeddings" in data:
                    self._software_embeddings = data["software_embeddings"]
                if "actor_embeddings" in data:
                    self._actor_embeddings = data["actor_embeddings"]
                if "report_embeddings" in data:
                    self._report_embeddings = data["report_embeddings"]
                return
            except Exception as e:
                print(f"[NoveltyEngine] Cache load notice: {e}", file=sys.stderr)

        # If cache missing, compute and save
        self._compute_and_cache_embeddings()

    def _compute_and_cache_embeddings(self):
        """Compute embeddings and save to compressed npz cache."""
        if self._software_catalog and self._software_embeddings is None:
            texts = [s["repr_text"] for s in self._software_catalog]
            emb = self.matcher.model.encode(texts, show_progress_bar=False, normalize_embeddings=True)
            self._software_embeddings = np.array(emb, dtype=np.float32)

        if self._actor_catalog and self._actor_embeddings is None:
            texts = [a["repr_text"] for a in self._actor_catalog]
            emb = self.matcher.model.encode(texts, show_progress_bar=False, normalize_embeddings=True)
            self._actor_embeddings = np.array(emb, dtype=np.float32)

        if self._historical_reports and self._report_embeddings is None:
            texts = [r["repr_text"] for r in self._historical_reports]
            emb = self.matcher.model.encode(texts, show_progress_bar=False, normalize_embeddings=True)
            self._report_embeddings = np.array(emb, dtype=np.float32)

        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            np.savez_compressed(
                str(self.cache_file),
                software_embeddings=self._software_embeddings if self._software_embeddings is not None else np.zeros((1, 1)),
                actor_embeddings=self._actor_embeddings if self._actor_embeddings is not None else np.zeros((1, 1)),
                report_embeddings=self._report_embeddings if self._report_embeddings is not None else np.zeros((1, 1))
            )
        except Exception as e:
            print(f"[NoveltyEngine] Cache save notice: {e}", file=sys.stderr)

    def _load_software_catalog(self):
        """Load MITRE software/tools catalog."""
        if not SOFTWARE_CSV_PATH.exists():
            return

        records = []
        try:
            with open(SOFTWARE_CSV_PATH, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    raw_id = row.get("id", "").strip()
                    name = row.get("name", "").strip()
                    stype = row.get("software_type", "malware").strip()
                    desc = row.get("description", "").strip()
                    if not name:
                        continue
                    
                    mitre_id_match = re.search(r"/software/(S\d{4})", desc)
                    sid = mitre_id_match.group(1) if mitre_id_match else raw_id
                    clean_desc = re.sub(r'\(Citation:[^)]+\)', '', desc)
                    clean_desc = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', clean_desc)
                    clean_desc = re.sub(r'\s+', ' ', clean_desc).strip()[:250]
                    repr_text = f"{stype.title()} {name} ({sid}): {clean_desc}"
                    
                    records.append({
                        "id": sid,
                        "name": name,
                        "type": stype,
                        "description": clean_desc,
                        "repr_text": repr_text
                    })
            self._software_catalog = records
        except Exception as e:
            print(f"[NoveltyEngine] Software catalog load notice: {e}", file=sys.stderr)

    def _load_actor_catalog(self):
        """Load MITRE threat actors catalog."""
        if not THREAT_GROUPS_CSV_PATH.exists():
            return

        records = []
        try:
            with open(THREAT_GROUPS_CSV_PATH, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    raw_id = row.get("id", "").strip()
                    name = row.get("name", "").strip()
                    aliases = row.get("aliases", "")
                    desc = row.get("description", "").strip()
                    if not name:
                        continue

                    mitre_id_match = re.search(r"/groups/(G\d{4})", desc)
                    gid = mitre_id_match.group(1) if mitre_id_match else raw_id
                    clean_desc = re.sub(r'\(Citation:[^)]+\)', '', desc)
                    clean_desc = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', clean_desc)
                    clean_desc = re.sub(r'\s+', ' ', clean_desc).strip()[:300]
                    repr_text = f"Threat Actor {name} ({gid}, {aliases}): {clean_desc}"

                    records.append({
                        "id": gid,
                        "name": name,
                        "aliases": [a.strip() for a in aliases.split(";") if a.strip()],
                        "description": clean_desc,
                        "repr_text": repr_text
                    })
            self._actor_catalog = records
        except Exception as e:
            print(f"[NoveltyEngine] Threat actor catalog load notice: {e}", file=sys.stderr)

    def _load_historical_reports(self):
        """Load historical CTI reports from campaign corpus and mapped reports."""
        reports = []

        # 1. Campaign Correlation Benchmark Corpus
        if CAMPAIGN_CORPUS_PATH.exists():
            try:
                with open(CAMPAIGN_CORPUS_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for r in data.get("reports", []):
                        rid = r.get("report_id", "")
                        title = r.get("report_title", "")
                        source = r.get("source_organization", "CTI Source")
                        date = r.get("publication_date", "")
                        
                        tech_names = [t.get("technique_name", "") for t in r.get("attack_techniques", []) if t.get("technique_name")]
                        tech_evs = [t.get("evidence", "") for t in r.get("attack_techniques", []) if t.get("evidence")]
                        combined_ev = " ".join(tech_evs[:3])
                        
                        repr_text = f"Report {title} by {source} ({date}). Key tradecraft: {', '.join(tech_names[:5])}. Evidence: {combined_ev}"
                        reports.append({
                            "id": rid,
                            "title": title,
                            "source": source,
                            "date": date,
                            "evidence": combined_ev or title,
                            "repr_text": repr_text
                        })
            except Exception as e:
                print(f"[NoveltyEngine] Campaign corpus load notice: {e}", file=sys.stderr)

        # 2. Ground Truth & Mapped Reports
        if MAPPED_REPORTS_PATH.exists():
            try:
                with open(MAPPED_REPORTS_PATH, "r", encoding="utf-8") as f:
                    mdata = json.load(f)
                    mlist = mdata if isinstance(mdata, list) else mdata.get("reports", [])
                    for r in mlist:
                        rid = r.get("report_id", "")
                        title = r.get("report_title", "") or r.get("source_name", "Report")
                        source = r.get("source_organization") or r.get("source_name", "CTI Source")
                        date = r.get("publication_date", "")
                        
                        if any(existing["id"] == rid for existing in reports):
                            continue

                        tech_evs = [t.get("evidence", "") for t in r.get("attack_techniques", []) if t.get("evidence")]
                        combined_ev = " ".join(tech_evs[:3])
                        repr_text = f"Historical CTI Report {title} ({source}): {combined_ev[:200]}"
                        reports.append({
                            "id": rid,
                            "title": title,
                            "source": source,
                            "date": date,
                            "evidence": combined_ev or title,
                            "repr_text": repr_text
                        })
            except Exception as e:
                print(f"[NoveltyEngine] Mapped reports load notice: {e}", file=sys.stderr)

        self._historical_reports = reports

    def evaluate_action_indicators(self, text: str) -> int:
        """
        Evaluate intensity of active attacker tradecraft verbs and technical keywords.
        Returns an integer action score >= 0.
        """
        if not text:
            return 0
        
        lower = text.lower()
        score = 0
        for pat in ADVERSARY_ACTION_PATTERNS:
            if re.search(pat, lower):
                score += 2

        # Contextual check via Phase 2 evidence context scorer
        ctx_score = score_evidence_context(text)
        if ctx_score > 0:
            score += ctx_score

        return score

    def calculate_novelty_score(
        self,
        best_mitre_similarity: float,
        action_intensity: int,
        evidence_length: int
    ) -> Tuple[float, float, str]:
        """
        Calculate transparent, explainable novelty score and evidence confidence.
        
        Formula:
          Novelty Score = (1.0 - Best_MITRE_Similarity) * (0.75 + 0.25 * min(1.0, Action_Intensity / 5.0))
          Evidence Confidence = min(0.98, max(0.55, 0.70 + 0.05 * min(5, Action_Intensity)))

        Rationale:
          - High MITRE similarity (e.g. 0.85) -> Distance = 0.15 -> Low novelty (~0.15)
          - Low MITRE similarity (e.g. 0.35) -> Distance = 0.65 -> High novelty (~0.65)
          - Strong attacker action evidence scales the confidence in the novelty observation.
        """
        distance = max(0.0, 1.0 - best_mitre_similarity)
        action_factor = 0.75 + 0.25 * min(1.0, action_intensity / 5.0)
        
        # Length penalty if snippet is too brief
        length_penalty = 1.0 if evidence_length >= 40 else 0.85

        novelty_score = float(np.clip(distance * action_factor * length_penalty, 0.05, 0.99))
        evidence_confidence = float(np.clip(0.70 + 0.05 * min(5, action_intensity), 0.50, 0.98))

        explanation = (
            f"Novelty Score {novelty_score:.2f} derived from semantic distance ({distance:.2f} = 1.0 - {best_mitre_similarity:.2f} best MITRE match) "
            f"and active adversary tradecraft intensity ({action_intensity} action markers)."
        )

        return round(novelty_score, 3), round(evidence_confidence, 3), explanation

    def _retrieve_similar_techniques(
        self,
        chunk_embedding: np.ndarray,
        top_k: int = 4
    ) -> List[Dict[str, Any]]:
        """Retrieve closest MITRE ATT&CK techniques by dense embedding similarity."""
        if self.matcher.technique_embeddings is None:
            return []

        # Cosine similarity
        sims = np.dot(self.matcher.technique_embeddings, chunk_embedding)
        top_indices = np.argsort(sims)[::-1][:top_k]

        results = []
        for idx in top_indices:
            score = float(sims[idx])
            tid = self.matcher.technique_ids[idx]
            name = self.matcher.technique_names[idx]
            tactic = self.matcher.tactics[idx]
            desc = self.matcher.descriptions[idx]
            tactic_display = tactic.replace("-", " ").title()

            # Generate grounded reason for similarity
            reason = (
                f"Shares operational objective with {tactic_display} and behavioral traits with '{name}' "
                f"(Semantic similarity: {round(score * 100, 1)}%)."
            )

            item = SimilarIntelligenceItem(
                type="technique",
                id=tid,
                name=name,
                similarity=round(score, 3),
                reason=reason,
                source="MITRE ATT&CK",
                evidence=desc[:180] + ("..." if len(desc) > 180 else ""),
                details={"tactic": tactic_display, "tactic_raw": tactic}
            )
            results.append(item.to_dict())

        return results

    def _retrieve_similar_reports(
        self,
        chunk_embedding: np.ndarray,
        top_k: int = 3
    ) -> List[Dict[str, Any]]:
        """Retrieve closest historical CTI reports by embedding similarity."""
        if self._report_embeddings is None or len(self._historical_reports) == 0:
            return []

        sims = np.dot(self._report_embeddings, chunk_embedding)
        top_indices = np.argsort(sims)[::-1][:top_k]

        results = []
        for idx in top_indices:
            score = float(sims[idx])
            if score < 0.20:
                continue
            rep = self._historical_reports[idx]
            reason = f"Corroborating tradecraft pattern observed in published advisory from {rep.get('source', 'vendor')}."

            item = SimilarIntelligenceItem(
                type="report",
                id=rep.get("id"),
                name=rep.get("title", "CTI Report"),
                similarity=round(score, 3),
                reason=reason,
                source=rep.get("source", "CTI Source"),
                evidence=rep.get("evidence"),
                details={"date": rep.get("date")}
            )
            results.append(item.to_dict())

        return results

    def _retrieve_similar_threat_actors(
        self,
        chunk_embedding: np.ndarray,
        top_k: int = 3
    ) -> List[Dict[str, Any]]:
        """Retrieve closest threat actors based on behavioral tradecraft overlap."""
        if self._actor_embeddings is None or len(self._actor_catalog) == 0:
            return []

        sims = np.dot(self._actor_embeddings, chunk_embedding)
        top_indices = np.argsort(sims)[::-1][:top_k]

        results = []
        for idx in top_indices:
            score = float(sims[idx])
            if score < 0.25:
                continue
            actor = self._actor_catalog[idx]
            reason = f"Historical campaign telemetry for {actor.get('name')} reflects overlapping operational tradecraft."

            item = SimilarIntelligenceItem(
                type="actor",
                id=actor.get("id"),
                name=actor.get("name"),
                similarity=round(score, 3),
                reason=reason,
                source="MITRE ATT&CK Groups",
                evidence=actor.get("description", "")[:180],
                details={"aliases": actor.get("aliases", [])}
            )
            results.append(item.to_dict())

        return results

    def _retrieve_similar_malware(
        self,
        chunk_embedding: np.ndarray,
        top_k: int = 3
    ) -> List[Dict[str, Any]]:
        """Retrieve closest malware and tools based on operational description similarity."""
        if self._software_embeddings is None or len(self._software_catalog) == 0:
            return []

        sims = np.dot(self._software_embeddings, chunk_embedding)
        top_indices = np.argsort(sims)[::-1][:top_k]

        results = []
        for idx in top_indices:
            score = float(sims[idx])
            if score < 0.25:
                continue
            soft = self._software_catalog[idx]
            stype = soft.get("type", "malware").title()
            reason = f"Functional characteristics align with {stype} tool capabilities of {soft.get('name')}."

            item = SimilarIntelligenceItem(
                type="malware" if soft.get("type") == "malware" else "tool",
                id=soft.get("id"),
                name=soft.get("name"),
                similarity=round(score, 3),
                reason=reason,
                source="MITRE ATT&CK Software",
                evidence=soft.get("description", "")[:180],
                details={"software_type": soft.get("type")}
            )
            results.append(item.to_dict())

        return results

    def _retrieve_related_vulnerabilities(
        self,
        evidence_text: str,
        surrounding_context: str
    ) -> List[Dict[str, Any]]:
        """
        Extract and enrich CVE vulnerabilities IF AND ONLY IF explicitly referenced
        in the evidence or surrounding context. Strictly avoids fabricating unrelated CVEs.
        """
        combined = f"{evidence_text} {surrounding_context}"
        cve_matches = set(re.findall(r"CVE-\d{4}-\d{4,7}", combined, re.IGNORECASE))
        if not cve_matches:
            return []

        results = []
        conn = get_vuln_connector()
        for cve in sorted(cve_matches):
            cve_clean = cve.upper()
            ctx = conn.get_cve_context(cve_clean)
            is_kev = ctx.get("is_known_exploited", False)
            epss = ctx.get("epss_score", 0.0)

            reason = (
                f"Vulnerability {cve_clean} cited in tradecraft evidence. "
                f"CISA KEV Status: {'Known Exploited' if is_kev else 'Unlisted'}, "
                f"EPSS Probability: {round(epss * 100, 1)}%."
            )

            item = SimilarIntelligenceItem(
                type="vulnerability",
                id=cve_clean,
                name=cve_clean,
                similarity=1.0,
                reason=reason,
                source="CISA KEV & EPSS",
                evidence=evidence_text,
                details=ctx
            )
            results.append(item.to_dict())

        return results

    def detect_novel_behaviours(
        self,
        report_text: str,
        mapped_techniques: Optional[List[Dict[str, Any]]] = None,
        source_report: str = "CTI Report",
        report_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Scan CTI report text for unmapped or weakly mapped attacker behaviour,
        compute novelty scores, and retrieve closest known intelligence.
        """
        if not report_text or len(report_text.strip()) < 30:
            return []

        mapped_techs = mapped_techniques or []
        known_evidence_snippets = set(
            t.get("evidence", "").strip().lower()
            for t in mapped_techs
            if t.get("evidence")
        )

        # 1. Chunk report text into candidate sentences and spans
        chunks = self.matcher.chunk_text(report_text)
        if not chunks:
            return []

        # Embed all chunks
        chunk_embeddings = self.matcher.model.encode(chunks, show_progress_bar=False, normalize_embeddings=True)
        chunk_embeddings = np.array(chunk_embeddings, dtype=np.float32)

        # Compute dot product matrix with MITRE technique embeddings
        if self.matcher.technique_embeddings is None:
            return []

        sim_matrix = np.dot(chunk_embeddings, self.matcher.technique_embeddings.T)

        findings: List[Dict[str, Any]] = []
        seen_spans: Set[str] = set()

        for idx, chunk in enumerate(chunks):
            chunk_clean = chunk.strip()
            chunk_lower = chunk_clean.lower()

            # Filter out non-informative or defensive spans
            if score_evidence_context(chunk_clean) < 0:
                continue

            # Check action intensity
            action_intensity = self.evaluate_action_indicators(chunk_clean)

            # Get best MITRE technique match
            scores = sim_matrix[idx]
            best_tech_idx = int(np.argmax(scores))
            best_mitre_score = float(scores[best_tech_idx])
            best_tid = self.matcher.technique_ids[best_tech_idx]
            best_name = self.matcher.technique_names[best_tech_idx]
            best_tactic = self.matcher.tactics[best_tech_idx]

            # Classification logic:
            # A. If high semantic match or already captured by high-confidence mapped technique -> KNOWN_BEHAVIOUR
            if best_mitre_score >= self.semantic_threshold or any(chunk_lower in ev or ev in chunk_lower for ev in known_evidence_snippets):
                # Known behavior — do not flag as novel
                continue

            # B. If meaningful attacker action observed, but no strong MITRE match -> POTENTIALLY_NOVEL_BEHAVIOUR
            if action_intensity >= 2 and len(chunk_clean) >= 35:
                # Deduplicate similar overlapping spans
                span_key = chunk_lower[:60]
                if span_key in seen_spans:
                    continue
                seen_spans.add(span_key)

                novelty_score, ev_conf, score_expl = self.calculate_novelty_score(
                    best_mitre_similarity=best_mitre_score,
                    action_intensity=action_intensity,
                    evidence_length=len(chunk_clean)
                )

                chunk_emb = chunk_embeddings[idx]

                # Retrieve multi-entity similar intelligence
                similar_techs = self._retrieve_similar_techniques(chunk_emb, top_k=4)
                similar_reports = self._retrieve_similar_reports(chunk_emb, top_k=3)
                similar_actors = self._retrieve_similar_threat_actors(chunk_emb, top_k=3)
                similar_malware = self._retrieve_similar_malware(chunk_emb, top_k=3)
                similar_vulns = self._retrieve_related_vulnerabilities(chunk_clean, report_text)

                combined_similar = (
                    similar_techs +
                    similar_reports +
                    similar_actors +
                    similar_malware +
                    similar_vulns
                )

                # Deterministic finding ID
                hash_input = f"{report_id or source_report}:{chunk_clean}"
                fid = f"NOV-{hashlib.md5(hash_input.encode('utf-8')).hexdigest()[:8].upper()}"

                finding = NoveltyFinding(
                    finding_id=fid,
                    status=FindingClassification.POTENTIALLY_NOVEL_BEHAVIOUR.value,
                    observed_behaviour=chunk_clean,
                    evidence=chunk_clean,
                    source_report=source_report,
                    novelty_score=novelty_score,
                    evidence_confidence=ev_conf,
                    best_mitre_match={
                        "technique_id": best_tid,
                        "technique_name": best_name,
                        "tactic": best_tactic.replace("-", " ").title(),
                        "similarity": round(best_mitre_score, 3),
                        "status": "WEAK_MATCH_BELOW_THRESHOLD"
                    },
                    similar_intelligence=combined_similar,
                    analyst_status=AnalystInvestigationStatus.UNDER_INVESTIGATION.value,
                    analyst_notes=None
                )
                findings.append(finding.to_dict())

        # Sort findings by novelty score descending
        findings = sorted(findings, key=lambda x: x["novelty_score"], reverse=True)
        return findings


_NOVELTY_ENGINE_SINGLETON: Optional[NoveltyDetectionEngine] = None


def get_novelty_engine() -> NoveltyDetectionEngine:
    """Singleton getter for NoveltyDetectionEngine."""
    global _NOVELTY_ENGINE_SINGLETON
    if _NOVELTY_ENGINE_SINGLETON is None:
        _NOVELTY_ENGINE_SINGLETON = NoveltyDetectionEngine()
    return _NOVELTY_ENGINE_SINGLETON
