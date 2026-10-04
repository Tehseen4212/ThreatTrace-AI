"""
ThreatTrace AI - Multi-Report Automated Correlation & Hidden Campaign Link Discovery Engine
Reuses the Phase 5 IDF rarity-weighting vector model to discover behavioral nexus,
infrastructure overlap, and hidden campaigns across disparate CTI reports.
"""

import json
import math
import os
import re
from enum import Enum
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
EVAL_GROUND_TRUTH_PATH = PROJECT_ROOT / "data" / "eval" / "ground_truth.json"
CAMPAIGN_CORPUS_PATH = PROJECT_ROOT / "data" / "eval" / "campaign_correlation_corpus.json"
MAPPED_REPORTS_PATH = PROJECT_ROOT / "data" / "processed" / "cti" / "mapped_reports.json"
JOBS_DIR = PROJECT_ROOT / "data" / "raw" / "cti" / "jobs"

from scripts.attribution.fingerprint_engine import get_fingerprint_engine, ThreatActorFingerprinter

DEFAULT_CORRELATION_THRESHOLD = 0.22
DEFAULT_TECHNIQUE_WEIGHT = 0.55
DEFAULT_MALWARE_WEIGHT = 0.20
DEFAULT_CVE_WEIGHT = 0.15
DEFAULT_TARGET_WEIGHT = 0.10

# Baseline reference IDF for specialized/signature techniques (IDF of a technique used by <= 10% of actors)
SIGNATURE_REFERENCE_IDF = 4.20


class LinkClassification(str, Enum):
    HIDDEN_CAMPAIGN_LINK = "HIDDEN_CAMPAIGN_LINK"
    CONFIRMING_LINK = "CONFIRMING_LINK"
    SECTOR_CAMPAIGN_LINK = "SECTOR_CAMPAIGN_LINK"
    INSUFFICIENT_CORRELATION = "INSUFFICIENT_CORRELATION"


class ReportCorrelationEngine:
    """
    Automated cross-report correlation engine combining rarity-weighted technique
    cosine similarity with multi-entity overlap signals (malware, CVEs, target sectors).
    """

    def __init__(
        self,
        technique_weight: float = DEFAULT_TECHNIQUE_WEIGHT,
        malware_weight: float = DEFAULT_MALWARE_WEIGHT,
        cve_weight: float = DEFAULT_CVE_WEIGHT,
        target_weight: float = DEFAULT_TARGET_WEIGHT,
        default_threshold: float = DEFAULT_CORRELATION_THRESHOLD
    ):
        self.technique_weight = technique_weight
        self.malware_weight = malware_weight
        self.cve_weight = cve_weight
        self.target_weight = target_weight
        self.default_threshold = default_threshold
        self.fingerprinter: Optional[ThreatActorFingerprinter] = None
        self._corpus_cache: Optional[List[Dict[str, Any]]] = None

    def _get_fingerprinter(self) -> ThreatActorFingerprinter:
        if self.fingerprinter is None:
            self.fingerprinter = get_fingerprint_engine()
        return self.fingerprinter

    def extract_cves(self, report: Dict[str, Any]) -> Set[str]:
        """Extract all CVE identifiers from report explicit fields, notes, and text."""
        cves = set()
        for cve in report.get("cves", []):
            if cve:
                cves.add(cve.strip().upper())

        combined_text = f"{report.get('report_title', '')} {report.get('notes', '')} {report.get('report_text', '')}"
        found = re.findall(r"CVE-\d{4}-\d{4,7}", combined_text, re.IGNORECASE)
        for c in found:
            cves.add(c.upper())

        return cves

    def extract_malware_software(self, report: Dict[str, Any]) -> Set[str]:
        """Extract normalized malware and software names."""
        items = set()
        for m in report.get("malware_software", []):
            if isinstance(m, str) and m.strip():
                items.add(m.strip().lower())
            elif isinstance(m, dict) and m.get("name"):
                items.add(m["name"].strip().lower())
        return items

    def extract_target_profile(self, report: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
        """Extract sets of normalized target sectors and target countries."""
        sectors = set(s.strip().lower() for s in report.get("target_sectors", []) if s)
        countries = set(c.strip().lower() for c in report.get("target_countries", []) if c)
        return sectors, countries

    def extract_threat_actors(self, report: Dict[str, Any]) -> Set[str]:
        """Extract normalized threat actor names and known aliases."""
        actors = set()
        for a in report.get("threat_actors", []):
            if isinstance(a, str) and a.strip():
                actors.add(a.strip().lower())
            elif isinstance(a, dict):
                if a.get("name"):
                    actors.add(a["name"].strip().lower())
                for alias in a.get("aliases", []):
                    if alias:
                        actors.add(alias.strip().lower())
        return actors

    def build_report_technique_vector(
        self,
        report: Dict[str, Any]
    ) -> Tuple[Dict[str, float], float]:
        """
        Build an IDF rarity-weighted L2-normalized vector for a report's techniques.
        v_R[t] = confidence(t) * IDF(t)
        """
        fp = self._get_fingerprinter()
        raw_vec: Dict[str, float] = {}
        sum_sq = 0.0

        # Mapped attack techniques
        techniques = report.get("attack_techniques", [])
        if not techniques and "annotations" in report:
            # Fallback for ground truth benchmark reports
            techniques = [
                {
                    "technique_id": a.get("technique_id"),
                    "technique_name": a.get("technique_name"),
                    "confidence": 0.90,
                    "evidence": a.get("evidence_span", "")
                }
                for a in report["annotations"]
                if not a.get("is_disputed")
            ]

        for item in techniques:
            tid = item.get("technique_id")
            if not tid:
                continue
            clean_id = tid.strip().upper()
            conf = float(item.get("confidence", 0.85))

            idf_weight = fp.technique_rarity_weights.get(clean_id)
            if idf_weight is None:
                idf_weight = round(math.log((fp.total_actors + 1.0) / 2.0) + 1.0, 4)

            term_val = conf * idf_weight
            raw_vec[clean_id] = term_val
            sum_sq += term_val * term_val

        norm = math.sqrt(sum_sq) if sum_sq > 0 else 1.0
        normalized_vec = {tid: (val / norm) for tid, val in raw_vec.items()}
        return normalized_vec, norm

    def compare_report_pair(
        self,
        report_a: Dict[str, Any],
        report_b: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Compute multi-signal pairwise correlation between Report A and Report B.
        Returns composite similarity, individual signal sub-scores, and evidence drivers.
        """
        fp = self._get_fingerprinter()

        # 1. Technique Overlap Score (Rarity-Weighted Cosine Similarity with Distinctiveness Calibration)
        vec_a, norm_a = self.build_report_technique_vector(report_a)
        vec_b, norm_b = self.build_report_technique_vector(report_b)

        raw_tech_sim = 0.0
        driver_techniques = []
        overlap_weights = []

        for tid, val_a in vec_a.items():
            if tid in vec_b:
                val_b = vec_b[tid]
                contrib = val_a * val_b
                raw_tech_sim += contrib

                rarity_meta = fp.get_technique_rarity(tid)
                w = rarity_meta["weight"]
                overlap_weights.append(w)

                driver_techniques.append({
                    "technique_id": tid,
                    "name": rarity_meta["name"],
                    "rarity_weight": w,
                    "rarity_label": rarity_meta["rarity_label"],
                    "rarity_tier": rarity_meta["rarity_tier"],
                    "badge_color": rarity_meta["badge_color"],
                    "contribution_score": round(contrib, 5),
                    "actor_usage_count": rarity_meta["actor_count"]
                })

        raw_tech_sim = min(1.0, raw_tech_sim)

        # Distinctiveness factor: down-weights pairs whose overlap consists purely of commodity techniques
        # Common commodity techniques (PowerShell, Spearphishing) have avg IDF ~ 1.7.
        # Signature techniques have avg IDF >= 4.2.
        if overlap_weights:
            avg_overlap_idf = sum(overlap_weights) / len(overlap_weights)
            max_overlap_idf = max(overlap_weights)
            # Distinctiveness ratio relative to signature baseline
            distinctiveness_factor = min(1.0, (max_overlap_idf + avg_overlap_idf) / (2.0 * SIGNATURE_REFERENCE_IDF))
            # If ONLY commodity techniques are present with no specialized/signature techniques, apply dampening
            has_signature = any(d["rarity_tier"] in ("signature", "specialized") for d in driver_techniques)
            if not has_signature:
                distinctiveness_factor *= 0.40  # Heavy dampening for pure commodity noise

            tech_sim = round(raw_tech_sim * distinctiveness_factor, 4)
        else:
            tech_sim = 0.0

        if tech_sim > 0.0 and driver_techniques:
            for d in driver_techniques:
                d["contribution_percentage"] = round((d["contribution_score"] / raw_tech_sim) * 100, 1)
            driver_techniques.sort(key=lambda x: x["contribution_score"], reverse=True)

        # 2. Shared Malware / Tools Overlap
        malware_a = self.extract_malware_software(report_a)
        malware_b = self.extract_malware_software(report_b)
        shared_malware = sorted(list(malware_a.intersection(malware_b)))
        union_malware = malware_a.union(malware_b)
        malware_score = (len(shared_malware) / len(union_malware)) if union_malware else 0.0
        malware_score = round(malware_score, 4)

        # 3. Shared CVEs Overlap
        cves_a = self.extract_cves(report_a)
        cves_b = self.extract_cves(report_b)
        shared_cves = sorted(list(cves_a.intersection(cves_b)))
        union_cves = cves_a.union(cves_b)
        cve_score = (len(shared_cves) / len(union_cves)) if union_cves else 0.0
        if shared_cves:
            cve_score = max(cve_score, 0.85 if len(shared_cves) == 1 else 1.0)
        cve_score = round(cve_score, 4)

        # 4. Target Sector & Country Overlap
        sec_a, cou_a = self.extract_target_profile(report_a)
        sec_b, cou_b = self.extract_target_profile(report_b)
        shared_sectors = sorted(list(sec_a.intersection(sec_b)))
        shared_countries = sorted(list(cou_a.intersection(cou_b)))

        sec_score = (len(shared_sectors) / len(sec_a.union(sec_b))) if sec_a.union(sec_b) else 0.0
        cou_score = (len(shared_countries) / len(cou_a.union(cou_b))) if cou_a.union(cou_b) else 0.0
        target_score = round((0.6 * sec_score + 0.4 * cou_score), 4)

        # 5. Composite Score Calculation (Dynamic Multi-Modal Normalization)
        active_weights = {"technique": self.technique_weight}
        active_scores = {"technique": tech_sim}

        if union_malware:
            active_weights["malware"] = self.malware_weight
            active_scores["malware"] = malware_score

        if union_cves:
            active_weights["cve"] = self.cve_weight
            active_scores["cve"] = cve_score

        if sec_a or sec_b or cou_a or cou_b:
            active_weights["target"] = self.target_weight
            active_scores["target"] = target_score

        # Normalize active weights sum to 1.0
        weight_sum = sum(active_weights.values())
        composite_score = sum(active_scores[k] * (active_weights[k] / weight_sum) for k in active_weights)
        composite_score = round(min(1.0, max(0.0, composite_score)), 4)

        # 6. Actor Identity & Link Classification
        actors_a = self.extract_threat_actors(report_a)
        actors_b = self.extract_threat_actors(report_b)
        shared_actors = sorted(list(actors_a.intersection(actors_b)))

        # Determine classification
        if composite_score < self.default_threshold:
            classification = LinkClassification.INSUFFICIENT_CORRELATION.value
            badge_label = "Weak / Coincidental Overlap"
            badge_variant = "secondary"
            is_hidden_link = False
            is_confirming = False
        elif shared_actors:
            classification = LinkClassification.CONFIRMING_LINK.value
            badge_label = "Confirming Attribution Link"
            badge_variant = "info"
            is_hidden_link = False
            is_confirming = True
        elif not actors_a or not actors_b or (actors_a != actors_b):
            classification = LinkClassification.HIDDEN_CAMPAIGN_LINK.value
            badge_label = "Possible Hidden Campaign Link"
            badge_variant = "success"
            is_hidden_link = True
            is_confirming = False
        else:
            classification = LinkClassification.SECTOR_CAMPAIGN_LINK.value
            badge_label = "Sector Campaign Nexus"
            badge_variant = "warning"
            is_hidden_link = False
            is_confirming = False

        # Build analyst explanation narrative
        title_a = report_a.get("report_title") or report_a.get("report_id") or "Report A"
        title_b = report_b.get("report_title") or report_b.get("report_id") or "Report B"

        if classification == LinkClassification.HIDDEN_CAMPAIGN_LINK:
            actor_a_str = ", ".join(actors_a) if actors_a else "Unnamed / Unattributed"
            actor_b_str = ", ".join(actors_b) if actors_b else "Unnamed / Unattributed"
            top_driver_str = ", ".join(
                f"{d['technique_id']} ({d['name']}, {d['rarity_label']})"
                for d in driver_techniques[:2]
            )
            narrative = (
                f"High cross-report correlation ({round(composite_score * 100, 1)}%) detected between '{title_a}' "
                f"[{actor_a_str}] and '{title_b}' [{actor_b_str}]. "
                f"Despite different/unassigned actor nomenclature, significant TTP alignment and shared signature techniques "
                f"({top_driver_str or 'shared artifacts'}) indicate a probable hidden campaign link or common threat nexus."
            )
        elif classification == LinkClassification.CONFIRMING_LINK:
            narrative = (
                f"Confirming correlation ({round(composite_score * 100, 1)}%) corroborating shared adversary "
                f"'{', '.join(shared_actors)}'. Reports demonstrate consistent operational tradecraft across {len(driver_techniques)} overlapping techniques."
            )
        else:
            narrative = (
                f"Correlation score ({round(composite_score * 100, 1)}%) falls below distinctiveness threshold ({round(self.default_threshold * 100, 1)}%). "
                f"Overlapping behaviors are primarily commodity techniques without distinct campaign signatures."
            )

        return {
            "target_report_id": report_a.get("report_id"),
            "candidate_report_id": report_b.get("report_id"),
            "candidate_report_title": report_b.get("report_title") or report_b.get("source_name") or "Correlated Report",
            "candidate_source_org": report_b.get("source_organization") or report_b.get("source_name") or "CTI Source",
            "candidate_publication_date": report_b.get("publication_date"),
            "candidate_source_url": report_b.get("source_url"),
            "candidate_threat_actors": list(actors_b),
            "composite_score": composite_score,
            "composite_percentage": round(composite_score * 100, 1),
            "classification": classification,
            "badge_label": badge_label,
            "badge_variant": badge_variant,
            "is_hidden_link": is_hidden_link,
            "is_confirming": is_confirming,
            "sub_scores": {
                "technique_score": tech_sim,
                "raw_technique_cosine": round(raw_tech_sim, 4),
                "malware_score": malware_score,
                "cve_score": cve_score,
                "target_score": target_score,
                "active_weights": active_weights
            },
            "overlapping_techniques_count": len(driver_techniques),
            "driver_techniques": driver_techniques,
            "shared_entities": {
                "shared_actors": shared_actors,
                "shared_malware": shared_malware,
                "shared_cves": shared_cves,
                "shared_sectors": shared_sectors,
                "shared_countries": shared_countries
            },
            "analyst_explanation": narrative
        }

    def load_system_corpus(self) -> List[Dict[str, Any]]:
        """
        Gather all available reports across the system:
        - Multi-vendor campaign benchmark corpus
        - Ground truth evaluation reports
        - Completed jobs on disk
        """
        if self._corpus_cache is not None:
            return self._corpus_cache

        reports: List[Dict[str, Any]] = []
        seen_ids: Set[str] = set()

        # 1. Load from campaign correlation corpus
        if CAMPAIGN_CORPUS_PATH.exists():
            try:
                with open(CAMPAIGN_CORPUS_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for r in data.get("reports", []):
                        rid = r.get("report_id")
                        if rid and rid not in seen_ids:
                            reports.append(r)
                            seen_ids.add(rid)
            except Exception as e:
                print(f"[CorrelationEngine] Error reading campaign corpus: {e}")

        # 2. Load from ground truth eval reports
        if EVAL_GROUND_TRUTH_PATH.exists():
            try:
                with open(EVAL_GROUND_TRUTH_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for r in data.get("reports", []):
                        rid = r.get("eval_id") or r.get("report_id")
                        if rid and rid not in seen_ids:
                            techs = [
                                {
                                    "technique_id": a.get("technique_id"),
                                    "technique_name": a.get("technique_name"),
                                    "confidence": 0.90,
                                    "evidence": a.get("evidence_span", "")
                                }
                                for a in r.get("annotations", [])
                                if not a.get("is_disputed")
                            ]
                            report_obj = {
                                "report_id": rid,
                                "report_title": r.get("report_title"),
                                "source_organization": r.get("source_organization"),
                                "source_url": r.get("source_url"),
                                "attack_techniques": techs,
                                "report_text": r.get("report_text", ""),
                                "threat_actors": r.get("threat_actors", []),
                                "malware_software": r.get("malware_software", []),
                                "target_sectors": r.get("target_sectors", []),
                                "cves": r.get("cves", [])
                            }
                            reports.append(report_obj)
                            seen_ids.add(rid)
            except Exception as e:
                print(f"[CorrelationEngine] Error reading ground truth: {e}")

        # 3. Load completed jobs from disk
        if JOBS_DIR.exists():
            for job_dir in JOBS_DIR.iterdir():
                if not job_dir.is_dir():
                    continue
                job_json = job_dir / "job.json"
                if job_json.exists():
                    try:
                        with open(job_json, "r", encoding="utf-8") as f:
                            jdata = json.load(f)
                            rep = jdata.get("report")
                            if rep and rep.get("attack_techniques"):
                                rid = rep.get("report_id") or jdata.get("job_id")
                                if rid and rid not in seen_ids:
                                    reports.append(rep)
                                    seen_ids.add(rid)
                    except Exception:
                        pass

        self._corpus_cache = reports
        return reports

    def find_correlated_reports(
        self,
        target_report: Dict[str, Any],
        candidate_reports: Optional[List[Dict[str, Any]]] = None,
        top_k: int = 5,
        min_threshold: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Rank and return all correlated reports for a given target report.
        """
        threshold = min_threshold if min_threshold is not None else self.default_threshold
        candidates = candidate_reports if candidate_reports is not None else self.load_system_corpus()

        target_id = target_report.get("report_id")
        target_title = target_report.get("report_title") or "Target Analysis Report"

        matches: List[Dict[str, Any]] = []

        for candidate in candidates:
            cand_id = candidate.get("report_id")
            # Do not self-correlate identical report
            if target_id and cand_id and target_id == cand_id:
                continue
            if candidate.get("report_title") and candidate.get("report_title") == target_report.get("report_title"):
                continue

            pair_res = self.compare_report_pair(target_report, candidate)
            if pair_res["composite_score"] >= threshold:
                matches.append(pair_res)

        # Sort descending by composite correlation score
        matches.sort(key=lambda x: x["composite_score"], reverse=True)
        top_matches = matches[:top_k]

        has_correlations = len(top_matches) > 0
        hidden_links_count = sum(1 for m in top_matches if m["is_hidden_link"])
        confirming_links_count = sum(1 for m in top_matches if m["is_confirming"])

        if has_correlations:
            best_match = top_matches[0]
            summary = (
                f"Identified {len(top_matches)} correlated report(s) exceeding the {round(threshold * 100, 1)}% distinctiveness threshold. "
                f"Top correlation: '{best_match['candidate_report_title']}' ({best_match['composite_percentage']}% composite match). "
                f"Found {hidden_links_count} probable hidden campaign link(s) across distinct or uncataloged actor designations."
            )
        else:
            summary = (
                f"No cross-report correlations exceeded the {round(threshold * 100, 1)}% distinctiveness threshold. "
                f"Extracted TTPs and entities do not exhibit statistically meaningful campaign overlap with cataloged reports."
            )

        return {
            "status": "success",
            "target_report_id": target_id,
            "target_report_title": target_title,
            "threshold_used": threshold,
            "total_candidates_evaluated": len(candidates),
            "correlated_reports_count": len(top_matches),
            "hidden_links_count": hidden_links_count,
            "confirming_links_count": confirming_links_count,
            "summary": summary,
            "correlated_reports": top_matches
        }


# Global Singleton Instance
_CORRELATION_ENGINE: Optional[ReportCorrelationEngine] = None


def get_correlation_engine() -> ReportCorrelationEngine:
    """Return the global ReportCorrelationEngine instance."""
    global _CORRELATION_ENGINE
    if _CORRELATION_ENGINE is None:
        _CORRELATION_ENGINE = ReportCorrelationEngine()
    return _CORRELATION_ENGINE


def correlate_reports_for_job(job_id: str, top_k: int = 5, threshold: float = DEFAULT_CORRELATION_THRESHOLD) -> Dict[str, Any]:
    """Helper to correlate a completed job against the system corpus."""
    engine = get_correlation_engine()
    corpus = engine.load_system_corpus()

    target_report = None
    for r in corpus:
        if r.get("report_id") == job_id or r.get("job_id") == job_id:
            target_report = r
            break

    if not target_report:
        job_dir = JOBS_DIR / job_id
        job_json = job_dir / "job.json"
        if job_json.exists():
            with open(job_json, "r", encoding="utf-8") as f:
                jdata = json.load(f)
                target_report = jdata.get("report")

    if not target_report:
        raise ValueError(f"Report or Job '{job_id}' not found for correlation analysis.")

    return engine.find_correlated_reports(target_report, candidate_reports=corpus, top_k=top_k, min_threshold=threshold)
