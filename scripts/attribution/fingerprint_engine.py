"""
ThreatTrace AI - Threat Actor Fingerprinting & Probabilistic Attribution Engine
Computes inverse document frequency (IDF) rarity weights across MITRE Enterprise ATT&CK
threat actors, constructs weighted behavioral fingerprints, and ranks actor consistency
with exact mathematical feature attribution.
"""

import json
import math
import os
from enum import Enum
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
STIX_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "mitre" / "enterprise-attack.json"
TECHNIQUES_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "techniques.csv"
RARITY_WEIGHTS_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "technique_rarity_weights.json"
ACTOR_FINGERPRINTS_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "actor_fingerprints.json"

DEFAULT_MIN_SIMILARITY_THRESHOLD = 0.18
MIN_TECHNIQUES_FOR_ATTRIBUTION = 2


class AttributionVerdict(str, Enum):
    HIGH_CONSISTENCY = "HIGH_CONSISTENCY"
    MODERATE_CONSISTENCY = "MODERATE_CONSISTENCY"
    LOW_CONSISTENCY = "LOW_CONSISTENCY"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class ThreatActorFingerprinter:
    """
    Rarity-weighted TF-IDF vector space model for threat actor attribution.
    """

    def __init__(self):
        self.total_actors = 0
        self.technique_doc_freq: Dict[str, int] = {}       # tech_id -> count of actors using it
        self.technique_rarity_weights: Dict[str, float] = {} # tech_id -> smooth IDF weight
        self.technique_names: Dict[str, str] = {}           # tech_id -> human readable name
        self.actor_profiles: Dict[str, Dict[str, Any]] = {}  # actor_id -> metadata & normalized vector
        self.initialized = False

    def initialize(self, force: bool = False):
        """Build or load precomputed rarity weights and actor fingerprints."""
        if self.initialized and not force:
            return

        # Attempt fast load from disk cache if present and not forced
        if not force and RARITY_WEIGHTS_PATH.exists() and ACTOR_FINGERPRINTS_PATH.exists():
            try:
                self._load_from_cache()
                self.initialized = True
                return
            except Exception as e:
                print(f"[FingerprintEngine] Cache load failed ({e}), recomputing from STIX bundle...")

        self._compute_from_mitre_data()
        self._save_to_cache()
        self.initialized = True

    def _compute_from_mitre_data(self):
        """Parse enterprise-attack.json and compute global technique IDF and actor vectors."""
        if not STIX_RAW_PATH.exists():
            raise FileNotFoundError(f"MITRE STIX dataset not found at {STIX_RAW_PATH}")

        with open(STIX_RAW_PATH, "r", encoding="utf-8") as f:
            bundle = json.load(f)

        actors_raw: Dict[str, Dict[str, Any]] = {}
        techs_raw: Dict[str, Dict[str, Any]] = {}

        for obj in bundle.get("objects", []):
            if obj.get("type") == "intrusion-set" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                mitre_id = next(
                    (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    obj.get("name")
                )
                actors_raw[obj["id"]] = {
                    "actor_id": mitre_id,
                    "name": obj.get("name", mitre_id),
                    "aliases": obj.get("aliases", []),
                    "description": obj.get("description", "")
                }
            elif obj.get("type") == "attack-pattern" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                tid = next(
                    (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    None
                )
                if tid:
                    techs_raw[obj["id"]] = {
                        "technique_id": tid,
                        "name": obj.get("name", tid)
                    }
                    self.technique_names[tid] = obj.get("name", tid)

        # Build actor -> technique sets
        actor_techniques_map: Dict[str, Set[str]] = {a_id: set() for a_id in actors_raw.keys()}
        technique_actors_map: Dict[str, Set[str]] = {}

        for obj in bundle.get("objects", []):
            if obj.get("type") == "relationship" and obj.get("relationship_type") == "uses":
                src = obj.get("source_ref")
                tgt = obj.get("target_ref")
                if src in actors_raw and tgt in techs_raw:
                    tid = techs_raw[tgt]["technique_id"]
                    actor_techniques_map[src].add(tid)
                    if tid not in technique_actors_map:
                        technique_actors_map[tid] = set()
                    technique_actors_map[tid].add(src)

        self.total_actors = len(actors_raw)
        self.technique_doc_freq = {tid: len(actors) for tid, actors in technique_actors_map.items()}

        # 1. Compute smooth IDF for all cataloged techniques:
        # IDF(t) = ln((N + 1) / (n_t + 1)) + 1.0
        # Common techniques (e.g. n_t=88) -> ~1.69
        # Rare techniques (e.g. n_t=1)   -> ~5.48
        self.technique_rarity_weights = {}
        for tid in techs_raw.values():
            t_id = tid["technique_id"]
            n_t = self.technique_doc_freq.get(t_id, 0)
            idf = math.log((self.total_actors + 1.0) / (n_t + 1.0)) + 1.0
            self.technique_rarity_weights[t_id] = round(idf, 4)

        # 2. Build normalized actor fingerprint vectors
        self.actor_profiles = {}
        for stix_id, meta in actors_raw.items():
            used_techs = list(actor_techniques_map.get(stix_id, set()))
            if not used_techs:
                continue

            raw_vector: Dict[str, float] = {}
            sum_sq = 0.0

            for tid in used_techs:
                weight = self.technique_rarity_weights.get(tid, 1.0)
                raw_vector[tid] = weight
                sum_sq += weight * weight

            norm = math.sqrt(sum_sq) if sum_sq > 0 else 1.0
            normalized_vector = {tid: round(w / norm, 5) for tid, w in raw_vector.items()}

            self.actor_profiles[meta["actor_id"]] = {
                "actor_id": meta["actor_id"],
                "name": meta["name"],
                "aliases": meta["aliases"],
                "technique_count": len(used_techs),
                "techniques": used_techs,
                "vector": normalized_vector,
                "norm": round(norm, 4)
            }

    def _save_to_cache(self):
        """Save computed tables to disk cache."""
        try:
            RARITY_WEIGHTS_PATH.parent.mkdir(parents=True, exist_ok=True)
            with open(RARITY_WEIGHTS_PATH, "w", encoding="utf-8") as f:
                json.dump({
                    "total_actors": self.total_actors,
                    "weights": self.technique_rarity_weights,
                    "doc_freq": self.technique_doc_freq,
                    "names": self.technique_names
                }, f, indent=2)

            with open(ACTOR_FINGERPRINTS_PATH, "w", encoding="utf-8") as f:
                json.dump(self.actor_profiles, f, indent=2)
        except Exception as e:
            print(f"[FingerprintEngine] Warning: Could not write cache files: {e}")

    def _load_from_cache(self):
        """Load precomputed weights and actor fingerprints from disk cache."""
        with open(RARITY_WEIGHTS_PATH, "r", encoding="utf-8") as f:
            weights_data = json.load(f)
            self.total_actors = weights_data.get("total_actors", 176)
            self.technique_rarity_weights = weights_data.get("weights", {})
            self.technique_doc_freq = weights_data.get("doc_freq", {})
            self.technique_names = weights_data.get("names", {})

        with open(ACTOR_FINGERPRINTS_PATH, "r", encoding="utf-8") as f:
            self.actor_profiles = json.load(f)

        # If doc_freq was not in older cache, populate from actor_profiles
        if not self.technique_doc_freq:
            freq: Dict[str, int] = {}
            for prof in self.actor_profiles.values():
                for tid in prof.get("techniques", []):
                    freq[tid] = freq.get(tid, 0) + 1
            self.technique_doc_freq = freq

    def get_technique_rarity(self, technique_id: str) -> Dict[str, Any]:
        """Return IDF weight, actor usage count, and rarity categorization."""
        self.initialize()
        clean_id = technique_id.strip().upper()
        weight = self.technique_rarity_weights.get(clean_id)
        if weight is None:
            # Default weight for uncataloged technique
            weight = round(math.log((self.total_actors + 1.0) / 2.0) + 1.0, 4)

        actor_count = self.technique_doc_freq.get(clean_id, 0)
        if actor_count == 0 and weight is not None and self.total_actors > 0:
            # Invert smooth IDF formula: IDF = ln((N+1)/(n_t+1)) + 1 -> n_t = (N+1)/exp(IDF-1) - 1
            try:
                inferred = max(0, int(round((self.total_actors + 1.0) / math.exp(weight - 1.0) - 1.0)))
                actor_count = inferred
            except Exception:
                actor_count = 0

        actor_pct = (actor_count / self.total_actors) if self.total_actors > 0 else 1.0

        # Distinctiveness categorization
        if (actor_pct <= 0.05 or weight >= 3.8) and actor_pct <= 0.20:
            rarity_label = "High Distinctiveness"
            rarity_tier = "signature"
            badge_color = "#e02424"  # Crimson
        elif actor_pct <= 0.20 or (weight >= 2.5 and actor_pct <= 0.35):
            rarity_label = "Moderate Distinctiveness"
            rarity_tier = "specialized"
            badge_color = "#d97706"  # Amber
        else:
            rarity_label = "Common Commodity"
            rarity_tier = "commodity"
            badge_color = "#4b5563"  # Slate

        return {
            "technique_id": clean_id,
            "name": self.technique_names.get(clean_id, clean_id),
            "weight": weight,
            "actor_count": actor_count,
            "actor_percentage": round(actor_pct * 100, 1),
            "rarity_label": rarity_label,
            "rarity_tier": rarity_tier,
            "badge_color": badge_color
        }

    def compute_attribution(
        self,
        extracted_techniques: List[Dict[str, Any]],
        top_k: int = 3,
        threshold: float = DEFAULT_MIN_SIMILARITY_THRESHOLD
    ) -> Dict[str, Any]:
        """
        Compute probabilistic behavioral similarity between extracted techniques
        and all 176 MITRE threat actor profiles.
        
        Args:
            extracted_techniques: List of dicts with 'technique_id', optional 'confidence', 'evidence'.
            top_k: Number of ranked matches to return.
            threshold: Minimum cosine similarity score for a valid behavioral match.
            
        Returns:
            Structured attribution analysis dictionary with mathematical contribution breakdown.
        """
        self.initialize()

        if not extracted_techniques or len(extracted_techniques) < MIN_TECHNIQUES_FOR_ATTRIBUTION:
            return {
                "verdict": AttributionVerdict.INSUFFICIENT_EVIDENCE.value,
                "confidence_score": 0.0,
                "confidence_level": "Insufficient Evidence",
                "summary": f"Report contains fewer than {MIN_TECHNIQUES_FOR_ATTRIBUTION} mapped techniques. Insufficient evidence for reliable behavioral attribution.",
                "threshold_used": threshold,
                "total_report_techniques": len(extracted_techniques) if extracted_techniques else 0,
                "top_matches": [],
                "distinctive_techniques": []
            }

        # 1. Construct Report Vector: v_R[t] = confidence(t) * IDF(t)
        report_raw_vec: Dict[str, float] = {}
        report_conf_map: Dict[str, float] = {}
        sum_sq = 0.0

        for item in extracted_techniques:
            tid = item.get("technique_id")
            if not tid:
                continue
            clean_id = tid.strip().upper()
            conf = float(item.get("confidence", 0.85))
            report_conf_map[clean_id] = conf
            
            idf_weight = self.technique_rarity_weights.get(clean_id)
            if idf_weight is None:
                idf_weight = round(math.log((self.total_actors + 1.0) / 2.0) + 1.0, 4)

            term_val = conf * idf_weight
            report_raw_vec[clean_id] = term_val
            sum_sq += term_val * term_val

        report_norm = math.sqrt(sum_sq) if sum_sq > 0 else 1.0
        report_norm_vec = {tid: (val / report_norm) for tid, val in report_raw_vec.items()}

        # 2. Compute Cosine Similarity & Technique Contributions against all 176 actors
        scores: List[Dict[str, Any]] = []

        for actor_id, profile in self.actor_profiles.items():
            actor_vec = profile["vector"]
            overlapping_techs = []
            total_sim = 0.0

            for tid, r_val in report_norm_vec.items():
                if tid in actor_vec:
                    a_val = actor_vec[tid]
                    # Mathematical contribution of technique t to cosine similarity
                    contrib = r_val * a_val
                    total_sim += contrib

                    rarity_meta = self.get_technique_rarity(tid)
                    overlapping_techs.append({
                        "technique_id": tid,
                        "name": rarity_meta["name"],
                        "rarity_weight": rarity_meta["weight"],
                        "rarity_label": rarity_meta["rarity_label"],
                        "rarity_tier": rarity_meta["rarity_tier"],
                        "badge_color": rarity_meta["badge_color"],
                        "contribution_score": round(contrib, 5),
                        "actor_usage_count": rarity_meta["actor_count"]
                    })

            if total_sim > 0.0 and overlapping_techs:
                # Calculate percentage contribution for each overlapping technique
                for tech in overlapping_techs:
                    tech["contribution_percentage"] = round((tech["contribution_score"] / total_sim) * 100, 1)

                # Sort driver techniques by descending contribution score
                overlapping_techs.sort(key=lambda x: x["contribution_score"], reverse=True)

                scores.append({
                    "actor_id": actor_id,
                    "actor_name": profile["name"],
                    "aliases": profile["aliases"],
                    "similarity_score": round(total_sim, 4),
                    "similarity_percentage": round(total_sim * 100, 1),
                    "overlapping_technique_count": len(overlapping_techs),
                    "total_actor_techniques": profile["technique_count"],
                    "driver_techniques": overlapping_techs
                })

        scores.sort(key=lambda x: x["similarity_score"], reverse=True)
        top_matches = scores[:top_k]

        # 3. Determine Final Verdict & Uncertainty Phrasing
        if not top_matches or top_matches[0]["similarity_score"] < threshold:
            best_score = top_matches[0]["similarity_score"] if top_matches else 0.0
            return {
                "verdict": AttributionVerdict.INSUFFICIENT_EVIDENCE.value,
                "confidence_score": round(best_score, 4),
                "confidence_level": "Insufficient Evidence",
                "summary": f"Highest behavioral similarity ({round(best_score * 100, 1)}%) is below the confidence threshold ({round(threshold * 100, 1)}%). The extracted TTPs do not uniquely isolate a known threat actor profile.",
                "threshold_used": threshold,
                "total_report_techniques": len(report_raw_vec),
                "top_matches": top_matches,
                "distinctive_techniques": [self.get_technique_rarity(tid) for tid in report_raw_vec.keys()]
            }

        best_match = top_matches[0]
        best_score = best_match["similarity_score"]

        # Check for signature vs commodity drivers
        has_signature_driver = any(t["rarity_tier"] in ("signature", "specialized") for t in best_match["driver_techniques"])

        if best_score >= 0.50 and has_signature_driver:
            verdict = AttributionVerdict.HIGH_CONSISTENCY.value
            confidence_level = "High Behavioral Consistency"
        elif best_score >= 0.30:
            verdict = AttributionVerdict.MODERATE_CONSISTENCY.value
            confidence_level = "Moderate Behavioral Consistency"
        else:
            verdict = AttributionVerdict.LOW_CONSISTENCY.value
            confidence_level = "Low / Exploratory Consistency"

        # Generate evidence-grounded summary statement
        top_drivers_str = ", ".join(
            f"{t['technique_id']} ({t['contribution_percentage']}% driver, {t['rarity_label']})"
            for t in best_match["driver_techniques"][:2]
        )
        summary_statement = (
            f"Extracted TTP profile shows {best_match['similarity_percentage']}% behavioral similarity with {best_match['actor_name']} ({best_match['actor_id']}). "
            f"Primary attribution drivers: {top_drivers_str}. "
            f"NOTE: Reflects behavioral consistency and technique rarity weighting; does not constitute definitive cryptographic attribution."
        )

        return {
            "verdict": verdict,
            "confidence_score": round(best_score, 4),
            "confidence_level": confidence_level,
            "summary": summary_statement,
            "threshold_used": threshold,
            "total_report_techniques": len(report_raw_vec),
            "top_matches": top_matches,
            "distinctive_techniques": sorted(
                [self.get_technique_rarity(tid) for tid in report_raw_vec.keys()],
                key=lambda x: x["weight"],
                reverse=True
            )
        }


# Global Singleton Instance
_FINGERPRINT_ENGINE: Optional[ThreatActorFingerprinter] = None


def get_fingerprint_engine() -> ThreatActorFingerprinter:
    """Return the global ThreatActorFingerprinter instance."""
    global _FINGERPRINT_ENGINE
    if _FINGERPRINT_ENGINE is None:
        _FINGERPRINT_ENGINE = ThreatActorFingerprinter()
        _FINGERPRINT_ENGINE.initialize()
    return _FINGERPRINT_ENGINE


def compute_attribution(
    extracted_techniques: List[Dict[str, Any]],
    top_k: int = 3,
    threshold: float = DEFAULT_MIN_SIMILARITY_THRESHOLD
) -> Dict[str, Any]:
    """Helper to compute attribution from extracted techniques."""
    return get_fingerprint_engine().compute_attribution(
        extracted_techniques=extracted_techniques,
        top_k=top_k,
        threshold=threshold
    )


def get_technique_rarity_weights() -> Dict[str, float]:
    """Return dict of all technique rarity weights."""
    return get_fingerprint_engine().technique_rarity_weights
