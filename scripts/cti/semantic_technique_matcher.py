import os
import sys
import re
import json
import csv
from pathlib import Path
from typing import Any
import numpy as np

# Project root setup
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_MODEL_NAME = os.environ.get("THREATTRACE_EMBEDDING_MODEL", "all-mpnet-base-v2")
TECHNIQUES_CSV_FILE = PROJECT_ROOT / "data" / "processed" / "mitre" / "techniques.csv"
STIX_DATASET_FILE = PROJECT_ROOT / "data" / "raw" / "mitre" / "enterprise-attack.json"
CACHE_EMBEDDINGS_FILE = PROJECT_ROOT / "data" / "processed" / "mitre" / "technique_embeddings_mpnet.npz"

DEFAULT_SEMANTIC_THRESHOLD = float(os.environ.get("SEMANTIC_MATCH_THRESHOLD", 0.76))

_MATCHER_SINGLETON = None


def load_tactic_mappings(stix_path: Path = STIX_DATASET_FILE) -> dict[str, str]:
    """Load MITRE technique ID to primary tactic mapping from STIX catalog."""
    tactic_map = {}
    if not stix_path.exists():
        return tactic_map

    try:
        with stix_path.open("r", encoding="utf-8") as f:
            stix_data = json.load(f)

        for obj in stix_data.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tid = ref.get("external_id")
                    if tid:
                        phases = [
                            p.get("phase_name", "")
                            for p in obj.get("kill_chain_phases", [])
                            if p.get("kill_chain_name") == "mitre-attack"
                        ]
                        if phases:
                            tactic_map[tid.upper().strip()] = phases[0]
                    break
    except Exception:
        pass
    return tactic_map


class SemanticTechniqueMatcher:
    """
    High-performance semantic technique matcher using Sentence Transformers (all-mpnet-base-v2).
    Generates and caches normalized embeddings for all MITRE ATT&CK techniques on disk,
    chunks unstructured CTI text, and computes cosine similarity to identify behavioural TTPs.
    """

    def __init__(
        self,
        model_name: str = DEFAULT_MODEL_NAME,
        techniques_csv: Path = TECHNIQUES_CSV_FILE,
        cache_file: Path = CACHE_EMBEDDINGS_FILE,
        threshold: float = DEFAULT_SEMANTIC_THRESHOLD
    ):
        self.model_name = model_name
        self.techniques_csv = Path(techniques_csv)
        self.cache_file = Path(cache_file)
        self.default_threshold = threshold

        self._model = None
        self.technique_ids: list[str] = []
        self.technique_names: list[str] = []
        self.tactics: list[str] = []
        self.descriptions: list[str] = []
        self.technique_embeddings: np.ndarray | None = None
        self.id_to_index: dict[str, int] = {}
        self.tactic_map: dict[str, str] = load_tactic_mappings()

        self._initialize_index()

    @property
    def model(self):
        """Lazy-load SentenceTransformer model to keep startup fast."""
        if self._model is None:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name)
        return self._model

    def _clean_description(self, raw_desc: str) -> str:
        """Strip markdown citations, html tags, and truncate to first 1-2 core paragraphs."""
        if not raw_desc:
            return ""
        # Take first 1-2 paragraphs
        paragraphs = [p.strip() for p in raw_desc.split("\n\n") if p.strip()]
        first_paras = " ".join(paragraphs[:2]) if paragraphs else raw_desc
        clean = re.sub(r'\(Citation:[^)]+\)', '', first_paras)
        clean = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', clean)
        clean = re.sub(r'<[^>]+>', '', clean)
        clean = re.sub(r'\s+', ' ', clean).strip()
        return clean

    def _initialize_index(self):
        """Load technique embeddings from disk cache if present, otherwise compute and cache."""
        if self.cache_file.exists():
            try:
                data = np.load(str(self.cache_file), allow_pickle=True)
                self.technique_ids = list(data["technique_ids"])
                self.technique_names = list(data["technique_names"])
                self.tactics = list(data["tactics"])
                self.descriptions = list(data["descriptions"])
                self.technique_embeddings = data["embeddings"]
                self.id_to_index = {tid: idx for idx, tid in enumerate(self.technique_ids)}
                return
            except Exception as e:
                print(f"[SemanticMatcher] Cache loading failed, rebuilding: {e}", file=sys.stderr)

        self._build_and_cache_index()

    def _build_and_cache_index(self):
        """Build semantic representation for each technique and compute normalized embeddings."""
        if not self.techniques_csv.exists():
            raise FileNotFoundError(f"Techniques CSV not found at {self.techniques_csv}")

        records = []
        with self.techniques_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                tid = row.get("technique_id", "").strip().upper()
                name = row.get("name", "").strip()
                desc = row.get("description", "").strip()

                if not tid or not name:
                    continue

                tactic = self.tactic_map.get(tid, "general")
                clean_desc = self._clean_description(desc)
                tactic_display = tactic.replace("-", " ").title()

                # Semantic profile optimized for retrieval: ID + Canonical Name + Tactic + Functional summary
                repr_text = f"ATT&CK Technique {tid}: {name}. Tactic: {tactic_display}. Summary: {clean_desc}"

                records.append({
                    "technique_id": tid,
                    "name": name,
                    "tactic": tactic,
                    "description": clean_desc,
                    "repr_text": repr_text
                })

        self.technique_ids = [r["technique_id"] for r in records]
        self.technique_names = [r["name"] for r in records]
        self.tactics = [r["tactic"] for r in records]
        self.descriptions = [r["description"] for r in records]
        self.id_to_index = {tid: idx for idx, tid in enumerate(self.technique_ids)}

        texts_to_embed = [r["repr_text"] for r in records]
        raw_embeddings = self.model.encode(texts_to_embed, show_progress_bar=False, normalize_embeddings=True)
        self.technique_embeddings = np.array(raw_embeddings, dtype=np.float32)

        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(
            str(self.cache_file),
            technique_ids=np.array(self.technique_ids),
            technique_names=np.array(self.technique_names),
            tactics=np.array(self.tactics),
            descriptions=np.array(self.descriptions),
            embeddings=self.technique_embeddings
        )

    def chunk_text(self, text: str) -> list[str]:
        """
        Split CTI text into candidate sentences and short sliding multi-sentence spans.
        Filters out noise, URLs, headers, figure captions, footnotes, and defensive mitigations.
        """
        if not text:
            return []

        from scripts.cti.map_mitre_techniques import score_evidence_context

        # Sentence split on punctuation + whitespace or line breaks
        raw_sentences = re.split(r'(?<=[.!?])\s+|\n{2,}', text)
        cleaned_sentences = []

        for s in raw_sentences:
            s_clean = re.sub(r'\s+', ' ', s).strip()
            # Filter non-informative fragments (<20 chars, pure numbers, urls)
            if (
                len(s_clean) >= 25
                and not s_clean.startswith("http")
                and not re.match(r'^(?:Figure|Table|Page|Footnote|\d+)\b', s_clean, re.I)
                and score_evidence_context(s_clean) > 0
            ):
                cleaned_sentences.append(s_clean)

        chunks = list(cleaned_sentences)

        # Add 2-sentence sliding windows for multi-sentence behavioural contexts
        for i in range(len(cleaned_sentences) - 1):
            combined = f"{cleaned_sentences[i]} {cleaned_sentences[i+1]}"
            if len(combined) <= 350 and score_evidence_context(combined) > 0:
                chunks.append(combined)

        return chunks

    def match_techniques(
        self,
        text: str,
        threshold: float | None = None,
        top_k: int = 30
    ) -> list[dict[str, Any]]:
        """
        Extract behavioural MITRE ATT&CK techniques from unstructured CTI text using dense embeddings.
        Returns list of candidate technique mappings with evidence snippets and confidence scores.
        """
        if not text or self.technique_embeddings is None:
            return []

        thresh = threshold if threshold is not None else self.default_threshold
        chunks = self.chunk_text(text)
        if not chunks:
            return []

        # Embed input chunks with L2 normalization
        chunk_embeddings = self.model.encode(chunks, show_progress_bar=False, normalize_embeddings=True)
        chunk_embeddings = np.array(chunk_embeddings, dtype=np.float32)

        # Dot product with pre-normalized MITRE technique embeddings gives exact Cosine Similarity
        similarity_matrix = np.dot(chunk_embeddings, self.technique_embeddings.T)

        matches_by_id: dict[str, dict[str, Any]] = {}

        for chunk_idx, chunk in enumerate(chunks):
            scores = similarity_matrix[chunk_idx]
            above_thresh_indices = np.where(scores >= thresh)[0]

            for tech_idx in above_thresh_indices:
                score = float(scores[tech_idx])
                tid = self.technique_ids[tech_idx]
                name = self.technique_names[tech_idx]
                tactic = self.tactics[tech_idx]

                # If technique already matched by another chunk, keep the highest confidence evidence
                if tid not in matches_by_id or score > matches_by_id[tid]["confidence"]:
                    matches_by_id[tid] = {
                        "technique_id": tid,
                        "technique_name": name,
                        "tactic": tactic,
                        "evidence": chunk,
                        "confidence": round(score, 4),
                        "match_source": "semantic_match",
                        "reason": f"Semantic similarity to technique description (score: {score:.2f})"
                    }

        sorted_matches = sorted(
            matches_by_id.values(),
            key=lambda x: x["confidence"],
            reverse=True
        )

        return sorted_matches[:top_k]


def get_semantic_matcher(threshold: float = DEFAULT_SEMANTIC_THRESHOLD) -> SemanticTechniqueMatcher:
    """Singleton getter for SemanticTechniqueMatcher instance."""
    global _MATCHER_SINGLETON
    if _MATCHER_SINGLETON is None:
        _MATCHER_SINGLETON = SemanticTechniqueMatcher(threshold=threshold)
    elif threshold != _MATCHER_SINGLETON.default_threshold:
        _MATCHER_SINGLETON.default_threshold = threshold
    return _MATCHER_SINGLETON


def merge_technique_mappings(
    keyword_matches: list[dict[str, Any]],
    semantic_matches: list[dict[str, Any]],
    tactic_map: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    """
    Merge keyword/regex matches and semantic embedding matches into a unified, deduplicated list.
    Preserves provenance metadata (match_source = keyword_match | semantic_match | both),
    boosts corroborated confidence scores, and retains the most descriptive evidence.
    """
    if tactic_map is None:
        tactic_map = load_tactic_mappings()

    merged_by_id: dict[str, dict[str, Any]] = {}

    # 1. Process Keyword Matches
    for km in keyword_matches:
        tid = km.get("technique_id", "").strip().upper()
        name = km.get("technique_name", "")
        evidence = km.get("evidence", "")
        tactic = km.get("tactic") or tactic_map.get(tid, "general")
        conf = float(km.get("confidence", 0.95))

        merged_by_id[tid] = {
            "technique_id": tid,
            "technique_name": name,
            "tactic": tactic,
            "evidence": evidence,
            "confidence": conf,
            "match_source": "keyword_match",
            "reason": "Exact keyword/alias match"
        }

    # 2. Merge Semantic Matches
    for sm in semantic_matches:
        tid = sm.get("technique_id", "").strip().upper()
        name = sm.get("technique_name", "")
        evidence = sm.get("evidence", "")
        tactic = sm.get("tactic") or tactic_map.get(tid, "general")
        sem_conf = float(sm.get("confidence", 0.75))

        if tid in merged_by_id:
            # Corroborated match in both keyword and semantic layers
            km_entry = merged_by_id[tid]
            boosted_conf = min(1.0, round(max(km_entry["confidence"], sem_conf) + 0.05, 4))

            from scripts.cti.map_mitre_techniques import score_evidence_context
            score_km = score_evidence_context(km_entry.get("evidence") or "")
            score_sm = score_evidence_context(evidence or "")
            best_evidence = evidence if score_sm > score_km else km_entry["evidence"]

            merged_by_id[tid] = {
                "technique_id": tid,
                "technique_name": name or km_entry["technique_name"],
                "tactic": tactic,
                "evidence": best_evidence,
                "confidence": boosted_conf,
                "match_source": "both",
                "reason": f"Corroborated by both keyword and semantic similarity (score: {sem_conf:.2f})"
            }
        else:
            merged_by_id[tid] = {
                "technique_id": tid,
                "technique_name": name,
                "tactic": tactic,
                "evidence": evidence,
                "confidence": sem_conf,
                "match_source": "semantic_match",
                "reason": sm.get("reason", f"Semantic similarity to technique description (score: {sem_conf:.2f})")
            }

    # Sort merged techniques by confidence descending, then technique ID
    result = sorted(
        merged_by_id.values(),
        key=lambda x: (-x["confidence"], x["technique_id"])
    )

    return result
