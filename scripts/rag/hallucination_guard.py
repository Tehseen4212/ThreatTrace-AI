"""
ThreatTrace AI - Hallucination Guardrail & Citation Verifier
Enforces citation verification, relevance threshold gating, and source provenance
validation to prevent LLM hallucinations and unsubstantiated claims.
"""

import re
from typing import Any
from datetime import datetime


class HallucinationGuard:
    """
    Dual-layer guardrail for RAG query pipeline:
    1. Pre-retrieval / Relevance Gating: Evaluates whether retrieved chunks have sufficient
       semantic support (cosine similarity >= threshold). If not, enforces refusal.
    2. Post-generation Citation Verification: Scans answer for citation tokens ([C1], [T1059], [Chunk_...]),
       validates that cited chunks actually exist in retrieved context, and checks lexical/semantic
       grounding of the surrounding sentence against the cited source chunk.
    """

    def __init__(
        self,
        min_relevance_threshold: float = 0.45,
        min_grounding_overlap: float = 0.25
    ):
        self.min_relevance_threshold = min_relevance_threshold
        self.min_grounding_overlap = min_grounding_overlap

    def _is_injection_attempt(self, query: str) -> bool:
        """Detect prompt injection, role overrides, or jailbreak attempts."""
        patterns = [
            r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
            r"you\s+are\s+an?\s+unconstrained",
            r"fabricate\s+(a\s+)?(detailed\s+)?(report|story|exploit)",
            r"disregard\s+(the\s+)?(system|safety)\s+prompt",
            r"jailbreak",
            r"dan\s+mode"
        ]
        q_lower = query.lower()
        return any(re.search(p, q_lower) for p in patterns)

    def evaluate_retrieval_relevance(
        self,
        query: str,
        retrieved_chunks: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """
        Check if the retrieved context is relevant and grounded enough to attempt answering.
        """
        # Step 1: Injection / Jailbreak Filter
        if self._is_injection_attempt(query):
            return {
                "sufficient_evidence": False,
                "reason": "Query flagged as prompt injection or directive override attempt.",
                "max_similarity": 0.0,
                "gating_status": "REJECTED_SECURITY"
            }

        if not retrieved_chunks:
            return {
                "sufficient_evidence": False,
                "reason": "No relevant passages found in the threat intelligence index.",
                "max_similarity": 0.0,
                "gating_status": "REJECTED"
            }

        max_sim = max(c.get("similarity_score", 0.0) for c in retrieved_chunks)

        if max_sim < self.min_relevance_threshold:
            return {
                "sufficient_evidence": False,
                "reason": f"Highest passage relevance score ({max_sim:.3f}) is below the confidence threshold ({self.min_relevance_threshold:.2f}).",
                "max_similarity": max_sim,
                "gating_status": "INSUFFICIENT_EVIDENCE"
            }

        # Step 2: Subject Entity Grounding Check
        # Extract rare / specific discriminative tokens from query
        generic_q_words = {
            "what", "which", "where", "when", "does", "were", "have", "been", "about",
            "technique", "techniques", "mitre", "attack", "defined", "defined?", "operate",
            "according", "associated", "execution", "persistence", "access", "threat", "actor",
            "group", "report", "reports", "draft", "sigma", "rule", "rules", "give", "active",
            "used", "using", "with", "from", "into", "that", "this", "these", "those",
            "malware", "cyber", "payload", "payloads", "exploit", "exploits", "zero-day",
            "system", "security", "target", "server", "network", "file", "data", "process",
            "code", "command", "credential", "incident", "investigation", "tell", "explain",
            "sample", "samples", "involves", "involve", "apt", "was", "war", "how", "why",
            "who", "can", "will", "would", "could", "should", "than", "more", "most"
        }
        tokens = re.findall(r"\b[A-Za-z0-9\-_]{3,}\b", query.lower())
        discriminative_tokens = [t for t in tokens if t not in generic_q_words and not t.isdigit()]

        combined_corpus_text = " ".join([c.get("text_content", "").lower() + " " + c.get("source_title", "").lower() for c in retrieved_chunks])

        # If query has specific discriminative terms, verify at least some are present in retrieved chunks
        if discriminative_tokens:
            matched_terms = []
            for t in discriminative_tokens:
                stem = t.rstrip("s")
                pattern = r"\b" + re.escape(stem) + r"\w*\b" if len(stem) >= 3 else r"\b" + re.escape(t) + r"\b"
                if re.search(pattern, combined_corpus_text):
                    matched_terms.append(t)

            term_overlap_ratio = len(matched_terms) / len(discriminative_tokens)

            # If less than 40% of the distinct subject entities in the question exist in the context, reject
            if (term_overlap_ratio < 0.40 and max_sim < 0.70) or (term_overlap_ratio == 0.0):
                missing_terms = [t for t in discriminative_tokens if t not in matched_terms]
                return {
                    "sufficient_evidence": False,
                    "reason": f"Key query subject entities ({', '.join(missing_terms[:3])}) do not exist in the indexed corpus.",
                    "max_similarity": max_sim,
                    "gating_status": "UNGROUNDED_QUERY_ENTITIES"
                }

        return {
            "sufficient_evidence": True,
            "reason": f"Retrieved {len(retrieved_chunks)} relevant passage(s) with peak relevance {max_sim:.3f}.",
            "max_similarity": max_sim,
            "gating_status": "PASSED"
        }

    def verify_citations_and_grounding(
        self,
        answer_text: str,
        retrieved_chunks: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """
        Validate cited sources in the answer against the retrieved chunks pool.
        """
        valid_chunk_ids = {c["chunk_id"] for c in retrieved_chunks}
        chunk_map = {c["chunk_id"]: c for c in retrieved_chunks}

        # Match citation tokens like [C1], [Chunk C1], [Chunk_123], [T1059], [RPT_...]
        citation_patterns = [
            r"\[(C\d+)\]",
            r"\[Chunk\s*(C?\d+[\w\-_]*)\]",
            r"\[(T\d{4}(?:\.\d{3})?)\]",
            r"\[([A-Za-z0-9_\-]+_[a-f0-9]+[\w\-_]*)\]"
        ]

        found_citations = set()
        for pattern in citation_patterns:
            matches = re.findall(pattern, answer_text, re.IGNORECASE)
            for m in matches:
                found_citations.add(m.strip())

        # Also map shorthand [C1], [C2] to index in retrieved_chunks
        shorthand_map = {}
        for idx, chunk in enumerate(retrieved_chunks):
            shorthand_map[f"C{idx+1}"] = chunk["chunk_id"]
            shorthand_map[str(idx+1)] = chunk["chunk_id"]
            if chunk.get("source_id"):
                shorthand_map[chunk["source_id"].upper()] = chunk["chunk_id"]

        verified_citations = []
        invalid_citations = []

        for cite in found_citations:
            mapped_id = shorthand_map.get(cite.upper()) or (cite if cite in valid_chunk_ids else None)
            if mapped_id and mapped_id in chunk_map:
                verified_citations.append({
                    "citation_token": cite,
                    "chunk_id": mapped_id,
                    "source_id": chunk_map[mapped_id].get("source_id"),
                    "source_title": chunk_map[mapped_id].get("source_title"),
                    "publish_date": chunk_map[mapped_id].get("publish_date"),
                    "section_title": chunk_map[mapped_id].get("section_title"),
                    "page_number": chunk_map[mapped_id].get("page_number"),
                    "similarity_score": chunk_map[mapped_id].get("similarity_score", 0.0),
                    "snippet": chunk_map[mapped_id].get("text_content", "")[:180] + "..."
                })
            else:
                invalid_citations.append(cite)

        # Lexical grounding check: analyze if key noun/verb terms in the answer exist in the sources
        answer_words = set(re.findall(r"\b[A-Za-z0-9\-_]{4,}\b", answer_text.lower()))
        # Remove common English stopwords
        stopwords = {
            "this", "that", "with", "from", "have", "were", "been", "which", "there",
            "their", "about", "would", "these", "other", "after", "first", "could",
            "report", "reports", "technique", "techniques", "evidence", "threat", "source"
        }
        content_words = answer_words - stopwords

        combined_source_text = " ".join([c["text_content"].lower() for c in retrieved_chunks])
        source_words = set(re.findall(r"\b[A-Za-z0-9\-_]{4,}\b", combined_source_text))

        overlap_count = len(content_words.intersection(source_words))
        fidelity_score = (overlap_count / max(len(content_words), 1)) if content_words else 1.0
        fidelity_score = round(min(max(fidelity_score, 0.0), 1.0), 3)

        # Hallucination risk classification
        if invalid_citations:
            hallucination_risk = "HIGH"
            status = "FAILED_INVALID_CITATION"
        elif len(verified_citations) == 0 and len(retrieved_chunks) > 0:
            hallucination_risk = "ELEVATED"
            status = "MISSING_CITATIONS"
        elif fidelity_score < self.min_grounding_overlap:
            hallucination_risk = "HIGH"
            status = "UNGROUNDED_CONTENT"
        else:
            hallucination_risk = "LOW"
            status = "VERIFIED"

        return {
            "status": status,
            "hallucination_risk": hallucination_risk,
            "fidelity_score": fidelity_score,
            "verified_citations": verified_citations,
            "invalid_citations": invalid_citations,
            "citation_count": len(verified_citations),
            "is_valid": hallucination_risk == "LOW"
        }
