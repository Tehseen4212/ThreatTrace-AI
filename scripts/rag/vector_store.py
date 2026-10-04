"""
ThreatTrace AI - Vector Store & Chunk Indexing Engine
Indexes processed CTI reports, MITRE ATT&CK technique descriptions,
and CISA advisories into a persistent, high-performance vector index with
complete source metadata tracing for citation-grounded RAG.
"""

import os
import sys
import re
import json
import csv
import sqlite3
import hashlib
from pathlib import Path
from typing import Any
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.cti.semantic_technique_matcher import get_semantic_matcher, SemanticTechniqueMatcher

VECTOR_DIR = PROJECT_ROOT / "data" / "processed" / "rag"
VECTOR_DIR.mkdir(parents=True, exist_ok=True)
VECTOR_DB_FILE = VECTOR_DIR / "threat_vector_store.db"
EMBEDDINGS_CACHE_FILE = VECTOR_DIR / "threat_chunk_embeddings.npz"


class ThreatVectorStore:
    """
    Persistent SQLite + NumPy vector index with metadata tracking.
    Enables cosine similarity retrieval, source chunk provenance tracing,
    and metadata filtering across CTI reports, MITRE techniques, and CISA advisories.
    """

    def __init__(
        self,
        db_path: Path = VECTOR_DB_FILE,
        embeddings_cache: Path = EMBEDDINGS_CACHE_FILE
    ):
        self.db_path = Path(db_path)
        self.embeddings_cache = Path(embeddings_cache)
        self.matcher: SemanticTechniqueMatcher = get_semantic_matcher()
        self._init_database()
        self.chunk_ids: list[str] = []
        self.embeddings_matrix: np.ndarray | None = None
        self._load_index()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_database(self):
        """Create metadata and chunk index tables."""
        with self._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS chunks (
                    chunk_id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,       -- 'REPORT', 'MITRE_TECHNIQUE', 'CISA_ADVISORY'
                    source_id TEXT NOT NULL,         -- Report ID or Technique ID (e.g. T1059)
                    source_title TEXT NOT NULL,
                    publish_date TEXT,
                    section_title TEXT,
                    page_number INTEGER,
                    text_content TEXT NOT NULL,
                    char_count INTEGER NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_source_id ON chunks(source_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_source_type ON chunks(source_type)")
            conn.commit()

    def _load_index(self):
        """Load chunk IDs and numpy embedding vectors from disk cache if present."""
        if not self.embeddings_cache.exists():
            self._rebuild_index_if_needed()
            return

        try:
            with np.load(str(self.embeddings_cache), allow_pickle=True) as data:
                if "chunk_ids" in data and "embeddings" in data:
                    self.chunk_ids = list(data["chunk_ids"])
                    self.embeddings_matrix = data["embeddings"]
        except Exception:
            self._rebuild_index_if_needed()

    def _save_index(self):
        """Persist embeddings matrix and chunk IDs to disk."""
        if self.embeddings_matrix is not None and len(self.chunk_ids) > 0:
            np.savez_compressed(
                str(self.embeddings_cache),
                chunk_ids=np.array(self.chunk_ids, dtype=object),
                embeddings=self.embeddings_matrix
            )

    def add_chunks(self, chunks: list[dict[str, Any]], precomputed_embeddings: np.ndarray | None = None) -> int:
        """
        Add text chunks with full metadata to SQLite database and update embedding index.
        """
        if not chunks:
            return 0

        new_chunks = []
        texts_to_embed = []
        new_ids = []
        indices_to_keep = []

        with self._get_connection() as conn:
            cursor = conn.cursor()
            for idx, chunk in enumerate(chunks):
                cid = chunk.get("chunk_id")
                if not cid:
                    content_hash = hashlib.sha256(chunk["text_content"].encode("utf-8")).hexdigest()[:12]
                    cid = f"{chunk.get('source_id', 'SRC')}_{content_hash}"

                cursor.execute("SELECT 1 FROM chunks WHERE chunk_id = ?", (cid,))
                if cursor.fetchone() is None:
                    new_chunks.append({
                        "chunk_id": cid,
                        "source_type": chunk.get("source_type", "REPORT"),
                        "source_id": chunk.get("source_id", "UNKNOWN"),
                        "source_title": chunk.get("source_title", "Untitled Document"),
                        "publish_date": chunk.get("publish_date", "2024-01-01"),
                        "section_title": chunk.get("section_title", "General"),
                        "page_number": chunk.get("page_number", 1),
                        "text_content": chunk["text_content"].strip(),
                        "char_count": len(chunk["text_content"].strip())
                    })
                    texts_to_embed.append(chunk["text_content"].strip())
                    new_ids.append(cid)
                    indices_to_keep.append(idx)

            if new_chunks:
                cursor.executemany("""
                    INSERT INTO chunks (
                        chunk_id, source_type, source_id, source_title,
                        publish_date, section_title, page_number, text_content, char_count
                    ) VALUES (
                        :chunk_id, :source_type, :source_id, :source_title,
                        :publish_date, :section_title, :page_number, :text_content, :char_count
                    )
                """, new_chunks)
                conn.commit()

        if new_ids:
            if precomputed_embeddings is not None and len(precomputed_embeddings) == len(chunks):
                new_embeddings = precomputed_embeddings[indices_to_keep]
            else:
                raw_emb = self.matcher.model.encode(texts_to_embed, show_progress_bar=False, normalize_embeddings=True)
                new_embeddings = np.array(raw_emb, dtype=np.float32)

            if self.embeddings_matrix is None or len(self.chunk_ids) == 0:
                self.chunk_ids = new_ids
                self.embeddings_matrix = new_embeddings
            else:
                self.chunk_ids.extend(new_ids)
                self.embeddings_matrix = np.vstack([self.embeddings_matrix, new_embeddings])
            self._save_index()

        return len(new_chunks)

    def _rebuild_index_if_needed(self):
        """Index all default MITRE techniques and available processed reports."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT chunk_id, text_content FROM chunks")
            rows = cursor.fetchall()

        if not rows:
            self.index_mitre_techniques()
            self.index_processed_reports()
        else:
            if self.embeddings_matrix is None or len(self.chunk_ids) != len(rows):
                self.chunk_ids = [r[0] for r in rows]
                texts = [r[1] for r in rows]
                raw_emb = self.matcher.model.encode(texts, show_progress_bar=False, normalize_embeddings=True)
                self.embeddings_matrix = np.array(raw_emb, dtype=np.float32)
                self._save_index()

    def index_mitre_techniques(self) -> int:
        """Index all 697 MITRE Enterprise techniques into the vector store reusing precomputed embeddings."""
        techniques_csv = PROJECT_ROOT / "data" / "processed" / "mitre" / "techniques.csv"
        if not techniques_csv.exists():
            return 0

        # Ensure matcher is initialized
        self.matcher._initialize_index()

        chunks = []
        for idx, tid in enumerate(self.matcher.technique_ids):
            name = self.matcher.technique_names[idx]
            tactic = self.matcher.tactics[idx]
            desc = self.matcher.descriptions[idx]
            full_text = f"MITRE ATT&CK Technique {tid}: {name} (Tactic: {tactic}). Description: {desc}"

            chunks.append({
                "chunk_id": f"MITRE_{tid}",
                "source_type": "MITRE_TECHNIQUE",
                "source_id": tid,
                "source_title": f"{tid} - {name}",
                "publish_date": "2024-10-01",
                "section_title": f"Tactic: {tactic}",
                "page_number": 1,
                "text_content": full_text
            })

        return self.add_chunks(chunks, precomputed_embeddings=self.matcher.technique_embeddings)

    def index_processed_reports(self) -> int:
        """Chunk and index processed CTI reports from data/processed/cti/ or data/raw/cti/."""
        reports_file = PROJECT_ROOT / "data" / "processed" / "cti" / "cleaned_reports.json"
        if not reports_file.exists():
            reports_file = PROJECT_ROOT / "data" / "raw" / "cti" / "cleaned_reports.json"
        if not reports_file.exists():
            return 0

        try:
            with reports_file.open("r", encoding="utf-8") as f:
                raw_json = json.load(f)
        except Exception:
            return 0

        if isinstance(raw_json, dict) and "reports" in raw_json:
            reports = raw_json["reports"]
        elif isinstance(raw_json, list):
            reports = raw_json
        else:
            reports = [raw_json]

        chunks = []
        for rep in reports:
            if not isinstance(rep, dict):
                continue
            rid = rep.get("id") or rep.get("filename") or rep.get("source_file", "report")
            title = rep.get("title") or rep.get("filename") or rep.get("source_file", "CTI Report")
            pub_date = rep.get("publish_date") or rep.get("date") or "2024-03-15"

            # Parse pages or raw content
            pages = rep.get("extracted_pages") or rep.get("pages", [])
            if pages:
                for page in pages:
                    pnum = page.get("page", 1) or page.get("page_num", 1)
                    text = page.get("text") or page.get("cleaned_text", "")
                    paragraphs = [p.strip() for p in text.split("\n\n") if len(p.strip()) > 40]
                    for idx, para in enumerate(paragraphs):
                        cid = f"RPT_{hashlib.md5(str(rid).encode()).hexdigest()[:8]}_p{pnum}_c{idx}"
                        chunks.append({
                            "chunk_id": cid,
                            "source_type": "REPORT",
                            "source_id": str(rid),
                            "source_title": str(title),
                            "publish_date": pub_date,
                            "section_title": f"Page {pnum} - Section {idx+1}",
                            "page_number": pnum,
                            "text_content": para
                        })
            else:
                full_text = rep.get("cleaned_text") or rep.get("text", "")
                paragraphs = [p.strip() for p in full_text.split("\n\n") if len(p.strip()) > 40]
                for idx, para in enumerate(paragraphs):
                    cid = f"RPT_{hashlib.md5(str(rid).encode()).hexdigest()[:8]}_c{idx}"
                    chunks.append({
                        "chunk_id": cid,
                        "source_type": "REPORT",
                        "source_id": str(rid),
                        "source_title": str(title),
                        "publish_date": pub_date,
                        "section_title": f"Paragraph {idx+1}",
                        "page_number": 1,
                        "text_content": para
                    })

        return self.add_chunks(chunks)

    def query(
        self,
        query_text: str,
        top_k: int = 5,
        source_type: str | None = None,
        min_similarity: float = 0.25
    ) -> list[dict[str, Any]]:
        """
        Query vector store using cosine similarity and return top_k ranked passages with full metadata.
        """
        if not query_text.strip() or self.embeddings_matrix is None or len(self.chunk_ids) == 0:
            return []

        raw_q_emb = self.matcher.model.encode([query_text.strip()], show_progress_bar=False, normalize_embeddings=True)
        query_embedding = np.array(raw_q_emb[0], dtype=np.float32)

        similarities = np.dot(self.embeddings_matrix, query_embedding)  # cosine similarity on normalized vectors

        top_indices = np.argsort(similarities)[::-1]
        results = []

        chunk_id_to_score = {}
        for idx in top_indices:
            score = float(similarities[idx])
            if score < min_similarity:
                break
            chunk_id_to_score[self.chunk_ids[idx]] = score
            if len(chunk_id_to_score) >= top_k * 4:
                break

        if not chunk_id_to_score:
            return []

        placeholders = ",".join(["?"] * len(chunk_id_to_score))
        sql = f"SELECT * FROM chunks WHERE chunk_id IN ({placeholders})"
        params: list[Any] = list(chunk_id_to_score.keys())

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(sql, params)
            rows = cursor.fetchall()

        for row in rows:
            cid = row["chunk_id"]
            if source_type and row["source_type"] != source_type:
                continue

            results.append({
                "chunk_id": cid,
                "source_type": row["source_type"],
                "source_id": row["source_id"],
                "source_title": row["source_title"],
                "publish_date": row["publish_date"],
                "section_title": row["section_title"],
                "page_number": row["page_number"],
                "text_content": row["text_content"],
                "similarity_score": round(chunk_id_to_score[cid], 4)
            })

        # Sort results by similarity score descending
        results.sort(key=lambda x: x["similarity_score"], reverse=True)
        return results[:top_k]

    def get_stats(self) -> dict[str, Any]:
        """Return total chunks and source type distribution."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM chunks")
            total = cursor.fetchone()[0]

            cursor.execute("SELECT source_type, COUNT(*) FROM chunks GROUP BY source_type")
            breakdown = {row[0]: row[1] for row in cursor.fetchall()}

        return {
            "total_chunks": total,
            "breakdown": breakdown,
            "embeddings_count": len(self.chunk_ids) if self.chunk_ids else 0,
            "db_path": str(self.db_path)
        }


_VECTOR_STORE_SINGLETON = None


def get_vector_store() -> ThreatVectorStore:
    global _VECTOR_STORE_SINGLETON
    if _VECTOR_STORE_SINGLETON is None:
        _VECTOR_STORE_SINGLETON = ThreatVectorStore()
    return _VECTOR_STORE_SINGLETON
