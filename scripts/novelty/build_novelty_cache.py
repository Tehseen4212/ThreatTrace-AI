"""
Build and precompute dense embeddings for software, actors, and historical reports
for the Phase 13 Novel Behaviour Similarity Retrieval Engine.
"""

import sys
import csv
import json
import re
from pathlib import Path
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.cti.semantic_technique_matcher import get_semantic_matcher

SOFTWARE_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "software.csv"
THREAT_GROUPS_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "threat_groups.csv"
CAMPAIGN_CORPUS_PATH = PROJECT_ROOT / "data" / "eval" / "campaign_correlation_corpus.json"
MAPPED_REPORTS_PATH = PROJECT_ROOT / "data" / "processed" / "cti" / "mapped_reports.json"
CACHE_NOVELTY_FILE = PROJECT_ROOT / "data" / "processed" / "mitre" / "novelty_catalogs_mpnet.npz"


def build_cache():
    print("[NoveltyCache] Initializing SentenceTransformer matcher...")
    matcher = get_semantic_matcher()

    # 1. Software Catalog
    print("[NoveltyCache] Embedding MITRE software catalog...")
    software_texts = []
    if SOFTWARE_CSV_PATH.exists():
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
                software_texts.append(repr_text)

    software_embeddings = matcher.model.encode(software_texts, show_progress_bar=True, normalize_embeddings=True)
    software_embeddings = np.array(software_embeddings, dtype=np.float32)
    print(f"[NoveltyCache] Embedded {len(software_texts)} software entities. Shape: {software_embeddings.shape}")

    # 2. Threat Actor Catalog
    print("[NoveltyCache] Embedding MITRE threat actor profiles...")
    actor_texts = []
    if THREAT_GROUPS_CSV_PATH.exists():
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
                actor_texts.append(repr_text)

    actor_embeddings = matcher.model.encode(actor_texts, show_progress_bar=True, normalize_embeddings=True)
    actor_embeddings = np.array(actor_embeddings, dtype=np.float32)
    print(f"[NoveltyCache] Embedded {len(actor_texts)} actor entities. Shape: {actor_embeddings.shape}")

    # 3. Historical Reports
    print("[NoveltyCache] Embedding historical CTI reports...")
    report_texts = []
    if CAMPAIGN_CORPUS_PATH.exists():
        with open(CAMPAIGN_CORPUS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            for r in data.get("reports", []):
                title = r.get("report_title", "")
                source = r.get("source_organization", "CTI Source")
                date = r.get("publication_date", "")
                tech_names = [t.get("technique_name", "") for t in r.get("attack_techniques", []) if t.get("technique_name")]
                tech_evs = [t.get("evidence", "") for t in r.get("attack_techniques", []) if t.get("evidence")]
                combined_ev = " ".join(tech_evs[:3])
                repr_text = f"Report {title} by {source} ({date}). Key tradecraft: {', '.join(tech_names[:5])}. Evidence: {combined_ev}"
                report_texts.append(repr_text)

    if MAPPED_REPORTS_PATH.exists():
        with open(MAPPED_REPORTS_PATH, "r", encoding="utf-8") as f:
            mdata = json.load(f)
            mlist = mdata if isinstance(mdata, list) else mdata.get("reports", [])
            for r in mlist:
                title = r.get("report_title", "") or r.get("source_name", "Report")
                source = r.get("source_organization") or r.get("source_name", "CTI Source")
                tech_evs = [t.get("evidence", "") for t in r.get("attack_techniques", []) if t.get("evidence")]
                combined_ev = " ".join(tech_evs[:3])
                repr_text = f"Historical CTI Report {title} ({source}): {combined_ev[:200]}"
                report_texts.append(repr_text)

    report_embeddings = matcher.model.encode(report_texts, show_progress_bar=True, normalize_embeddings=True)
    report_embeddings = np.array(report_embeddings, dtype=np.float32)
    print(f"[NoveltyCache] Embedded {len(report_texts)} report entities. Shape: {report_embeddings.shape}")

    # Save to disk
    CACHE_NOVELTY_FILE.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        str(CACHE_NOVELTY_FILE),
        software_embeddings=software_embeddings,
        actor_embeddings=actor_embeddings,
        report_embeddings=report_embeddings
    )
    print(f"[NoveltyCache] Successfully saved compressed cache to {CACHE_NOVELTY_FILE} ({CACHE_NOVELTY_FILE.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    build_cache()
