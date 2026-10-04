"""
ThreatTrace AI - MITRE ATT&CK STIX Reference Database
Provides cached, in-memory lookup of official MITRE STIX identifiers, external references,
tactics, and descriptions for all 697 Enterprise ATT&CK techniques.
"""

import json
import csv
from pathlib import Path
from typing import Dict, Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
STIX_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "mitre" / "enterprise-attack.json"
TECHNIQUES_CSV_PATH = PROJECT_ROOT / "data" / "processed" / "mitre" / "techniques.csv"

_TECHNIQUE_METADATA_CACHE: Dict[str, Dict[str, Any]] = {}
_INITIALIZED = False


def _init_db():
    global _TECHNIQUE_METADATA_CACHE, _INITIALIZED
    if _INITIALIZED:
        return

    cache: Dict[str, Dict[str, Any]] = {}

    # 1. First pass: Load structured definitions from enterprise-attack.json if available
    if STIX_RAW_PATH.exists():
        try:
            with open(STIX_RAW_PATH, "r", encoding="utf-8") as f:
                bundle = json.load(f)

            for obj in bundle.get("objects", []):
                if obj.get("type") != "attack-pattern":
                    continue
                if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
                    continue

                tech_id = None
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                        tech_id = ref.get("external_id")
                        break

                if not tech_id:
                    continue

                kill_chain_phases = obj.get("kill_chain_phases", [])
                tactics = [p.get("phase_name") for p in kill_chain_phases if p.get("phase_name")]

                cache[tech_id] = {
                    "stix_id": obj.get("id"),
                    "technique_id": tech_id,
                    "name": obj.get("name", ""),
                    "description": obj.get("description", ""),
                    "kill_chain_phases": kill_chain_phases,
                    "tactics": tactics,
                    "external_references": obj.get("external_references", []),
                    "platforms": obj.get("x_mitre_platforms", []),
                    "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
                }
        except Exception:
            pass

    # 2. Fallback/Augment with techniques.csv if JSON was partial or missing
    if TECHNIQUES_CSV_PATH.exists():
        try:
            with open(TECHNIQUES_CSV_PATH, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    tech_id = row.get("technique_id")
                    if not tech_id:
                        continue
                    if tech_id not in cache:
                        stix_id = row.get("stix_id") or f"attack-pattern--{tech_id.lower()}"
                        name = row.get("name", "")
                        desc = row.get("description", "")
                        cache[tech_id] = {
                            "stix_id": stix_id,
                            "technique_id": tech_id,
                            "name": name,
                            "description": desc,
                            "kill_chain_phases": [],
                            "tactics": [],
                            "external_references": [
                                {
                                    "source_name": "mitre-attack",
                                    "external_id": tech_id,
                                    "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"
                                }
                            ],
                            "platforms": [],
                            "is_subtechnique": "." in tech_id,
                        }
                    elif not cache[tech_id].get("stix_id") and row.get("stix_id"):
                        cache[tech_id]["stix_id"] = row.get("stix_id")
        except Exception:
            pass

    _TECHNIQUE_METADATA_CACHE = cache
    _INITIALIZED = True


def get_technique_stix_metadata(technique_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve full MITRE STIX metadata for a specific technique ID (e.g. 'T1059.001').
    Returns a dict with stix_id, name, description, kill_chain_phases, external_references.
    """
    _init_db()
    if not technique_id:
        return None

    clean_id = technique_id.strip().upper()
    if clean_id in _TECHNIQUE_METADATA_CACHE:
        return dict(_TECHNIQUE_METADATA_CACHE[clean_id])

    # Try parent if subtechnique without sub in cache
    if "." in clean_id:
        parent_id = clean_id.split(".")[0]
        if parent_id in _TECHNIQUE_METADATA_CACHE:
            parent_meta = dict(_TECHNIQUE_METADATA_CACHE[parent_id])
            # Return synthetic wrapper
            return {
                "stix_id": f"attack-pattern--{clean_id.lower().replace('.', '-')}",
                "technique_id": clean_id,
                "name": parent_meta.get("name", clean_id),
                "description": parent_meta.get("description", ""),
                "kill_chain_phases": parent_meta.get("kill_chain_phases", []),
                "tactics": parent_meta.get("tactics", []),
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": clean_id,
                        "url": f"https://attack.mitre.org/techniques/{clean_id.replace('.', '/')}/"
                    }
                ],
                "platforms": parent_meta.get("platforms", []),
                "is_subtechnique": True,
            }

    return None


def get_all_stix_techniques() -> Dict[str, Dict[str, Any]]:
    """Return dictionary of all cached MITRE STIX techniques."""
    _init_db()
    return dict(_TECHNIQUE_METADATA_CACHE)
