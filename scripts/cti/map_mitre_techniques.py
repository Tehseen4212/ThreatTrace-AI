from pathlib import Path
import json
import csv
import re
from typing import Any
import jsonschema


# Project directories and file paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]
INPUT_REPORTS_FILE = PROJECT_ROOT / "data" / "processed" / "cti" / "normalized_reports.json"
TECHNIQUES_CSV_FILE = PROJECT_ROOT / "data" / "processed" / "mitre" / "techniques.csv"
SCHEMA_FILE = PROJECT_ROOT / "data" / "schemas" / "cti_report_schema.json"
OUTPUT_DIR = PROJECT_ROOT / "data" / "processed" / "cti"
OUTPUT_FILE = OUTPUT_DIR / "mapped_reports.json"

# Generic, short, or ambiguous terms to exclude from secondary name matching to prevent false positives
GENERIC_NAME_EXCLUSIONS = {
    "access", "account", "application", "archive", "boot", "collection", "command",
    "control", "credentials", "data", "deception", "defense", "device", "discovery",
    "domain", "drive", "evasion", "execution", "exfiltration", "file", "group",
    "impact", "indicator", "initial", "injection", "key", "lateral", "log", "memory",
    "movement", "network", "persistence", "port", "privilege", "process", "protocol",
    "proxy", "registry", "removal", "run", "security", "server", "service", "shortcut",
    "software", "storage", "system", "time", "token", "tool", "traffic", "user",
    "utility", "vnc", "at", "arp", "ssh", "sudo", "valid accounts", "external remote services",
    "shared modules", "system information discovery", "process discovery",
    "file and directory discovery", "network service discovery", "scheduled task/job",
    "software discovery", "network share discovery", "security software discovery",
    "query registry", "permission groups discovery", "password policy discovery",
    "domain trust discovery", "account discovery", "system network configuration discovery",
    "system network connections discovery", "system service discovery",
    "system owner/user discovery", "system time discovery", "hardware", "malware",
    "vulnerabilities", "artificial intelligence", "social media", "phishing",
    "create account", "control panel", "cloud services", "data encoding",
    "system shutdown", "chat messages", "file deletion", "local accounts", "domain accounts",
    "ip addresses", "ip address", "email account", "email accounts", "screen capture",
    "social engineering", "malicious file", "security software", "network service",
    "file transmission", "data transfer", "network devices", "storage device",
    "network configuration", "network connections", "system owner", "system network",
    "domain account", "local account", "service account", "remote services",
    "multi-factor authentication", "mfa", "remote access tools", "remote access software",
    "network traffic", "patch management", "password policy", "audit configuration",
    "log monitoring", "user management"
}

# Specific distinctive single-word technique names (tools, utilities, unique attacks)
DISTINCTIVE_SINGLE_WORD_TECHNIQUES = {
    "powershell", "kerberoasting", "asreproast", "rundll32", "mshta",
    "regsvr32", "wmic", "schtasks", "certutil", "installutil", "msbuild",
    "cmstp", "bitsadmin", "regasm", "regsvcs", "installutil", "hh.exe", "msxsl"
}

# Distinctive multi-word aliases mapped directly to canonical technique IDs
DISTINCTIVE_TECHNIQUE_ALIASES = {
    "remote desktop": "T1021.001",
    "pass the hash": "T1550.002",
    "pass-the-hash": "T1550.002",
    "lsa secrets": "T1003.004",
    "cached domain credentials": "T1003.005",
    "lsass memory": "T1003.001",
    "security account manager": "T1003.002",
    "spearphishing attachment": "T1566.001",
    "spearphishing link": "T1566.002",
    "task scheduler": "T1053.005"
}


def load_json_schema(schema_path: Path = SCHEMA_FILE) -> dict[str, Any]:
    """Load the canonical CTI report JSON schema."""
    if not schema_path.exists():
        raise FileNotFoundError(f"Schema file not found at: {schema_path}")
    with schema_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_normalized_reports(reports_path: Path = INPUT_REPORTS_FILE) -> list[dict[str, Any]]:
    """Load normalized CTI reports dataset."""
    if not reports_path.exists():
        raise FileNotFoundError(f"Normalized reports file not found at: {reports_path}")
    with reports_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
        if isinstance(data, list):
            return data
        elif isinstance(data, dict):
            return data.get("reports", [])
    return []


def load_mitre_techniques(csv_path: Path = TECHNIQUES_CSV_FILE) -> tuple[dict[str, str], dict[str, str]]:
    """
    Load active MITRE ATT&CK techniques from techniques.csv.
    Returns:
        (technique_id_to_name, technique_name_to_id)
    """
    if not csv_path.exists():
        raise FileNotFoundError(f"MITRE techniques CSV not found at: {csv_path}")

    id_to_name: dict[str, str] = {}
    name_to_id: dict[str, str] = {}

    with csv_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            tech_id = row.get("technique_id", "").strip().upper()
            name = row.get("name", "").strip()

            if not tech_id or not name:
                continue

            id_to_name[tech_id] = name

            # Conservative name mapping: index multi-word distinctive names or known tool techniques
            normalized_name = name.lower().strip()
            words = normalized_name.split()

            if len(words) >= 2 and normalized_name not in GENERIC_NAME_EXCLUSIONS:
                if normalized_name not in name_to_id:
                    name_to_id[normalized_name] = tech_id
            elif len(words) == 1 and normalized_name in DISTINCTIVE_SINGLE_WORD_TECHNIQUES:
                if normalized_name not in name_to_id:
                    name_to_id[normalized_name] = tech_id

    # Register curated distinctive aliases
    for alias, tid in DISTINCTIVE_TECHNIQUE_ALIASES.items():
        if tid in id_to_name and alias not in name_to_id:
            name_to_id[alias] = tid

    return id_to_name, name_to_id


def extract_evidence_snippet(text: str, start_idx: int, end_idx: int, max_window: int = 200) -> str:
    """
    Extract a concise, clean evidence snippet surrounding the matched text.
    Extracts actual single-sentence context without fabricating content.
    Handles sub-technique IDs, IP addresses, footnote numbers, and version numbers without breaking sentence boundaries.
    """
    if not text:
        return ""

    # Look backwards for sentence start or boundary
    left_bound = max(0, start_idx - max_window)
    pre_text = text[left_bound:start_idx]
    
    # Boundary pattern: sentence-ending punctuation (with optional footnote number) + whitespace, double newline, URL delimiter, or bullets
    sentence_boundary_pattern = re.compile(
        r'(?:(?<=[a-zA-Z\)])[.!?][0-9]{0,3}\s+|(?<=[0-9])[.!?]\s+(?=[A-Z])|\n\s*\n|\n\s*[»•\-*]\s*|https?://\S+\s+)'
    )
    
    sentence_start_offset = 0
    for match in sentence_boundary_pattern.finditer(pre_text):
        sentence_start_offset = match.end()
    
    snippet_start = left_bound + sentence_start_offset

    # Look forwards for sentence end or boundary
    right_bound = min(len(text), end_idx + max_window)
    post_text = text[end_idx:right_bound]

    snippet_end = right_bound
    match_end = re.search(
        r'(?:(?<=[a-zA-Z\)])[.!?][0-9]{0,3}(?=\s|$)|(?<=[0-9])[.!?](?=\s+[A-Z]|$)|(?=\s*https?://)|\n\s*\n|\n\s*[»•\-*])',
        post_text
    )
    if match_end:
        snippet_end = end_idx + match_end.end()

    raw_snippet = text[snippet_start:snippet_end].strip()
    snippet = re.sub(r'\s+', ' ', raw_snippet)

    # Clean URL noise if used as tabular separators
    snippet = re.sub(r'^(?:https?://\S+\s+)+', '', snippet)
    snippet = re.sub(r'\s+https?://\S+.*$', '', snippet).strip()

    # Clean leading section headers and labels
    snippet = re.sub(
        r'^(?:[A-Z\s]{4,}\s+)*(?:TECHNICAL DETAILS|SUMMARY|Initial Access|Privilege Escalation|Persistence|Defense Evasion|Lateral Movement|Collection|Command and Control|Exfiltration|Impact|MITIGATIONS?)\s+',
        '',
        snippet,
        flags=re.IGNORECASE
    ).strip()

    # Prefix/suffix with ellipsis if boundaries were truncated mid-sentence
    prefix = "..." if snippet_start > 0 and not text[snippet_start - 1] in ".!?\n »•" and not snippet.startswith(("APT", "Actors", "The", "In", "This", "They", "Over", "We", "gsecdump", "cachedump")) else ""
    suffix = "..." if snippet_end < len(text) and not snippet.endswith(('.', '!', '?')) else ""

    return f"{prefix}{snippet}{suffix}"


def score_evidence_context(snippet: str) -> int:
    """
    Score candidate evidence snippet to prioritize active adversary behavior over figure captions/definitions/mitigations.
    Higher score indicates stronger contextual adversary evidence.
    Negative score rejects false positives (captions, footnotes, defensive mitigations).
    """
    score = 0
    lower = snippet.lower()

    # Penalize captions, figures, and footnotes
    if re.search(r'^\s*(?:figure|table|footnote|\d+\s+this is a screen capture)\b', lower):
        score -= 10

    # Penalize defensive guidance, mitigations, and monitoring recommendations
    defensive_patterns = [
        r"\b(?:implement\s+mfa|implement\s+multi-factor|patch\s+systems|update\s+all|block\s+public\s+access|discontinue\s+unused)\b",
        r"\b(?:to\s+secure\s+your|recommendations?\s+to|best\s+practices?|how\s+to\s+uncover\s+and\s+mitigate)\b",
        r"\b(?:monitor\s+network\s+traffic\s+for|audit\s+configuration|reset\s+(?:all\s+account|the\s+krbtgt))\b",
        r"\b(?:should\s+(?:move\s+forward\s+with|be\s+deployed|be\s+reset|be\s+assumed|ensure|deploy))\b",
        r"\b(?:mitigations?\s+will\s+need|defense\s+against\s+adversary|follow\s+advice\s+from)\b",
        r"\b(?:as\s+a\s+best\s+practice|recommend\s+(?:network\s+staff|administrators))\b"
    ]
    for pat in defensive_patterns:
        if re.search(pat, lower):
            score -= 15

    # Reward active adversary action terms
    adversary_terms = [
        "apt", "actor", "attacker", "intruder", "adversary", "malware",
        "compromise", "used", "logging into", "log into", "session",
        "execute", "dump", "steal", "backdoor", "campaign", "victim", "observed",
        "obtains password hashes", "pass-the-hash", "hashes", "exploiting", "leveraging"
    ]
    for term in adversary_terms:
        if term in lower:
            score += 2

    return score


def deduplicate_parent_subtechniques(mapped: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Resolve parent and sub-technique collisions.
    When a specific sub-technique (e.g. T1078.002 or T1021.001) is mapped,
    remove the redundant parent technique (T1078, T1021) to prevent double-counting.
    """
    subtechnique_parents = {
        t["technique_id"].split(".")[0]
        for t in mapped
        if "." in t["technique_id"]
    }

    deduped = []
    for t in mapped:
        tid = t["technique_id"]
        # If this is a parent technique without a dot and its sub-technique is present, skip parent
        if "." not in tid and tid in subtechnique_parents:
            continue
        deduped.append(t)

    return sorted(deduped, key=lambda x: x["technique_id"])


def map_techniques_in_text(
    text: str | None,
    id_to_name: dict[str, str],
    name_to_id: dict[str, str],
    use_semantic: bool = False,
    semantic_threshold: float = 0.62
) -> list[dict[str, Any]]:
    """
    Detect and map MITRE ATT&CK techniques in report text using additive hybrid pipeline:
    1. Primary: Explicit ATT&CK IDs (e.g. T1059, T1059.001) verified against techniques.csv.
    2. Secondary: Distinctive technique names and aliases with adversary context scoring.
    3. Tertiary (Additive Semantic Layer): Dense sentence-transformer embeddings (all-mpnet-base-v2)
       to identify behaviourally described techniques without exact keyword matches.
    Returns deduplicated list of schema-compliant technique objects with provenance metadata.
    """
    if not text or not text.strip():
        return []

    mapped: dict[str, dict[str, Any]] = {}

    # 1. Primary: Explicit MITRE ATT&CK technique IDs (T1234 or T1234.001)
    id_pattern = re.compile(r'\b(T[0-9]{4}(?:\.[0-9]{3})?)\b')
    for match in id_pattern.finditer(text):
        raw_id = match.group(1).upper()
        if raw_id in id_to_name:
            candidate = extract_evidence_snippet(text, match.start(), match.end())
            score = score_evidence_context(candidate)
            if score >= 0:
                if raw_id not in mapped or score > mapped[raw_id]["score"]:
                    mapped[raw_id] = {
                        "technique_id": raw_id,
                        "technique_name": id_to_name[raw_id],
                        "evidence": candidate or None,
                        "score": score
                    }

    # Group names/aliases by technique ID to evaluate the best occurrence across all synonyms
    id_to_synonyms: dict[str, list[str]] = {}
    for name, tech_id in name_to_id.items():
        if name not in GENERIC_NAME_EXCLUSIONS:
            id_to_synonyms.setdefault(tech_id, []).append(name)

    for alias, tech_id in DISTINCTIVE_TECHNIQUE_ALIASES.items():
        id_to_synonyms.setdefault(tech_id, []).append(alias)

    # 2. Secondary: Distinctive technique names and aliases with context scoring
    for tech_id, synonyms in id_to_synonyms.items():
        best_snippet = None
        best_score = -999

        for name in synonyms:
            name_pattern = re.compile(r'\b' + re.escape(name) + r'\b', re.IGNORECASE)
            for match in name_pattern.finditer(text):
                candidate_snippet = extract_evidence_snippet(text, match.start(), match.end())
                score = score_evidence_context(candidate_snippet)
                if score > best_score:
                    best_score = score
                    best_snippet = candidate_snippet

        if best_snippet and best_score >= 0:
            if tech_id not in mapped or best_score > mapped[tech_id]["score"]:
                mapped[tech_id] = {
                    "technique_id": tech_id,
                    "technique_name": id_to_name[tech_id],
                    "evidence": best_snippet or None,
                    "score": best_score
                }

    clean_mapped = [
        {
            "technique_id": v["technique_id"],
            "technique_name": v["technique_name"],
            "evidence": v["evidence"],
            "confidence": 0.95,
            "match_source": "keyword_match",
            "reason": "Exact keyword/alias match"
        }
        for v in mapped.values()
    ]

    if not use_semantic:
        return deduplicate_parent_subtechniques(clean_mapped)

    try:
        from scripts.cti.semantic_technique_matcher import (
            get_semantic_matcher,
            merge_technique_mappings
        )
        matcher = get_semantic_matcher(threshold=semantic_threshold)
        sem_matches = matcher.match_techniques(text, threshold=semantic_threshold)
        merged = merge_technique_mappings(clean_mapped, sem_matches)
        return deduplicate_parent_subtechniques(merged)
    except Exception as e:
        print(f"[Warning] Semantic matcher fallback: {e}", file=sys.stderr)
        return deduplicate_parent_subtechniques(clean_mapped)


def map_report_techniques(
    report: dict[str, Any],
    id_to_name: dict[str, str],
    name_to_id: dict[str, str],
    use_semantic: bool = True,
    semantic_threshold: float = 0.62
) -> dict[str, Any]:
    """
    Map techniques for a single normalized report, preserving all existing metadata.
    Enforces canonical schema constraints (additionalProperties: false).
    """
    mapped_record = dict(report)

    report_text = report.get("report_text")
    if report_text:
        attack_techniques = map_techniques_in_text(
            report_text,
            id_to_name,
            name_to_id,
            use_semantic=use_semantic,
            semantic_threshold=semantic_threshold
        )
    else:
        attack_techniques = []

    mapped_record["attack_techniques"] = attack_techniques
    return mapped_record


def validate_mapped_record(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate a mapped report record against the canonical JSON schema."""
    jsonschema.validate(
        instance=record,
        schema=schema,
        format_checker=jsonschema.FormatChecker()
    )


def map_all_reports(
    reports: list[dict[str, Any]],
    id_to_name: dict[str, str],
    name_to_id: dict[str, str],
    schema: dict[str, Any],
    use_semantic: bool = True,
    semantic_threshold: float = 0.62
) -> list[dict[str, Any]]:
    """Map MITRE ATT&CK techniques across all normalized reports and validate against schema."""
    mapped_reports = []
    for report in reports:
        mapped = map_report_techniques(
            report,
            id_to_name,
            name_to_id,
            use_semantic=use_semantic,
            semantic_threshold=semantic_threshold
        )
        validate_mapped_record(mapped, schema)
        mapped_reports.append(mapped)
    return mapped_reports


def main(
    input_reports_file: Path | str | None = None,
    output_file: Path | str | None = None,
    techniques_file: Path | str | None = None,
    schema_file: Path | str | None = None
):
    in_reports = Path(input_reports_file) if input_reports_file else INPUT_REPORTS_FILE
    out_file = Path(output_file) if output_file else OUTPUT_FILE
    tech_file = Path(techniques_file) if techniques_file else TECHNIQUES_CSV_FILE
    sch_file = Path(schema_file) if schema_file else SCHEMA_FILE
    out_dir = out_file.parent

    print("Starting MITRE ATT&CK Technique Mapping pipeline...")

    # 1. Load canonical schema
    schema = load_json_schema(sch_file)

    # 2. Load MITRE ATT&CK techniques catalog
    id_to_name, name_to_id = load_mitre_techniques(tech_file)
    print(f"Loaded {len(id_to_name)} active MITRE ATT&CK techniques from catalog.")

    # 3. Load normalized CTI reports
    reports = load_normalized_reports(in_reports)
    print(f"Loaded {len(reports)} normalized reports for mapping.")

    # 4. Map techniques across all reports
    mapped_reports = map_all_reports(reports, id_to_name, name_to_id, schema)

    # 5. Save output file
    out_dir.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as f:
        json.dump(mapped_reports, f, indent=2, ensure_ascii=False)

    # 6. Summary reporting
    total_mapped_techniques = sum(len(r.get("attack_techniques", [])) for r in mapped_reports)
    reports_with_techniques = sum(1 for r in mapped_reports if r.get("attack_techniques"))
    reports_without_techniques = len(mapped_reports) - reports_with_techniques

    print()
    print("MITRE ATT&CK Technique Mapping completed successfully.")
    print(f"Total Reports Processed: {len(mapped_reports)}")
    print(f"  - Reports with mapped techniques: {reports_with_techniques}")
    print(f"  - Reports without techniques: {reports_without_techniques}")
    print(f"  - Total technique instances identified: {total_mapped_techniques}")
    print(f"All {len(mapped_reports)} records successfully validated against canonical JSON schema.")
    print(f"Output File: {out_file}")
    return mapped_reports


if __name__ == "__main__":
    main()
