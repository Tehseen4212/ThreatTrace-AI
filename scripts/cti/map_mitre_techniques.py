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
    "system shutdown", "chat messages", "file deletion", "local accounts", "domain accounts"
}

# Specific distinctive single-word technique names (tools, utilities, unique attacks)
DISTINCTIVE_SINGLE_WORD_TECHNIQUES = {
    "powershell", "kerberoasting", "asreproast", "rundll32", "mshta",
    "regsvr32", "wmic", "schtasks", "certutil", "installutil", "msbuild",
    "cmstp", "bitsadmin", "regasm", "regsvcs", "installutil", "hh.exe", "msxsl"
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

    return id_to_name, name_to_id


def extract_evidence_snippet(text: str, start_idx: int, end_idx: int, max_window: int = 150) -> str:
    """
    Extract a concise, clean evidence snippet surrounding the matched text.
    Extracts actual sentence context without fabricating content.
    Handles sub-technique IDs, IP addresses, and version numbers without breaking sentence boundaries.
    """
    if not text:
        return ""

    # Look backwards for sentence start or boundary
    left_bound = max(0, start_idx - max_window)
    pre_text = text[left_bound:start_idx]
    
    # Boundary pattern: sentence-ending period (not between digits), exclamation, question, or newline
    sentence_boundary_pattern = re.compile(r'(?:(?<!\d)\.(?!\d)\s+|[!?\n]\s*)')
    
    sentence_start_offset = 0
    for match in sentence_boundary_pattern.finditer(pre_text):
        sentence_start_offset = match.end()
    
    snippet_start = left_bound + sentence_start_offset

    # Look forwards for sentence end or boundary
    right_bound = min(len(text), end_idx + max_window)
    post_text = text[end_idx:right_bound]

    snippet_end = right_bound
    match_end = re.search(r'(?:(?<!\d)\.(?!\d)(?=\s|$)|[!?\n])', post_text)
    if match_end:
        snippet_end = end_idx + match_end.end()

    snippet = text[snippet_start:snippet_end].strip()
    # Normalize internal whitespace and newlines for clean evidence presentation
    snippet = re.sub(r'\s+', ' ', snippet)

    # Prefix/suffix with ellipsis if boundaries were truncated mid-sentence
    prefix = "..." if snippet_start > 0 and not text[snippet_start - 1] in ".!?\n " else ""
    suffix = "..." if snippet_end < len(text) and not snippet.endswith(('.', '!', '?')) else ""

    return f"{prefix}{snippet}{suffix}"


def map_techniques_in_text(
    text: str | None,
    id_to_name: dict[str, str],
    name_to_id: dict[str, str]
) -> list[dict[str, Any]]:
    """
    Detect and map MITRE ATT&CK techniques in report text.
    Primary: Explicit ATT&CK IDs (e.g. T1059, T1059.001) verified against techniques.csv.
    Secondary: Conservative word-boundary matching on distinctive technique names.
    Returns deduplicated list of schema-compliant technique objects.
    """
    if not text or not text.strip():
        return []

    mapped: dict[str, dict[str, Any]] = {}

    # 1. Primary: Explicit MITRE ATT&CK technique IDs (T1234 or T1234.001)
    # Pattern strictly matches ATT&CK ID format with word boundaries
    id_pattern = re.compile(r'\b(T[0-9]{4}(?:\.[0-9]{3})?)\b')
    for match in id_pattern.finditer(text):
        raw_id = match.group(1).upper()

        # Check if ID exists in canonical techniques catalog
        if raw_id in id_to_name:
            if raw_id not in mapped:
                evidence = extract_evidence_snippet(text, match.start(), match.end())
                mapped[raw_id] = {
                    "technique_id": raw_id,
                    "technique_name": id_to_name[raw_id],
                    "evidence": evidence or None
                }

    # 2. Secondary: Conservative distinctive technique name matching
    for name, tech_id in name_to_id.items():
        if tech_id in mapped:
            continue  # Explicit ID or earlier match already present

        # Word boundary case-insensitive search
        name_pattern = re.compile(r'\b' + re.escape(name) + r'\b', re.IGNORECASE)
        match = name_pattern.search(text)
        if match:
            evidence = extract_evidence_snippet(text, match.start(), match.end())
            mapped[tech_id] = {
                "technique_id": tech_id,
                "technique_name": id_to_name[tech_id],
                "evidence": evidence or None
            }

    # Sort mapped techniques by technique_id for determinism
    return sorted(mapped.values(), key=lambda x: x["technique_id"])


def map_report_techniques(
    report: dict[str, Any],
    id_to_name: dict[str, str],
    name_to_id: dict[str, str]
) -> dict[str, Any]:
    """
    Map techniques for a single normalized report, preserving all existing metadata.
    Enforces canonical schema constraints (additionalProperties: false).
    """
    mapped_record = dict(report)

    report_text = report.get("report_text")
    if report_text:
        attack_techniques = map_techniques_in_text(report_text, id_to_name, name_to_id)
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
    schema: dict[str, Any]
) -> list[dict[str, Any]]:
    """Map MITRE ATT&CK techniques across all normalized reports and validate against schema."""
    mapped_reports = []
    for report in reports:
        mapped = map_report_techniques(report, id_to_name, name_to_id)
        validate_mapped_record(mapped, schema)
        mapped_reports.append(mapped)
    return mapped_reports


def main():
    print("Starting MITRE ATT&CK Technique Mapping pipeline...")

    # 1. Load canonical schema
    schema = load_json_schema(SCHEMA_FILE)

    # 2. Load MITRE ATT&CK techniques catalog
    id_to_name, name_to_id = load_mitre_techniques(TECHNIQUES_CSV_FILE)
    print(f"Loaded {len(id_to_name)} active MITRE ATT&CK techniques from catalog.")

    # 3. Load normalized CTI reports
    reports = load_normalized_reports(INPUT_REPORTS_FILE)
    print(f"Loaded {len(reports)} normalized reports for mapping.")

    # 4. Map techniques across all reports
    mapped_reports = map_all_reports(reports, id_to_name, name_to_id, schema)

    # 5. Save output file
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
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
    print(f"Output File: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
