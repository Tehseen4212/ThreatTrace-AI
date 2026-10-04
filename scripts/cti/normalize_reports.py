from pathlib import Path
import json
import csv
import re
import urllib.parse
from typing import Any
import jsonschema


# Project directories
PROJECT_ROOT = Path(__file__).resolve().parents[2]
INPUT_CLEANED_FILE = PROJECT_ROOT / "data" / "processed" / "cti" / "cleaned_reports.json"
INPUT_SOURCES_FILE = PROJECT_ROOT / "data" / "sources.csv"
SCHEMA_FILE = PROJECT_ROOT / "data" / "schemas" / "cti_report_schema.json"
OUTPUT_DIR = PROJECT_ROOT / "data" / "processed" / "cti"
OUTPUT_FILE = OUTPUT_DIR / "normalized_reports.json"


def load_json_schema(schema_path: Path = SCHEMA_FILE) -> dict[str, Any]:
    """Load the canonical CTI report JSON schema."""
    if not schema_path.exists():
        raise FileNotFoundError(f"Schema file not found at: {schema_path}")
    with schema_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_sources_registry(sources_path: Path = INPUT_SOURCES_FILE) -> list[dict[str, str]]:
    """Load CTI report sources and provenance metadata from data/sources.csv."""
    if not sources_path.exists():
        raise FileNotFoundError(f"Sources file not found at: {sources_path}")

    reports = []
    with sources_path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            source_id = row.get("source_id", "").strip()
            # Process report records (source_id starting with RPT-)
            if source_id.startswith("RPT-"):
                reports.append(row)
    return reports


def load_cleaned_reports(cleaned_path: Path = INPUT_CLEANED_FILE) -> list[dict[str, Any]]:
    """Load preprocessed CTI cleaned reports dataset."""
    if not cleaned_path.exists():
        return []
    with cleaned_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
        if isinstance(data, dict):
            return data.get("reports", [])
        elif isinstance(data, list):
            return data
    return []


def parse_threat_actors(raw_actor_str: str | None) -> list[dict[str, Any]]:
    """Parse comma- or semicolon-separated threat actor names into structured schema objects."""
    if not raw_actor_str or raw_actor_str.strip().upper() == "N/A":
        return []

    # Split by semicolon or comma if multiple actors are listed
    raw_names = [name.strip() for name in raw_actor_str.replace(";", ",").split(",") if name.strip()]
    actors = []
    for name in raw_names:
        actors.append({
            "name": name,
            "aliases": [],
            "mitre_group_id": None
        })
    return actors


def find_matching_cleaned_report(
    source_row: dict[str, str],
    cleaned_reports: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """
    Match a source metadata row to an extracted/cleaned report object strictly through verified provenance.
    Matches by exact URL filename or explicit report/source identifier in filename or source path.
    Positional or arbitrary fallback matching is strictly disallowed to guarantee provenance integrity.
    """
    if not cleaned_reports:
        return None

    source_id = source_row.get("source_id", "").strip().lower()
    source_url = source_row.get("source_url", "").strip()

    url_filename = ""
    if source_url:
        parsed_path = urllib.parse.urlparse(source_url).path
        url_filename = urllib.parse.unquote(Path(parsed_path).name).lower()

    for report in cleaned_reports:
        rep_filename = report.get("filename", "").lower()
        rep_source = report.get("source", "").lower()

        # 1. Match by verified URL filename
        if url_filename and (rep_filename == url_filename or Path(rep_filename).name == Path(url_filename).name):
            return report

        # 2. Match by explicit source_id in filename or source path (e.g. "rpt-001.pdf", "rpt_001.pdf", "rpt-001")
        if source_id:
            id_pattern = r"(?:^|[_\-\./\\])" + re.escape(source_id) + r"(?:[_\-\./\\]|$)"
            if re.search(id_pattern, rep_filename) or re.search(id_pattern, rep_source):
                return report

    return None


def normalize_cti_record(
    source_row: dict[str, str],
    cleaned_report: dict[str, Any] | None = None,
    default_id: str = "RPT-001"
) -> dict[str, Any]:
    """
    Normalize a CTI report entry into the canonical schema format.
    Preserves all provenance metadata and maps cleaned text only when verified match exists.
    """
    report_id = source_row.get("source_id", default_id).strip()
    source_name = source_row.get("source_name", "").strip() or report_id
    report_title = source_row.get("source_name", "").strip() or source_name
    
    org = source_row.get("source_organization", "").strip() if source_row.get("source_organization") else None
    source_organization = org if org and org.upper() != "N/A" else None

    # Publication date handling (if ISO format YYYY-MM-DD present)
    pub_date_raw = source_row.get("publication_date", "").strip() if source_row.get("publication_date") else None
    publication_date = pub_date_raw if pub_date_raw and pub_date_raw.upper() != "N/A" else None

    # Source URL must be a valid URI
    source_url = source_row.get("source_url", "").strip() or f"https://threattrace-ai.local/reports/{report_id}"

    # Structured threat actors
    threat_actors = parse_threat_actors(source_row.get("related_threat_actor"))

    # Malware and attack techniques (empty defaults compliant with schema)
    malware_software: list[dict[str, Any]] = []
    attack_techniques: list[dict[str, Any]] = []

    # Map cleaned report text if verified matching report is provided
    report_text = None
    text_status = "not_extracted"

    if cleaned_report:
        full_text = cleaned_report.get("full_cleaned_text", "").strip()
        if full_text:
            report_text = cleaned_report.get("full_cleaned_text")
            text_status = "cleaned"
        else:
            # Fallback check extracted_pages
            pages = cleaned_report.get("extracted_pages", [])
            page_texts = [p.get("text", "") for p in pages if p.get("text", "").strip()]
            if page_texts:
                report_text = "\n\n".join(page_texts)
                text_status = "cleaned"
            elif cleaned_report.get("status") == "success":
                text_status = "extracted"

    # Notes
    usage_notes = source_row.get("usage_notes", "").strip() if source_row.get("usage_notes") else None
    notes = usage_notes if usage_notes and usage_notes.upper() != "N/A" else None

    # Canonical record adhering strictly to additionalProperties: false
    record = {
        "report_id": report_id,
        "source_name": source_name,
        "report_title": report_title,
        "source_organization": source_organization,
        "publication_date": publication_date,
        "source_url": source_url,
        "threat_actors": threat_actors,
        "malware_software": malware_software,
        "attack_techniques": attack_techniques,
        "report_text": report_text,
        "text_status": text_status,
        "notes": notes
    }

    return record


def validate_cti_record(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validate an individual normalized CTI report record against the JSON schema."""
    jsonschema.validate(
        instance=record,
        schema=schema,
        format_checker=jsonschema.FormatChecker()
    )


def extract_metadata_from_text(cleaned_report: dict[str, Any]) -> dict[str, Any]:
    """
    Extract high-fidelity metadata (title, date, organization, threat actors) directly from document text.
    Used for uncataloged ingested documents to avoid placeholder defaults while maintaining strict provenance.
    """
    filename = cleaned_report.get("filename", "")
    pages = cleaned_report.get("extracted_pages", [])
    full_text = cleaned_report.get("full_cleaned_text", "")
    p1_text = pages[0].get("text", "") if pages else ""

    # 1. Derive Title and Date from page 1 / cover text
    title_lines = []
    pub_date = None

    if p1_text:
        raw_lines = [line.strip() for line in p1_text.split("\n") if line.strip()]
        for line in raw_lines:
            # Check for date pattern (e.g. October 9, 2020 or 2020-10-09)
            if not pub_date:
                m_date = re.search(r'\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2}),?\s+(\d{4})\b', line, re.IGNORECASE)
                if m_date:
                    try:
                        from datetime import datetime
                        dt = datetime.strptime(f"{m_date.group(1)} {m_date.group(2)} {m_date.group(3)}", "%B %d %Y")
                        pub_date = dt.strftime("%Y-%m-%d")
                        continue
                    except ValueError:
                        pass

            # Skip metadata/classification labels in title extraction
            if any(k in line.upper() for k in ["TLP:", "PRODUCT ID:", "CYBERSECURITY ADVISORY", "WWW."]):
                continue
            if line.upper().startswith(("SUMMARY", "EXECUTIVE SUMMARY", "CONTENTS")):
                break

            title_lines.append(line)

    title = ""
    if len(title_lines) >= 2 and len(title_lines[0]) <= 25 and not title_lines[0].endswith(":"):
        title = title_lines[0] + ": " + " ".join(title_lines[1:])
    elif title_lines:
        title = " ".join(title_lines)

    if not title or len(title) > 140:
        # Fallback to clean filename title
        stem = Path(filename).stem.replace("-", " ").replace("_", " ")
        title = stem.title()

    # 2. Derive Source Organization
    source_org = None
    org_patterns = [
        (r"\bMandiant\b|\bFireEye\b", "Mandiant"),
        (r"\bCISA\b|\bCybersecurity and Infrastructure Security Agency\b", "CISA"),
        (r"\bESET\b", "ESET"),
        (r"\bCrowdStrike\b", "CrowdStrike"),
        (r"\bMicrosoft\b", "Microsoft"),
        (r"\bUnit 42\b|\bPalo Alto Networks\b", "Palo Alto Networks / Unit 42"),
        (r"\bSymantec\b", "Symantec"),
        (r"\bTrend Micro\b", "Trend Micro"),
        (r"\bKaspersky\b", "Kaspersky"),
        (r"\bTalos\b|\bCisco Talos\b", "Cisco Talos"),
        (r"\bRed Canary\b", "Red Canary"),
        (r"\bSentinelOne\b", "SentinelOne"),
        (r"\bDragos\b", "Dragos"),
        (r"\bFBI\b", "FBI")
    ]
    for pattern, name in org_patterns:
        if re.search(pattern, full_text[:5000], re.IGNORECASE):
            source_org = name
            break

    # 3. Derive Threat Actors
    threat_actors = []
    actor_patterns = [
        (r"\b(APT[0-9]{1,2})\b", False),
        (r"\b(Lazarus Group|Lazarus|Kimsuky|Mustang Panda|FIN[0-9]{1,2}|Sandworm|Turla|Cozy Bear|Fancy Bear|Comment Crew)\b", False),
        (r"\b(APT\s+actors?|advanced persistent threat(?:\s+\(APT\))?\s+actors?)\b", True)
    ]
    seen_actors = set()
    for pat, is_generic_apt in actor_patterns:
        for m in re.finditer(pat, full_text[:10000], re.IGNORECASE):
            if is_generic_apt:
                act_name = "APT Actors"
                aliases = ["APT", "Advanced Persistent Threat"]
            else:
                act_name = m.group(1).upper() if m.group(1).lower().startswith(("apt", "fin")) else m.group(1)
                aliases = []
                if act_name == "APT1":
                    for alias in ["Comment Crew", "Comment Group", "Unit 61398"]:
                        if alias in full_text:
                            aliases.append(alias)

            if act_name not in seen_actors:
                seen_actors.add(act_name)
                threat_actors.append({
                    "name": act_name,
                    "aliases": aliases,
                    "mitre_group_id": None
                })

    return {
        "title": title,
        "publication_date": pub_date,
        "organization": source_org,
        "threat_actors": threat_actors
    }


def normalize_all_reports(
    sources_rows: list[dict[str, str]],
    cleaned_reports: list[dict[str, Any]],
    schema: dict[str, Any]
) -> list[dict[str, Any]]:
    """Normalize and validate all registered CTI reports and cleaned documents with strict provenance."""
    normalized_records = []
    matched_cleaned_reports = set()

    # 1. Normalize cataloged reports from sources.csv
    for idx, source_row in enumerate(sources_rows):
        matched_cleaned = find_matching_cleaned_report(source_row, cleaned_reports)
        if matched_cleaned:
            matched_cleaned_reports.add(id(matched_cleaned))

        record = normalize_cti_record(source_row, matched_cleaned, default_id=f"RPT-{idx + 1:03d}")
        validate_cti_record(record, schema)
        normalized_records.append(record)

    # 2. Represent any uncataloged cleaned reports as separate valid records without corrupting catalog entries
    unmatched_cleaned = [
        rep for rep in cleaned_reports if id(rep) not in matched_cleaned_reports
    ]
    
    current_count = len(normalized_records)
    for i, extra_rep in enumerate(unmatched_cleaned):
        report_id = f"RPT-{current_count + i + 1:03d}"
        filename = extra_rep.get("filename", f"report_{i + 1}.pdf")
        meta = extract_metadata_from_text(extra_rep)

        extra_row = {
            "source_id": report_id,
            "source_name": meta["title"] or filename,
            "report_title": meta["title"] or filename,
            "source_organization": meta["organization"],
            "publication_date": meta["publication_date"],
            "source_url": f"https://threattrace-ai.local/reports/{filename}",
            "related_threat_actor": None,
            "usage_notes": f"Ingested CTI report from {extra_rep.get('source', filename)}."
        }
        record = normalize_cti_record(extra_row, extra_rep, default_id=report_id)
        if meta["threat_actors"]:
            record["threat_actors"] = meta["threat_actors"]

        validate_cti_record(record, schema)
        normalized_records.append(record)

    return normalized_records


def main(
    input_cleaned_file: Path | str | None = None,
    output_file: Path | str | None = None,
    sources_file: Path | str | None = None,
    schema_file: Path | str | None = None
):
    in_cleaned = Path(input_cleaned_file) if input_cleaned_file else INPUT_CLEANED_FILE
    out_file = Path(output_file) if output_file else OUTPUT_FILE
    src_file = Path(sources_file) if sources_file else INPUT_SOURCES_FILE
    sch_file = Path(schema_file) if schema_file else SCHEMA_FILE
    out_dir = out_file.parent

    print("Starting CTI report normalization pipeline...")

    # 1. Load canonical schema
    schema = load_json_schema(sch_file)

    # 2. Load sources metadata registry
    sources_rows = load_sources_registry(src_file)

    # 3. Load preprocessed cleaned reports
    cleaned_reports = load_cleaned_reports(in_cleaned)

    # 4. Normalize and validate all records
    normalized_records = normalize_all_reports(sources_rows, cleaned_reports, schema)

    # 5. Save output file
    out_dir.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as f:
        json.dump(normalized_records, f, indent=2, ensure_ascii=False)

    # 6. Summary reporting
    cleaned_count = sum(1 for r in normalized_records if r["text_status"] == "cleaned")
    not_extracted_count = sum(1 for r in normalized_records if r["text_status"] == "not_extracted")
    extracted_count = sum(1 for r in normalized_records if r["text_status"] == "extracted")

    print()
    print("CTI report normalization completed successfully.")
    print(f"Total Normalized Records: {len(normalized_records)}")
    print(f"  - Catalog Records: {len(sources_rows)}")
    print(f"  - Uncataloged Ingested Records: {len(normalized_records) - len(sources_rows)}")
    print(f"  - Status 'cleaned': {cleaned_count}")
    print(f"  - Status 'extracted': {extracted_count}")
    print(f"  - Status 'not_extracted': {not_extracted_count}")
    print(f"All {len(normalized_records)} records successfully validated against canonical JSON schema.")
    print(f"Output File: {out_file}")
    return normalized_records


if __name__ == "__main__":
    main()
