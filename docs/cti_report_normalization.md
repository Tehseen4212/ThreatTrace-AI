# CTI Report Normalization Pipeline

## Purpose

The CTI Report Normalization Pipeline transforms extracted and cleaned Cyber Threat Intelligence (CTI) reports alongside source provenance records into standardized, schema-compliant JSON representations.

This process ensures that all ingested CTI documents adhere to the canonical schema defined in `data/schemas/cti_report_schema.json`, providing consistent and validated inputs for downstream Natural Language Processing (NLP), Named Entity Recognition (NER), Threat Actor attribution, MITRE ATT&CK technique mapping, and Knowledge Graph insertion.

## Pipeline Architecture & Relationships

```text
data/raw/cti/*.pdf
       ↓  (scripts/cti/pdf_ingestion.py)
data/processed/cti/extracted_reports.json
       ↓  (scripts/cti/text_preprocessing.py)
data/processed/cti/cleaned_reports.json  +  data/sources.csv
       ↓  (scripts/cti/normalize_reports.py)
Canonical Schema Validation (data/schemas/cti_report_schema.json)
       ↓
data/processed/cti/normalized_reports.json
```

1. **PDF Ingestion (`scripts/cti/pdf_ingestion.py`)**: Extracts raw text, pages, and metadata from raw PDF files.
2. **Text Preprocessing (`scripts/cti/text_preprocessing.py`)**: Cleans PDF artifacts, strips repeated running headers and footers, standardizes whitespace, and preserves cybersecurity identifiers (CVEs, ATT&CK IDs, IOCs).
3. **Report Normalization (`scripts/cti/normalize_reports.py`)**: Merges cleaned report text (`full_cleaned_text` → `report_text`), sets `text_status = "cleaned"` upon verified match, maps provenance metadata from `data/sources.csv`, handles multi-actor attribution, and validates every record strictly against `cti_report_schema.json` using `jsonschema`.

## Provenance Integrity & Matching Rules

> [!IMPORTANT]
> The normalization pipeline strictly enforces **verified provenance matching**. Text is mapped to a catalog record (`RPT-001` through `RPT-010`) only when deterministic evidence connects the ingested document to that source:
> 1. **Exact URL Filename Match**: The cleaned PDF filename matches the basename of `source_url` (e.g. `APT28-Center-of-Storm-2017.pdf`).
> 2. **Explicit Report Identifier Match**: The PDF filename or relative path explicitly contains the `source_id` (e.g. `rpt-001.pdf`).
> 
> Positional fallback matching (e.g., automatically assigning index 0 to `RPT-001`) is strictly prohibited. Unmatched catalog reports remain in state `text_status: "not_extracted"` with `report_text: null`.
>
> If an ingested PDF is uncataloged in `sources.csv`, the pipeline safely normalizes it into its own standalone valid record (e.g., `RPT-011`) without corrupting or falsely attributing metadata to existing catalog records.

## Input Files

- **Cleaned Reports Dataset**: `data/processed/cti/cleaned_reports.json`
- **Sources & Provenance Registry**: `data/sources.csv`
- **Canonical JSON Schema**: `data/schemas/cti_report_schema.json`

## Output File

- **Normalized Reports Dataset**: `data/processed/cti/normalized_reports.json`

## Schema Specification

### Required Fields

| Field | Type | Description / Pattern |
|---|---|---|
| `report_id` | string | Unique report identifier matching `^RPT-[0-9]{3,}$` (e.g. `RPT-001`). |
| `source_name` | string | Name of the source or report publisher. |
| `report_title` | string | Original title of the CTI report. |
| `source_url` | string (URI) | Public URL or canonical URI for the report. |

### Optional Fields

| Field | Type | Default / Nullable | Purpose |
|---|---|---|---|
| `source_organization` | string / null | `null` | Organization that published the report. |
| `publication_date` | string (date) / null | `null` | Publication date in ISO 8601 `YYYY-MM-DD` format. |
| `threat_actors` | array | `[]` | Array of threat actor objects (`name` [required], `aliases`, `mitre_group_id`). |
| `malware_software` | array | `[]` | Array of malware/software entities (`name` [required], `type`, `mitre_software_id`). |
| `attack_techniques` | array | `[]` | Array of MITRE ATT&CK techniques (`technique_id` [required, pattern `^T[0-9]{4}(\.[0-9]{3})?$`], `technique_name` [required], `evidence`). |
| `report_text` | string / null | `null` | Extracted and cleaned text from the report. |
| `text_status` | string (enum) | `"not_extracted"` | State: `"not_extracted"`, `"extracted"`, or `"cleaned"`. |
| `notes` | string / null | `null` | Provenance or analytical notes. |

> [!NOTE]
> The schema enforces `additionalProperties: false`. No undeclared or arbitrary metadata properties may be included in the normalized records.

## Example Normalized Records

### Cataloged Report (Unextracted / Awaiting Matching PDF)
```json
{
  "report_id": "RPT-001",
  "source_name": "APT28: At the Center of the Storm",
  "report_title": "APT28: At the Center of the Storm",
  "source_organization": "FireEye/Mandiant",
  "publication_date": null,
  "source_url": "https://www.mandiant.com/sites/default/files/2021-09/APT28-Center-of-Storm-2017.pdf",
  "threat_actors": [
    {
      "name": "APT28",
      "aliases": [],
      "mitre_group_id": null
    }
  ],
  "malware_software": [],
  "attack_techniques": [],
  "report_text": null,
  "text_status": "not_extracted",
  "notes": "Useful for APT28 targeting, malware, attack behaviour, techniques, and historical activity."
}
```

### Standalone Ingested Report (Cleaned Text Present)
```json
{
  "report_id": "RPT-011",
  "source_name": "pdf_1751352850_b812a47baf.pdf",
  "report_title": "Uncataloged CTI Report: pdf_1751352850_b812a47baf.pdf",
  "source_organization": null,
  "publication_date": null,
  "source_url": "https://threattrace-ai.local/reports/pdf_1751352850_b812a47baf.pdf",
  "threat_actors": [],
  "malware_software": [],
  "attack_techniques": [],
  "report_text": "Cyber Threat Intelligence (CTI): A Comprehensive Review of Automated Threat Intelligence Platforms...",
  "text_status": "cleaned",
  "notes": "Uncataloged CTI report ingested from data/raw/cti/pdf_1751352850_b812a47baf.pdf."
}
```

## Running the Normalization Pipeline

To normalize CTI reports from the repository root, run:

```bash
python scripts/cti/normalize_reports.py
```

### Sample Console Output

```text
Starting CTI report normalization pipeline...

CTI report normalization completed successfully.
Total Normalized Records: 11
  - Catalog Records: 10
  - Uncataloged Ingested Records: 1
  - Status 'cleaned': 1
  - Status 'extracted': 0
  - Status 'not_extracted': 10
All 11 records successfully validated against canonical JSON schema.
Output File: data/processed/cti/normalized_reports.json
```

## Running Automated Tests

To execute the test suite dedicated to CTI report normalization:

```bash
python -m unittest tests/test_cti_report_normalization.py
```

To run all repository test suites:

```bash
python -m unittest discover -s tests
```

### Test Coverage

The test suite covers 13 validation and provenance requirements:
1. Valid base records pass canonical schema validation.
2. Missing required fields (`report_id`, `source_name`, `report_title`, `source_url`) fail validation.
3. Invalid `report_id` formats fail regex pattern checks.
4. Valid MITRE ATT&CK technique IDs (`T1059`, `T1059.001`, `T1189`, `T1566.002`) pass validation.
5. Invalid ATT&CK technique ID patterns fail validation.
6. Invalid `text_status` values outside enum fail validation.
7. Cleaned text from upstream preprocessing maps accurately to `report_text` and sets `text_status="cleaned"`.
8. Unexpected additional properties fail validation (`additionalProperties: false`).
9. Unrelated single PDFs are strictly NOT matched to `RPT-001` or other catalog reports.
10. Verified filename/source matching correctly binds matching documents.
11. Full batch normalization output validates without errors against canonical JSON schema.
12. Optional nullable fields are handled gracefully without schema errors.
13. Threat actor parsing handles multi-actor lists, single actors, and empty/N/A values.
