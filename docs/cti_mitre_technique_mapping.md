# MITRE ATT&CK Technique Mapping Pipeline

## Purpose

The MITRE ATT&CK Technique Mapping Pipeline extracts, resolves, and links cybersecurity techniques and sub-techniques from Cyber Threat Intelligence (CTI) report texts to active Enterprise ATT&CK objects.

This stage enriches normalized CTI reports by populating the canonical `attack_techniques` array with structured technique IDs, verified names, and bounded evidence excerpts from the source document, providing structured inputs for downstream threat attribution and Knowledge Graph construction.

## Pipeline Architecture

```text
data/processed/cti/normalized_reports.json  +  data/processed/mitre/techniques.csv
                           ↓  (scripts/cti/map_mitre_techniques.py)
        Primary: Explicit ATT&CK ID Extraction (\bT1234(\.001)?\b)
                           ↓
        Secondary: Conservative Distinctive Name Matching
                           ↓
        Contextual Evidence Snippet Extraction & Deduplication
                           ↓
        Canonical Schema Validation (data/schemas/cti_report_schema.json)
                           ↓
data/processed/cti/mapped_reports.json
```

## Input and Output Specifications

### Inputs
1. **Normalized CTI Reports**: `data/processed/cti/normalized_reports.json`
2. **Canonical MITRE Techniques Matrix**: `data/processed/mitre/techniques.csv` (contains 697 active Enterprise techniques with `stix_id`, `technique_id`, `name`, and `description`).
3. **Canonical JSON Schema**: `data/schemas/cti_report_schema.json`

### Output
- **Mapped CTI Reports Dataset**: `data/processed/cti/mapped_reports.json`

> [!NOTE]
> `data/processed/cti/normalized_reports.json` is preserved without in-place modification. Downstream modules can consume `mapped_reports.json` directly.

## Matching & Provenance Rules

### 1. Primary: Explicit Technique ID Matching
- Detects explicit ATT&CK technique IDs matching the format `T1234` or sub-technique format `T1234.001` using boundary-enforced regular expressions (`\b(T[0-9]{4}(?:\.[0-9]{3})?)\b`).
- Every detected ID is resolved against `data/processed/mitre/techniques.csv`.
- If the ID exists in the catalog, its verified canonical `technique_name` is attached.
- If an ATT&CK ID is unknown or not present in `techniques.csv` (e.g. `T9999`), it is **strictly ignored** without fabricating names.

### 2. Secondary: Conservative Name Matching
- Secondary matching searches for distinctive technique names (e.g., `PowerShell`, `Spearphishing Attachment`, `Drive-by Compromise`, `Scheduled Task`, `Windows Management Instrumentation`).
- **False-Positive Prevention**: Generic dictionary nouns and broad technical keywords (e.g., `hardware`, `software`, `malware`, `vulnerabilities`, `phishing`, `cloud`, `system`, `file`, `process`, `access`, `account`, `network`) are excluded from broad name matching.
- Explicit ATT&CK ID matches always take priority over name matches.

### 3. Evidence Extraction
- For every mapped technique, a bounded text excerpt (~150 characters) surrounding the match is extracted directly from `report_text`.
- The snippet retains authentic context (e.g. `"...the adversary executed commands using T1059.001 on the compromised host..."`).
- Explanatory sentences or external conjectures are never fabricated.

### 4. Deduplication
- Multiple occurrences of the same technique within a single document are consolidated into a single entry under `attack_techniques`.

### 5. Schema Conformance & Confidence Handling
- The canonical schema enforces `additionalProperties: false` on technique objects.
- Each technique entry contains strictly:
  ```json
  {
    "technique_id": "T1059.001",
    "technique_name": "PowerShell",
    "evidence": "...the adversary executed commands using T1059.001..."
  }
  ```
- No extraneous properties (such as a separate `confidence` field) are added to ensure strict schema compliance.
- Reports with `report_text = null` produce `attack_techniques = []`.

## Running the Mapping Pipeline

From the repository root, run:

```bash
python scripts/cti/map_mitre_techniques.py
```

### Sample Console Output

```text
Starting MITRE ATT&CK Technique Mapping pipeline...
Loaded 697 active MITRE ATT&CK techniques from catalog.
Loaded 11 normalized reports for mapping.

MITRE ATT&CK Technique Mapping completed successfully.
Total Reports Processed: 11
  - Reports with mapped techniques: 0
  - Reports without techniques: 11
  - Total technique instances identified: 0
All 11 records successfully validated against canonical JSON schema.
Output File: data/processed/cti/mapped_reports.json
```

## Running Automated Tests

To run the unit test suite dedicated to MITRE technique mapping:

```bash
python -m unittest tests/test_cti_mitre_mapping.py
```

To run all test suites across the repository:

```bash
python -m unittest discover -s tests
```

### Test Coverage

The test suite covers 16 validation requirements:
1. Explicit technique IDs (e.g. `T1059.001`) map to canonical names (`PowerShell`).
2. Explicit parent technique IDs (e.g. `T1189`) map to canonical names (`Drive-by Compromise`).
3. Unknown or invalid technique IDs are ignored.
4. Conservative technique name matching correctly binds distinctive names.
5. Duplicate technique occurrences are deduplicated into a single entry.
6. Evidence excerpts are extracted directly from source text without fabrication.
7. Unextracted reports (`report_text = null`) produce `attack_techniques = []`.
8. Report metadata integrity is preserved across mapping.
9. Every output record passes canonical JSON schema validation.
10. Strict conformance to `additionalProperties: false` (no unauthorized fields).
11. Generic common phrases do not produce false-positive technique mappings.
12. Ambiguous multi-word IT action phrases (e.g. `create account`, `control panel`, `cloud services`) are excluded from secondary matching.
13. Sub-technique IDs (e.g. `T1059.001`) do not break sentence-boundary detection for subsequent techniques.
14. Sentence boundary detection correctly handles IP addresses and version strings.
15. Legitimate distinctive technique names (`Drive-by Compromise`, `Pass the Hash`, `Windows Management Instrumentation`, `Scheduled Task`) remain fully supported.
16. Batch processing and end-to-end dataset transformation validate successfully.

## Limitations

- Technique mapping operates on explicit text patterns and conservative name heuristics; subtle behavioral descriptions without technique names or IDs require advanced NLP entity extraction models in future pipeline stages.
- The canonical schema does not support confidence scores as a separate JSON field; confidence assessment is maintained within the deterministic filtering thresholds.
