# CTI Report Schema

## Purpose

The CTI Report Schema defines the normalized structure used to represent cyber threat intelligence reports in ThreatTrace AI.

The schema provides a common format for reports collected from different public CTI sources. It is intended for downstream NLP, threat attribution, MITRE ATT&CK mapping, and Knowledge Graph processing.

## Schema Location

- `data/schemas/cti_report_schema.json`
- Example: `data/examples/cti_report_example.json`

## Field Definitions

| Field | Type | Required | Purpose |
|---|---|---|---|
| `report_id` | string | Yes | Unique identifier for the report. |
| `source_name` | string | Yes | Name of the report or source. |
| `report_title` | string | Yes | Original report title. |
| `source_organization` | string/null | No | Organization that published the report. |
| `publication_date` | date/null | No | Original publication date when available. |
| `source_url` | URI | Yes | Public URL or reference to the original report. |
| `threat_actors` | array | No | Threat actors associated with the report. |
| `threat_actors[].name` | string | Yes | Threat actor name. |
| `threat_actors[].aliases` | array | No | Alternative names used for the actor. |
| `threat_actors[].mitre_group_id` | string/null | No | MITRE ATT&CK group identifier when available. |
| `malware_software` | array | No | Malware, tools, backdoors, or software mentioned in the report. |
| `malware_software[].name` | string | Yes | Malware or software name. |
| `malware_software[].type` | string/null | No | General software/entity type. |
| `malware_software[].mitre_software_id` | string/null | No | MITRE ATT&CK software identifier when available. |
| `attack_techniques` | array | No | MITRE ATT&CK techniques identified or mapped from the report. |
| `attack_techniques[].technique_id` | string | Yes | MITRE ATT&CK technique ID. |
| `attack_techniques[].technique_name` | string | Yes | MITRE ATT&CK technique name. |
| `attack_techniques[].evidence` | string/null | No | Supporting evidence for the technique mapping. |
| `report_text` | string/null | No | Extracted and cleaned report text for NLP processing. |
| `text_status` | enum | No | Current report-text processing state. |
| `notes` | string/null | No | Additional provenance or processing notes. |

## Optional Fields

Some CTI reports do not provide all metadata.

Therefore:

- `publication_date` may be null.
- `source_organization` may be null.
- `threat_actors` may be empty.
- `malware_software` may be empty.
- `attack_techniques` may be empty.
- `report_text` may initially be null.

This prevents incomplete reports from being rejected solely because a particular field is unavailable.

## Processing States

`text_status` uses three values:

### `not_extracted`

The report exists in the registry, but text has not yet been extracted.

### `extracted`

Text has been extracted from the source document but has not necessarily undergone cleaning.

### `cleaned`

The extracted text has been normalized and cleaned for downstream NLP processing.

## NLP Usage

The normalized schema provides structured inputs for:

- report text preprocessing
- named entity recognition
- threat actor extraction
- malware/software extraction
- MITRE ATT&CK technique mapping
- relationship extraction
- threat report classification

## Knowledge Graph Usage

The structured entities can later become graph nodes and relationships.

Example:

```text
Report
  |
  | mentions
  v
APT28
  |
  | uses
  v
Malware / Software

Report
  |
  | describes
  v
MITRE Technique