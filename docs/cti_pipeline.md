# ThreatTrace AI — End-to-End CTI Ingestion & Mapping Pipeline

## Architecture Overview

The ThreatTrace AI CTI pipeline transforms raw unstructured Cyber Threat Intelligence (CTI) PDFs into schema-validated, normalized threat intelligence records with verified MITRE ATT&CK technique mappings.

```text
                     Browser / Analyst UI (HTML5 + CSS3 + Vanilla JS)
                                          │
                                 POST /api/analyze (multipart/form-data)
                                          │
                             ┌────────────▼───────────┐
                             │ Python API (server.py) │
                             └────────────┬───────────┘
                                          │ calls run_pipeline()
                                          ▼
                                 data/raw/cti/*.pdf
                                          │
                          ┌───────────────▼───────────────┐
                          │   Stage 1: PDF Ingestion      │  (scripts/cti/pdf_ingestion.py)
                          └───────────────┬───────────────┘
                                          │ data/processed/cti/extracted_reports.json
                          ┌───────────────▼───────────────┐
                          │   Stage 2: Text Preprocessing │  (scripts/cti/text_preprocessing.py)
                          └───────────────┬───────────────┘
                                          │ data/processed/cti/cleaned_reports.json
                          ┌───────────────▼───────────────┐  data/sources.csv
                          │   Stage 3: Normalization      │◄── data/schemas/cti_report_schema.json
                          └───────────────┬───────────────┘
                                          │ data/processed/cti/normalized_reports.json
                          ┌───────────────▼───────────────┐  data/processed/mitre/techniques.csv
                          │   Stage 4: MITRE ATT&CK Map   │◄── 697 Enterprise Techniques
                          └───────────────┬───────────────┘
                                          │
                                  data/processed/cti/mapped_reports.json
                                          │
                                 JSON API Response
                                          │
                                 Analyst Findings UI
```

---

## Pipeline Stages & Data Contracts

| Stage | Script | Primary Input | Primary Output | Description |
|---|---|---|---|---|
| **1. PDF Ingestion** | `scripts/cti/pdf_ingestion.py` | `data/raw/cti/*.pdf` | `data/processed/cti/extracted_reports.json` | Extracts page-by-page raw text, page count, and status metadata using `pypdf`. |
| **2. Text Preprocessing** | `scripts/cti/text_preprocessing.py` | `extracted_reports.json` | `data/processed/cti/cleaned_reports.json` | Removes repeated headers/footers/page numbers, repairs hyphenated line breaks, preserves ATT&CK IDs, aggregates full cleaned text. |
| **3. Normalization** | `scripts/cti/normalize_reports.py` | `cleaned_reports.json`, `data/sources.csv` | `data/processed/cti/normalized_reports.json` | Binds cleaned PDFs to canonical catalog records via verified provenance matching, isolates uncataloged PDFs, enforces JSON schema. |
| **4. MITRE Mapping** | `scripts/cti/map_mitre_techniques.py` | `normalized_reports.json`, `techniques.csv` | `data/processed/cti/mapped_reports.json` | Detects explicit ATT&CK technique IDs and distinctive technique names, extracts contextual evidence snippets, validates schema. |

---

## Frontend Architecture

The user interface is built as a pure **HTML5 + CSS3 + Vanilla JavaScript** application without third-party frontend frameworks or Streamlit dependencies:

- **`frontend/index.html`**: Semantic, accessible markup for the SOC analyst dashboard (drag-and-drop zone, metadata grid, findings cards, collapsible pipeline trace).
- **`frontend/style.css`**: Professional SOC dark theme with curated color palette, JetBrains Mono code typography, responsive grid, and evidence quote styling.
- **`frontend/app.js`**: Pure vanilla JS handling file selection, upload validation, async `POST /api/analyze` communication, live multi-stage progress tracking, and dynamic findings card generation.

---

## Running the Platform

### 1. Launch the Analyst Web Dashboard
Start the Python backend server:
```bash
python server.py
```
Open your browser and navigate to:
```text
http://localhost:8501
```

### 2. Run CLI Pipeline Directly
To execute the four pipeline stages from the command line:
```bash
python scripts/cti/run_pipeline.py
```

---

## Running Automated Tests

Run the complete test suite (50 tests covering MITRE mapping, text preprocessing, normalization, pipeline orchestration, and backend API routes):

```bash
# Run full test discovery
python -m unittest discover -s tests
```

---

## Live Demonstration Flow (Mandiant APT28 Report)

1. Open `http://localhost:8501` in the browser.
2. Select or drag-and-drop `data/raw/cti/APT28-Center-of-Storm-2017.pdf`.
3. Click **"ANALYZE CTI REPORT"**.
4. Observe the live multi-stage pipeline execution:
   - `01 PDF Ingestion` (15 pages extracted)
   - `02 Text Preprocessing` (27,332 characters cleaned)
   - `03 Report Normalization` (Validated against canonical schema)
   - `04 MITRE ATT&CK Mapping` (3 techniques mapped)
5. Review the rendered report findings:
   - **Report ID**: `RPT-001`
   - **Title**: `APT28: At the Center of the Storm`
   - **Source Organization**: `FireEye/Mandiant`
   - **Associated Threat Actor**: `APT28`
   - **Mapped MITRE ATT&CK Techniques**:
     - `T1059.001` — **PowerShell** (*"as Carberp, PowerShell Empire, P.A.S."*)
     - `T1087.003` — **Email Account** (*"Podesta's personal email account."*)
     - `T1485` — **Data Destruction** (*"data destruction, a data leak, a distributed denial-of-service..."*)
6. Expand **"🔍 Pipeline Execution Trace & Data Lineage"** to inspect stage-by-stage proof of real backend processing.
