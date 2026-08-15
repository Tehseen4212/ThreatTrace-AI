# CTI PDF Ingestion Pipeline

## Purpose

The CTI PDF ingestion pipeline loads Cyber Threat Intelligence (CTI) PDF reports from the raw CTI data directory, extracts text page by page, performs basic text normalization, and stores the extracted content in a structured JSON format.

## Input

CTI PDF reports are stored locally in:

data/raw/cti/

Raw PDF files are not committed to GitHub.

## Script

The ingestion pipeline is implemented in:

scripts/cti/pdf_ingestion.py

## Processing Flow

PDF Report
    ↓
PDF Reader
    ↓
Page-by-page text extraction
    ↓
Basic text cleaning
    ↓
Metadata collection
    ↓
Structured JSON output

## Output

The extracted report data is stored in:

data/processed/cti/extracted_reports.json

The output contains:

- Total number of reports
- PDF filename
- Source path
- Page count
- Extracted text for each page
- Failed page information
- Processing status

## Running the Pipeline

From the project root, run:

python scripts/cti/pdf_ingestion.py

The pipeline scans:

data/raw/cti/

for PDF files and processes each available report.

## Validation

The pipeline was tested using a real CTI PDF report.

Validation result:

- Total PDFs processed: 1
- Successfully processed: 1
- Failed: 0
- Report pages: 16
- Page-wise text extraction completed successfully

## Error Handling

The pipeline handles:

- Missing PDF files
- PDF reading errors
- Individual page extraction errors
- Empty extracted text

Failed reports or pages are recorded in the structured output rather than stopping the complete pipeline.

## Project Integration

The extracted CTI text will be used by later ThreatTrace AI preprocessing and NLP modules.

The output format is designed so that downstream modules can access report metadata and page-level extracted text without directly processing the original PDF files.