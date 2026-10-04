import sys
import json
from pathlib import Path
from typing import Any

# Project directories and expected file paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

RAW_CTI_DIR = PROJECT_ROOT / "data" / "raw" / "cti"
PROCESSED_CTI_DIR = PROJECT_ROOT / "data" / "processed" / "cti"

EXTRACTED_REPORTS_FILE = PROCESSED_CTI_DIR / "extracted_reports.json"
CLEANED_REPORTS_FILE = PROCESSED_CTI_DIR / "cleaned_reports.json"
NORMALIZED_REPORTS_FILE = PROCESSED_CTI_DIR / "normalized_reports.json"
MAPPED_REPORTS_FILE = PROCESSED_CTI_DIR / "mapped_reports.json"


def verify_stage_output(file_path: Path, stage_name: str) -> dict[str, Any] | list[Any]:
    """Verify that expected output JSON file exists, is non-empty, and valid."""
    if not file_path.exists():
        raise FileNotFoundError(
            f"Stage [{stage_name}] failed: Expected output file '{file_path}' was not created."
        )
    try:
        with file_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
            return data
    except json.JSONDecodeError as e:
        raise ValueError(
            f"Stage [{stage_name}] failed: Output file '{file_path}' is corrupted or invalid JSON: {e}"
        )


def run_pipeline(
    job_dir: Path | str | None = None,
    stage_callback: Any = None
) -> dict[str, Any]:
    """
    Execute the four CTI pipeline stages sequentially:
    1. PDF Ingestion -> extracted_reports.json
    2. Text Preprocessing -> cleaned_reports.json
    3. Normalization -> normalized_reports.json
    4. MITRE Technique Mapping -> mapped_reports.json
    Returns summary statistics dictionary on success, or raises Exception on failure.
    """
    print("=" * 60)
    print("ThreatTrace AI — End-to-End CTI Ingestion & Mapping Pipeline")
    print("=" * 60)

    if job_dir:
        job_dir_path = Path(job_dir)
        raw_dir = job_dir_path / "raw" if (job_dir_path / "raw").exists() else job_dir_path
        extracted_file = job_dir_path / "extracted_reports.json"
        cleaned_file = job_dir_path / "cleaned_reports.json"
        normalized_file = job_dir_path / "normalized_reports.json"
        mapped_file = job_dir_path / "mapped_reports.json"
    else:
        raw_dir = RAW_CTI_DIR
        extracted_file = EXTRACTED_REPORTS_FILE
        cleaned_file = CLEANED_REPORTS_FILE
        normalized_file = NORMALIZED_REPORTS_FILE
        mapped_file = MAPPED_REPORTS_FILE

    # -------------------------------------------------------------
    # Stage 1: PDF Ingestion
    # -------------------------------------------------------------
    print("\n[Stage 1/4] Running PDF Ingestion...")
    if stage_callback:
        stage_callback("ingestion", "running")
    try:
        from scripts.cti.pdf_ingestion import main as run_ingestion
        run_ingestion(input_dir=raw_dir, output_file=extracted_file)
        if stage_callback:
            stage_callback("ingestion", "done")
    except Exception as e:
        if stage_callback:
            stage_callback("ingestion", "failed")
        raise RuntimeError(f"Stage 1 (PDF Ingestion) encountered an error: {e}") from e

    extracted_data = verify_stage_output(extracted_file, "1. PDF Ingestion")

    # -------------------------------------------------------------
    # Stage 2: Text Preprocessing
    # -------------------------------------------------------------
    print("\n[Stage 2/4] Running CTI Text Preprocessing...")
    if stage_callback:
        stage_callback("preprocessing", "running")
    try:
        from scripts.cti.text_preprocessing import main as run_preprocessing
        run_preprocessing(input_file=extracted_file, output_file=cleaned_file)
        if stage_callback:
            stage_callback("preprocessing", "done")
    except Exception as e:
        if stage_callback:
            stage_callback("preprocessing", "failed")
        raise RuntimeError(f"Stage 2 (Text Preprocessing) encountered an error: {e}") from e

    cleaned_data = verify_stage_output(cleaned_file, "2. Text Preprocessing")

    # -------------------------------------------------------------
    # Stage 3: Normalization & Schema Validation
    # -------------------------------------------------------------
    print("\n[Stage 3/4] Running Report Normalization & Schema Validation...")
    if stage_callback:
        stage_callback("normalization", "running")
    try:
        from scripts.cti.normalize_reports import main as run_normalization
        run_normalization(input_cleaned_file=cleaned_file, output_file=normalized_file)
        if stage_callback:
            stage_callback("normalization", "done")
    except Exception as e:
        if stage_callback:
            stage_callback("normalization", "failed")
        raise RuntimeError(f"Stage 3 (Normalization) encountered an error: {e}") from e

    normalized_data = verify_stage_output(normalized_file, "3. Normalization")

    # -------------------------------------------------------------
    # Stage 4: MITRE ATT&CK Technique Mapping
    # -------------------------------------------------------------
    print("\n[Stage 4/4] Running MITRE ATT&CK Technique Mapping...")
    if stage_callback:
        stage_callback("mapping", "running")
    try:
        from scripts.cti.map_mitre_techniques import main as run_mapping
        run_mapping(input_reports_file=normalized_file, output_file=mapped_file)
        if stage_callback:
            stage_callback("mapping", "done")
    except Exception as e:
        if stage_callback:
            stage_callback("mapping", "failed")
        raise RuntimeError(f"Stage 4 (MITRE Mapping) encountered an error: {e}") from e

    mapped_data = verify_stage_output(mapped_file, "4. MITRE Mapping")

    # -------------------------------------------------------------
    # Compile Pipeline Summary
    # -------------------------------------------------------------
    pdf_files_count = len(list(raw_dir.glob("*.pdf"))) if raw_dir.exists() else 0
    extracted_count = extracted_data.get("total_reports", len(extracted_data)) if isinstance(extracted_data, dict) else len(extracted_data)
    cleaned_count = cleaned_data.get("total_reports", len(cleaned_data)) if isinstance(cleaned_data, dict) else len(cleaned_data)
    normalized_count = len(normalized_data) if isinstance(normalized_data, list) else len(normalized_data.get("reports", []))

    mapped_reports_list = mapped_data if isinstance(mapped_data, list) else mapped_data.get("reports", [])
    total_mapped_techniques = sum(len(r.get("attack_techniques", [])) for r in mapped_reports_list)
    reports_with_techniques = sum(1 for r in mapped_reports_list if r.get("attack_techniques"))

    summary = {
        "status": "success",
        "raw_pdfs_found": pdf_files_count,
        "reports_extracted": extracted_count,
        "reports_cleaned": cleaned_count,
        "reports_normalized": normalized_count,
        "reports_with_techniques": reports_with_techniques,
        "total_mapped_techniques": total_mapped_techniques,
        "final_output_file": str(mapped_file)
    }

    print("\n" + "=" * 60)
    print("PIPELINE EXECUTION SUMMARY")
    print("=" * 60)
    print(f"  • Raw PDFs Processed:       {summary['raw_pdfs_found']}")
    print(f"  • Reports Extracted:        {summary['reports_extracted']}")
    print(f"  • Reports Cleaned:          {summary['reports_cleaned']}")
    print(f"  • Reports Normalized:       {summary['reports_normalized']}")
    print(f"  • Reports with Techniques:  {summary['reports_with_techniques']}")
    print(f"  • Total Mapped Techniques:  {summary['total_mapped_techniques']}")
    print(f"  • Final Output:             {summary['final_output_file']}")
    print("=" * 60)
    print("Pipeline finished successfully.")

    return summary


def main():
    try:
        run_pipeline()
        sys.exit(0)
    except Exception as error:
        print(f"\n[PIPELINE ERROR] {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
