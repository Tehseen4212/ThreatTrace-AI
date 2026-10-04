from pathlib import Path
import json
import re

from pypdf import PdfReader


# Project directories
PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_DIR = PROJECT_ROOT / "data" / "raw" / "cti"
OUTPUT_DIR = PROJECT_ROOT / "data" / "processed" / "cti"

OUTPUT_FILE = OUTPUT_DIR / "extracted_reports.json"


def clean_text(text: str) -> str:
    """Clean obvious PDF extraction noise."""

    if not text:
        return ""

    # Normalize line endings
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    # Remove excessive spaces
    text = re.sub(r"[ \t]+", " ", text)

    # Remove excessive blank lines
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


def extract_pdf(pdf_path: Path) -> dict:
    """Extract text and metadata from a single PDF."""

    try:
        reader = PdfReader(str(pdf_path))

        pages = []
        failed_pages = []

        for page_number, page in enumerate(reader.pages, start=1):
            try:
                text = page.extract_text() or ""
                text = clean_text(text)

                if text:
                    pages.append(
                        {
                            "page": page_number,
                            "text": text
                        }
                    )

            except Exception as error:
                failed_pages.append(
                    {
                        "page": page_number,
                        "error": str(error)
                    }
                )

        try:
            source_path = str(pdf_path.relative_to(PROJECT_ROOT))
        except ValueError:
            source_path = str(pdf_path)

        return {
            "filename": pdf_path.name,
            "source": source_path,
            "page_count": len(reader.pages),
            "extracted_pages": pages,
            "failed_pages": failed_pages,
            "status": "success"
        }

    except Exception as error:
        try:
            source_path = str(pdf_path.relative_to(PROJECT_ROOT))
        except ValueError:
            source_path = str(pdf_path)

        return {
            "filename": pdf_path.name,
            "source": source_path,
            "page_count": 0,
            "extracted_pages": [],
            "failed_pages": [],
            "status": "failed",
            "error": str(error)
        }


def main(input_dir: Path | str | None = None, output_file: Path | str | None = None):
    in_dir = Path(input_dir) if input_dir else INPUT_DIR
    out_file = Path(output_file) if output_file else OUTPUT_FILE
    out_dir = out_file.parent

    print("Starting CTI PDF ingestion...")

    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    pdf_files = sorted(in_dir.glob("*.pdf"))

    if not pdf_files:
        print(f"No PDF files found in: {in_dir}")
        empty_output = {"total_reports": 0, "reports": []}
        with out_file.open("w", encoding="utf-8") as file:
            json.dump(empty_output, file, indent=2, ensure_ascii=False)
        return empty_output

    reports = []

    for pdf_path in pdf_files:
        print(f"Processing: {pdf_path.name}")
        report = extract_pdf(pdf_path)
        reports.append(report)

    output = {
        "total_reports": len(reports),
        "reports": reports
    }

    with out_file.open("w", encoding="utf-8") as file:
        json.dump(output, file, indent=2, ensure_ascii=False)

    successful = sum(
        1 for report in reports if report["status"] == "success"
    )

    failed = len(reports) - successful

    print()
    print("PDF ingestion completed.")
    print(f"Total PDFs: {len(reports)}")
    print(f"Successful: {successful}")
    print(f"Failed: {failed}")
    print(f"Output: {out_file}")
    return output


if __name__ == "__main__":
    main()