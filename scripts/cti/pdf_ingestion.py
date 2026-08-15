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

        return {
            "filename": pdf_path.name,
            "source": str(pdf_path.relative_to(PROJECT_ROOT)),
            "page_count": len(reader.pages),
            "extracted_pages": pages,
            "failed_pages": failed_pages,
            "status": "success"
        }

    except Exception as error:
        return {
            "filename": pdf_path.name,
            "source": str(pdf_path.relative_to(PROJECT_ROOT)),
            "page_count": 0,
            "extracted_pages": [],
            "failed_pages": [],
            "status": "failed",
            "error": str(error)
        }


def main():
    print("Starting CTI PDF ingestion...")

    INPUT_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    pdf_files = sorted(INPUT_DIR.glob("*.pdf"))

    if not pdf_files:
        print(f"No PDF files found in: {INPUT_DIR}")
        return

    reports = []

    for pdf_path in pdf_files:
        print(f"Processing: {pdf_path.name}")
        report = extract_pdf(pdf_path)
        reports.append(report)

    output = {
        "total_reports": len(reports),
        "reports": reports
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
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
    print(f"Output: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()