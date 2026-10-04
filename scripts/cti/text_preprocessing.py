from pathlib import Path
import json
import re
from typing import Any
from collections import Counter


# Project directories
PROJECT_ROOT = Path(__file__).resolve().parents[2]
INPUT_FILE = PROJECT_ROOT / "data" / "processed" / "cti" / "extracted_reports.json"
OUTPUT_DIR = PROJECT_ROOT / "data" / "processed" / "cti"
OUTPUT_FILE = OUTPUT_DIR / "cleaned_reports.json"


def normalize_line_endings(text: str) -> str:
    """Normalize Windows (\\r\\n) and Mac (\\r) line endings to Unix (\\n)."""
    if not text:
        return ""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def clean_pdf_artifacts(text: str) -> str:
    """Clean common PDF encoding artifacts, ligatures, and hyphenation line-wrap issues."""
    if not text:
        return ""

    # Replace common Unicode ligatures
    ligatures = {
        "\ufb00": "ff",
        "\ufb01": "fi",
        "\ufb02": "fl",
        "\ufb03": "ffi",
        "\ufb04": "ffl",
    }
    for lig, replacement in ligatures.items():
        text = text.replace(lig, replacement)

    # Normalize smart quotes and dashes
    text = text.replace("\u201c", '"').replace("\u201d", '"')
    text = text.replace("\u2018", "'").replace("\u2019", "'")
    text = text.replace("\u2013", "-").replace("\u2014", "-")

    # Remove non-breaking space, zero-width space, BOM, replacement char
    text = (
        text.replace("\u00a0", " ")
        .replace("\u200b", "")
        .replace("\ufeff", "")
        .replace("\ufffd", "")
    )

    # Clean unprintable control characters (except newline \\n and tab \\t)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", "", text)

    # Standardize common PDF bullet symbols
    text = re.sub(r"[ \t]*[\uf0b7\u2022\u25cf\u25cb\u25a0\u2023\u2043][ \t]*", " * ", text)

    # Fix soft hyphenation at line breaks (word-\\nbreak -> wordbreak)
    # Avoid altering uppercase acronyms, CVEs (e.g. CVE-2023), ATT&CK IDs (e.g. T1059.001)
    text = re.sub(r"\b([a-zA-Z]{2,})-\n([a-z]{2,})\b", r"\1\2", text)

    # Fix floating space before standard punctuation marks (word . -> word.)
    text = re.sub(r" ([.,;:!?])", r"\1", text)

    return text


def normalize_whitespace(text: str) -> str:
    """Normalize horizontal spaces, tabs, and excessive blank lines."""
    if not text:
        return ""

    # Replace tabs and multiple horizontal spaces with a single space
    text = re.sub(r"[ \t]+", " ", text)

    # Strip space at beginning and end of each line
    lines = [line.strip() for line in text.split("\n")]
    text = "\n".join(lines)

    # Limit consecutive blank lines to maximum 2 (\\n\\n)
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


def mask_line_for_header_detection(line: str) -> str:
    """Mask variable numbers in a line to produce a structural signature for header/footer comparison."""
    s = line.strip()
    return re.sub(r"\b\d+\b", "<NUM>", s)


def is_standalone_page_number(line: str) -> bool:
    """Check if a line matches common standalone page number or header pagination formats."""
    s = line.strip()
    patterns = [
        r"^Page\s+\d+(\s+of\s+\d+)?$",
        r"^\d+\s*\|\s*.*$",
        r"^\d+$",
        r"^-\s*\d+\s*-$",
        r"^\d+\s+of\s+\d+$",
    ]
    return any(re.match(p, s, re.IGNORECASE) for p in patterns)


def detect_headers_and_footers(pages_text: list[str]) -> tuple[set[str], set[str]]:
    """
    Detect repeated header and footer lines across pages of a document.
    Returns (header_signatures, footer_signatures).
    """
    if len(pages_text) < 2:
        return set(), set()

    top_signatures: Counter[str] = Counter()
    bottom_signatures: Counter[str] = Counter()
    total_pages = len(pages_text)

    for text in pages_text:
        lines = [l.strip() for l in text.split("\n") if l.strip()]
        if not lines:
            continue

        # Inspect first 3 non-empty lines for header candidates
        for line in lines[:3]:
            sig = mask_line_for_header_detection(line)
            top_signatures[sig] += 1

        # Inspect last 3 non-empty lines for footer candidates
        for line in lines[-3:]:
            sig = mask_line_for_header_detection(line)
            bottom_signatures[sig] += 1

    # Header/footer threshold: line signature appears in at least 50% of pages (or min 2 pages)
    threshold = max(2, total_pages // 2)

    header_sigs = {sig for sig, count in top_signatures.items() if count >= threshold}
    footer_sigs = {sig for sig, count in bottom_signatures.items() if count >= threshold}

    return header_sigs, footer_sigs


def remove_headers_and_footers(
    text: str, header_sigs: set[str], footer_sigs: set[str]
) -> str:
    """Strip detected repeated header and footer lines from top and bottom boundaries of a page."""
    if not text:
        return ""

    lines = text.split("\n")
    if not lines:
        return ""

    # Strip matching headers from top lines
    start_idx = 0
    top_limit = min(5, len(lines))
    for i in range(top_limit):
        line_str = lines[i].strip()
        if not line_str:
            start_idx = i + 1
            continue
        sig = mask_line_for_header_detection(line_str)
        if sig in header_sigs or is_standalone_page_number(line_str):
            start_idx = i + 1
        else:
            break

    # Strip matching footers from bottom lines
    end_idx = len(lines)
    bottom_limit = max(start_idx, len(lines) - 5)
    for i in range(len(lines) - 1, bottom_limit - 1, -1):
        line_str = lines[i].strip()
        if not line_str:
            end_idx = i
            continue
        sig = mask_line_for_header_detection(line_str)
        if sig in footer_sigs or is_standalone_page_number(line_str):
            end_idx = i
        else:
            break

    cleaned_lines = lines[start_idx:end_idx]
    return "\n".join(cleaned_lines)


def clean_page_text(
    text: str, header_sigs: set[str] = None, footer_sigs: set[str] = None
) -> str:
    """Apply complete cleaning pipeline to a single page's text."""
    if not text:
        return ""

    # 1. Normalize line endings
    text = normalize_line_endings(text)

    # 2. Remove header/footer patterns if provided
    if header_sigs or footer_sigs:
        text = remove_headers_and_footers(
            text, header_sigs or set(), footer_sigs or set()
        )

    # 3. Clean PDF encoding artifacts, ligatures, line-wrap hyphens
    text = clean_pdf_artifacts(text)

    # 4. Normalize spaces, tabs, and excessive blank lines
    text = normalize_whitespace(text)

    return text


def preprocess_report(report: dict[str, Any]) -> dict[str, Any]:
    """Process a single report object from extracted_reports.json."""
    extracted_pages = report.get("extracted_pages", [])
    raw_page_texts = [p.get("text", "") for p in extracted_pages]

    header_sigs, footer_sigs = detect_headers_and_footers(raw_page_texts)

    cleaned_pages = []
    full_cleaned_texts = []
    total_original_chars = 0
    total_cleaned_chars = 0

    for page_obj in extracted_pages:
        page_num = page_obj.get("page", 0)
        raw_text = page_obj.get("text", "")
        total_original_chars += len(raw_text)

        cleaned = clean_page_text(raw_text, header_sigs, footer_sigs)
        total_cleaned_chars += len(cleaned)

        cleaned_pages.append({
            "page": page_num,
            "text": cleaned
        })

        if cleaned:
            full_cleaned_texts.append(cleaned)

    full_cleaned_text = "\n\n".join(full_cleaned_texts)
    has_content = bool(full_cleaned_text.strip())

    # Build report result dictionary preserving all source metadata
    cleaned_report = {
        "filename": report.get("filename", ""),
        "source": report.get("source", ""),
        "page_count": report.get("page_count", 0),
        "status": report.get("status", "unknown"),
        "text_status": "cleaned" if has_content else "empty",
        "failed_pages": report.get("failed_pages", []),
        "extracted_pages": cleaned_pages,
        "full_cleaned_text": full_cleaned_text,
        "processing_stats": {
            "original_char_count": total_original_chars,
            "cleaned_char_count": total_cleaned_chars,
            "pages_processed": len(cleaned_pages),
            "has_content": has_content
        }
    }

    if "error" in report:
        cleaned_report["error"] = report["error"]

    return cleaned_report


def preprocess_reports(input_data: dict[str, Any]) -> dict[str, Any]:
    """Process all reports from extracted_reports.json input structure."""
    raw_reports = input_data.get("reports", [])
    processed_reports = []

    successful_count = 0
    failed_count = 0
    empty_count = 0
    total_pages = 0
    total_orig_chars = 0
    total_clean_chars = 0

    for report in raw_reports:
        cleaned = preprocess_report(report)
        processed_reports.append(cleaned)

        total_pages += cleaned["processing_stats"]["pages_processed"]
        total_orig_chars += cleaned["processing_stats"]["original_char_count"]
        total_clean_chars += cleaned["processing_stats"]["cleaned_char_count"]

        if cleaned["status"] == "failed":
            failed_count += 1
        elif not cleaned["processing_stats"]["has_content"]:
            empty_count += 1
            successful_count += 1
        else:
            successful_count += 1

    return {
        "total_reports": len(processed_reports),
        "successful_reports": successful_count,
        "failed_reports": failed_count,
        "empty_reports": empty_count,
        "total_pages_processed": total_pages,
        "processing_summary": {
            "total_original_characters": total_orig_chars,
            "total_cleaned_characters": total_clean_chars
        },
        "reports": processed_reports
    }


def main(input_file: Path | str | None = None, output_file: Path | str | None = None):
    in_file = Path(input_file) if input_file else INPUT_FILE
    out_file = Path(output_file) if output_file else OUTPUT_FILE
    out_dir = out_file.parent

    print("Starting CTI text preprocessing pipeline...")

    if not in_file.exists():
        print(f"Error: Input file not found at {in_file}")
        return

    with in_file.open("r", encoding="utf-8") as f:
        input_data = json.load(f)

    result = preprocess_reports(input_data)

    out_dir.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print()
    print("CTI text preprocessing completed.")
    print(f"Total Reports: {result['total_reports']}")
    print(f"Successful Reports: {result['successful_reports']}")
    print(f"Failed Reports: {result['failed_reports']}")
    print(f"Empty Reports: {result['empty_reports']}")
    print(f"Total Pages Processed: {result['total_pages_processed']}")
    print(f"Original Characters: {result['processing_summary']['total_original_characters']}")
    print(f"Cleaned Characters: {result['processing_summary']['total_cleaned_characters']}")
    print(f"Output File: {out_file}")
    return result


if __name__ == "__main__":
    main()
