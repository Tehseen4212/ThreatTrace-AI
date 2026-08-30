import os
import sys
import json
from pathlib import Path
from flask import Flask, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename

# Project directories
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.cti.run_pipeline import (
    run_pipeline,
    RAW_CTI_DIR,
    MAPPED_REPORTS_FILE
)

FRONTEND_DIR = PROJECT_ROOT / "frontend"

app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")


@app.route("/")
def index():
    """Serve frontend index.html."""
    return send_from_directory(str(FRONTEND_DIR), "index.html")


@app.route("/<path:filename>")
def static_files(filename):
    """Serve frontend static assets (style.css, app.js, etc.)."""
    return send_from_directory(str(FRONTEND_DIR), filename)


@app.route("/api/status", methods=["GET"])
def api_status():
    """Healthcheck and system status endpoint."""
    return jsonify({
        "status": "ready",
        "system": "ThreatTrace AI CTI Platform",
        "version": "1.0.0"
    }), 200


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """
    Accept an uploaded CTI report PDF, execute the 4-stage pipeline,
    and return normalized metadata and mapped MITRE ATT&CK techniques.
    """
    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "message": "No file part provided in request."
        }), 400

    uploaded_file = request.files["file"]

    if not uploaded_file or uploaded_file.filename == "":
        return jsonify({
            "status": "error",
            "message": "No file selected for analysis."
        }), 400

    raw_filename = uploaded_file.filename
    clean_filename = secure_filename(Path(raw_filename).name)

    if not clean_filename or not clean_filename.lower().endswith(".pdf"):
        return jsonify({
            "status": "error",
            "message": "Invalid file format. Only PDF (.pdf) documents are accepted."
        }), 400

    RAW_CTI_DIR.mkdir(parents=True, exist_ok=True)
    target_pdf_path = RAW_CTI_DIR / clean_filename

    try:
        # Clean prior stale PDFs from raw directory to ensure deterministic single-report analysis
        for existing_pdf in RAW_CTI_DIR.glob("*.pdf"):
            try:
                existing_pdf.unlink()
            except Exception:
                pass

        # Save uploaded file
        uploaded_file.save(str(target_pdf_path))

        # Execute existing 4-stage CTI pipeline
        summary = run_pipeline()

        # Load generated mapped reports
        if not MAPPED_REPORTS_FILE.exists():
            return jsonify({
                "status": "error",
                "message": "Pipeline completed but mapped_reports.json was not found."
            }), 500

        with MAPPED_REPORTS_FILE.open("r", encoding="utf-8") as f:
            mapped_data = json.load(f)

        reports_list = mapped_data if isinstance(mapped_data, list) else mapped_data.get("reports", [])

        # Match the target report corresponding to the uploaded PDF
        target_record = None
        for report in reports_list:
            source_url = report.get("source_url", "")
            source_name = report.get("source_name", "")
            report_title = report.get("report_title", "")
            notes = report.get("notes", "") or ""

            if (
                clean_filename.lower() in source_url.lower()
                or clean_filename.lower() in source_name.lower()
                or clean_filename.lower() in report_title.lower()
                or clean_filename.lower() in notes.lower()
            ):
                target_record = report
                break

        # Fallback to first non-empty report if single report processed
        if not target_record:
            for r in reports_list:
                if r.get("report_text"):
                    target_record = r
                    break

        if not target_record:
            return jsonify({
                "status": "error",
                "message": "Could not locate the processed report record in the pipeline output."
            }), 500

        return jsonify({
            "status": "success",
            "filename": clean_filename,
            "summary": summary,
            "report": target_record
        }), 200

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


def main():
    port = int(os.environ.get("PORT", 8501))
    print(f"Starting ThreatTrace AI Backend API Server on http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)


if __name__ == "__main__":
    main()
