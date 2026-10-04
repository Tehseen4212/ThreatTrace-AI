import os
import sys
import json
import time
import uuid
import shutil
import threading
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, request, jsonify, send_from_directory, Response
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge

# Project directories
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.cti.run_pipeline import (
    run_pipeline,
    RAW_CTI_DIR,
    MAPPED_REPORTS_FILE
)
from scripts.export import (
    export_report_to_stix21,
    validate_stix_bundle,
    export_report_to_navigator_layer,
    validate_navigator_layer,
    generate_sigma_rules_for_report,
    validate_sigma_yaml
)
from scripts.knowledge_graph import get_graph_store
from scripts.attribution import compute_attribution, get_technique_rarity_weights, get_fingerprint_engine
from scripts.correlation import (
    get_correlation_engine,
    correlate_reports_for_job,
    DEFAULT_CORRELATION_THRESHOLD
)
from scripts.calibration import (
    get_calibrator,
    calibrate_confidence,
    EpistemicTier
)
from scripts.path_prediction import (
    get_path_reconstructor,
    get_markov_predictor
)
from scripts.risk import (
    get_risk_engine,
    get_vuln_connector,
    get_taxii_client,
    CRITICALITY_LEVELS
)
from scripts.rag import (
    get_vector_store,
    ThreatTraceAssistant
)
from scripts.novelty import (
    get_novelty_engine,
    FindingClassification,
    AnalystInvestigationStatus,
    NoveltyFinding
)

JOBS_DIR = PROJECT_ROOT / "data" / "raw" / "cti" / "jobs"
FRONTEND_V2_DIST = PROJECT_ROOT / "frontend-v2" / "dist"
FRONTEND_LEGACY = PROJECT_ROOT / "frontend"

MAX_UPLOAD_SIZE = 25 * 1024 * 1024  # 25 MB
DEFAULT_JOB_TTL_SECONDS = int(os.environ.get("JOB_TTL_SECONDS", 24 * 3600))  # 24 hours

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE

# Thread-safe in-memory job registry (backed by disk job.json files)
_job_lock = threading.Lock()
_active_jobs = {}


def get_frontend_dir() -> Path:
    """Return build output directory if present, otherwise legacy frontend."""
    if FRONTEND_V2_DIST.exists() and (FRONTEND_V2_DIST / "index.html").exists():
        return FRONTEND_V2_DIST
    return FRONTEND_LEGACY


@app.after_request
def add_cors_headers(response):
    """Enable CORS for modern frontend tooling & local development."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS, DELETE"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response


@app.errorhandler(413)
@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(error):
    """Return clean JSON error on payload exceeding maximum upload size."""
    return jsonify({
        "status": "error",
        "message": "File size exceeds maximum allowed limit (25 MB)."
    }), 413


def cleanup_old_jobs(ttl_seconds: int = DEFAULT_JOB_TTL_SECONDS) -> int:
    """
    Remove job directories older than the specified TTL.
    Does not delete active or unexpired job workspaces.
    """
    if not JOBS_DIR.exists():
        return 0

    deleted_count = 0
    now = time.time()

    for job_path in JOBS_DIR.iterdir():
        if not job_path.is_dir():
            continue
        try:
            folder_mtime = job_path.stat().st_mtime
            if now - folder_mtime > ttl_seconds:
                shutil.rmtree(job_path, ignore_errors=True)
                with _job_lock:
                    _active_jobs.pop(job_path.name, None)
                deleted_count += 1
        except Exception:
            pass

    return deleted_count


def save_job_state(job_id: str, job_dir: Path, data: dict):
    """Atomically record job state to disk and memory."""
    data["updated_at"] = datetime.now(timezone.utc).isoformat()
    with _job_lock:
        _active_jobs[job_id] = data
    try:
        job_meta_file = job_dir / "job.json"
        with job_meta_file.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def load_job_state(job_id: str) -> dict | None:
    """Load job state from in-memory cache or disk job.json."""
    with _job_lock:
        if job_id in _active_jobs:
            return dict(_active_jobs[job_id])

    job_dir = JOBS_DIR / job_id
    job_meta_file = job_dir / "job.json"
    if job_meta_file.exists():
        try:
            with job_meta_file.open("r", encoding="utf-8") as f:
                data = json.load(f)
            with _job_lock:
                _active_jobs[job_id] = data
            return data
        except Exception:
            return None
    return None


def execute_pipeline_for_job(job_id: str, job_dir: Path, clean_filename: str):
    """Execute pipeline stages with real-time status reporting."""
    job_data = load_job_state(job_id) or {
        "job_id": job_id,
        "filename": clean_filename,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "processing",
        "stage": "ingestion",
        "stages": {
            "ingestion": "pending",
            "preprocessing": "pending",
            "normalization": "pending",
            "mapping": "pending"
        },
        "result_location": str(job_dir / "mapped_reports.json"),
        "report": None,
        "summary": None,
        "error": None
    }

    def stage_callback(stage_name: str, status: str):
        job_data["stages"][stage_name] = status
        if status == "running":
            job_data["stage"] = stage_name
        save_job_state(job_id, job_dir, job_data)

    try:
        summary = run_pipeline(job_dir=job_dir, stage_callback=stage_callback)
        mapped_file = job_dir / "mapped_reports.json"

        if not mapped_file.exists():
            raise FileNotFoundError("Pipeline completed but mapped_reports.json was not found.")

        with mapped_file.open("r", encoding="utf-8") as f:
            mapped_data = json.load(f)

        reports_list = mapped_data if isinstance(mapped_data, list) else mapped_data.get("reports", [])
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

        if not target_record:
            for r in reports_list:
                if r.get("report_text"):
                    target_record = r
                    break

        if not target_record and reports_list:
            target_record = reports_list[0]

        if not target_record:
            raise ValueError("Could not locate the processed report record in the pipeline output.")

        # Apply Platt-scaling confidence calibration & epistemic tier classification
        try:
            calibrated_techs = get_calibrator().calibrate_technique_list(target_record.get("attack_techniques", []))
            target_record["attack_techniques"] = calibrated_techs
        except Exception as cle:
            print(f"[Server] Calibration notice for job {job_id}: {cle}")

        # Compute probabilistic threat actor attribution fingerprinting
        try:
            attrib_analysis = compute_attribution(target_record.get("attack_techniques", []))
            target_record["attribution"] = attrib_analysis
        except Exception as ae:
            print(f"[Server] Attribution computation notice for job {job_id}: {ae}")

        # Compute multi-report cross-correlation & hidden campaign link discovery
        try:
            corr_analysis = get_correlation_engine().find_correlated_reports(target_record)
            target_record["correlation"] = corr_analysis
        except Exception as ce:
            print(f"[Server] Correlation computation notice for job {job_id}: {ce}")

        # Reconstruct attack path with epistemic edge labeling
        try:
            attack_path = get_path_reconstructor().reconstruct_path(
                target_record.get("attack_techniques", []),
                target_record.get("report_text", "")
            )
            target_record["attack_path"] = attack_path
        except Exception as pe:
            print(f"[Server] Path reconstruction notice for job {job_id}: {pe}")
            target_record["attack_path"] = {"nodes": [], "edges": [], "total_steps": 0}

        # Predict next attack techniques using production Markov baseline
        try:
            observed_tids = [t["technique_id"] for t in target_record.get("attack_techniques", []) if t.get("technique_id")]
            predictions = get_markov_predictor().predict_next(observed_tids, top_k=4)
            target_record["predicted_next_steps"] = predictions
        except Exception as pre:
            print(f"[Server] Prediction notice for job {job_id}: {pre}")
            target_record["predicted_next_steps"] = []

        # Compute objective vulnerability risk assessment (CISA KEV + EPSS)
        try:
            risk_analysis = get_risk_engine().assess_report_risk(target_record)
            target_record["risk_assessment"] = risk_analysis
        except Exception as re_err:
            print(f"[Server] Risk computation notice for job {job_id}: {re_err}")
            target_record["risk_assessment"] = {"composite_risk_score": 0.0, "risk_level": "NOMINAL"}

        # Detect unmapped / novel attacker tradecraft (Phase 13)
        try:
            novel_findings = get_novelty_engine().detect_novel_behaviours(
                report_text=target_record.get("report_text", ""),
                mapped_techniques=target_record.get("attack_techniques", []),
                source_report=target_record.get("report_title") or target_record.get("source_name") or clean_filename,
                report_id=target_record.get("report_id") or job_id
            )
            target_record["novel_behaviours"] = novel_findings
        except Exception as ne_err:
            print(f"[Server] Novelty detection notice for job {job_id}: {ne_err}")
            target_record["novel_behaviours"] = []

        job_data["status"] = "completed"
        job_data["stage"] = "completed"
        job_data["report"] = target_record
        job_data["summary"] = summary
        job_data["attribution"] = target_record.get("attribution")
        job_data["correlation"] = target_record.get("correlation")
        job_data["attack_path"] = target_record.get("attack_path")
        job_data["predicted_next_steps"] = target_record.get("predicted_next_steps")
        job_data["risk_assessment"] = target_record.get("risk_assessment")
        job_data["novel_behaviours"] = target_record.get("novel_behaviours")
        job_data["error"] = None
        save_job_state(job_id, job_dir, job_data)

        # Ingest completed report into in-memory Knowledge Graph
        try:
            get_graph_store().ingest_cti_report(target_record, job_id=job_id)
        except Exception as ge:
            print(f"[Server] Knowledge graph ingestion notice for job {job_id}: {ge}")

        return summary, target_record

    except Exception as e:
        job_data["status"] = "failed"
        job_data["stage"] = "failed"
        job_data["error"] = str(e)
        save_job_state(job_id, job_dir, job_data)
        raise


@app.route("/")
def index():
    """Serve frontend index.html."""
    frontend_dir = get_frontend_dir()
    return send_from_directory(str(frontend_dir), "index.html")


@app.route("/<path:filename>")
def static_files(filename):
    """Serve frontend static assets."""
    frontend_dir = get_frontend_dir()
    file_path = frontend_dir / filename
    if file_path.exists() and not file_path.is_dir():
        return send_from_directory(str(frontend_dir), filename)
    # Fallback to legacy frontend if file exists there
    if (FRONTEND_LEGACY / filename).exists():
        return send_from_directory(str(FRONTEND_LEGACY), filename)
    # SPA fallback to index.html
    return send_from_directory(str(frontend_dir), "index.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    """Healthcheck and system status endpoint."""
    return jsonify({
        "status": "ready",
        "system": "ThreatTrace AI CTI Platform",
        "version": "1.0.0"
    }), 200


@app.route("/api/status/<job_id>", methods=["GET"])
def api_job_status(job_id: str):
    """
    Query the real-time execution status and stage of a specific analysis job.
    """
    # Trigger non-blocking periodic cleanup of expired jobs
    cleanup_old_jobs()

    # Sanitize job_id
    safe_job_id = secure_filename(job_id)
    job_data = load_job_state(safe_job_id)

    if not job_data:
        return jsonify({
            "status": "error",
            "message": f"Job '{job_id}' not found."
        }), 404

    return jsonify(job_data), 200


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """
    Accept an uploaded CTI report PDF, isolate in a per-request UUID workspace,
    execute the 4-stage pipeline, and return metadata and MITRE techniques.
    """
    cleanup_old_jobs()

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

    # 1. Filename & Path Traversal Validation
    if not clean_filename or ".." in raw_filename:
        return jsonify({
            "status": "error",
            "message": "Invalid filename or path traversal detected."
        }), 400

    # 2. Extension Validation
    if not clean_filename.lower().endswith(".pdf"):
        return jsonify({
            "status": "error",
            "message": "Invalid file format. Only PDF (.pdf) documents are accepted."
        }), 400

    # 3. Read file stream & validate size and PDF magic bytes
    file_bytes = uploaded_file.read()

    if len(file_bytes) > MAX_UPLOAD_SIZE:
        return jsonify({
            "status": "error",
            "message": "File size exceeds maximum allowed limit (25 MB)."
        }), 413

    if len(file_bytes) < 4 or not file_bytes.startswith(b"%PDF"):
        return jsonify({
            "status": "error",
            "message": "Invalid PDF document: missing '%PDF' header magic bytes."
        }), 400

    # 4. Create isolated UUID workspace
    job_id = str(uuid.uuid4())
    job_dir = JOBS_DIR / job_id
    raw_dir = job_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    target_pdf_path = raw_dir / clean_filename
    with target_pdf_path.open("wb") as f:
        f.write(file_bytes)

    # Initialize job state
    initial_job_state = {
        "job_id": job_id,
        "filename": clean_filename,
        "file_size": len(file_bytes),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "processing",
        "stage": "ingestion",
        "stages": {
            "ingestion": "pending",
            "preprocessing": "pending",
            "normalization": "pending",
            "mapping": "pending"
        },
        "result_location": str(job_dir / "mapped_reports.json"),
        "report": None,
        "summary": None,
        "error": None
    }
    save_job_state(job_id, job_dir, initial_job_state)

    # Check for asynchronous execution request
    is_async = request.args.get("async", "").lower() in ("true", "1", "yes") or \
               request.form.get("async", "").lower() in ("true", "1", "yes")

    if is_async:
        thread = threading.Thread(
            target=execute_pipeline_for_job,
            args=(job_id, job_dir, clean_filename),
            daemon=True
        )
        thread.start()

        return jsonify({
            "status": "processing",
            "job_id": job_id,
            "filename": clean_filename,
            "stage": "ingestion",
            "stages": initial_job_state["stages"]
        }), 202

    # Synchronous processing (default for deterministic pipeline execution)
    try:
        summary, target_record = execute_pipeline_for_job(job_id, job_dir, clean_filename)
        return jsonify({
            "status": "success",
            "job_id": job_id,
            "filename": clean_filename,
            "summary": summary,
            "report": target_record
        }), 200
    except Exception as error:
        return jsonify({
            "status": "error",
            "job_id": job_id,
            "message": str(error)
        }), 500


def _resolve_report_for_export(job_id: str | None) -> tuple[dict | None, str | None]:
    """Helper to retrieve report record from job_id or POST body."""
    if job_id:
        safe_job_id = secure_filename(job_id)
        job_data = load_job_state(safe_job_id)
        if not job_data:
            return None, f"Job '{job_id}' not found."
        if job_data.get("status") != "completed" or not job_data.get("report"):
            return None, f"Job '{job_id}' is not completed or contains no report data."
        return job_data.get("report"), None

    # Fallback to direct payload if JSON body provided
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        report = payload.get("report") or payload
        if isinstance(report, dict) and (report.get("attack_techniques") or report.get("report_title")):
            return report, None

    return None, "No valid job_id or report payload provided."


@app.route("/api/export/stix/<job_id>", methods=["GET", "POST"])
@app.route("/api/export/stix", methods=["POST"])
def api_export_stix(job_id: str | None = None):
    """
    Export completed analysis job as a valid STIX 2.1 JSON Bundle.
    Supports ?download=true for direct attachment downloads.
    """
    report_data, err_msg = _resolve_report_for_export(job_id)
    if err_msg:
        return jsonify({"status": "error", "message": err_msg}), 404 if "not found" in err_msg else 400

    try:
        bundle = export_report_to_stix21(report_data, job_id=job_id)
        validate_stix_bundle(bundle)

        should_download = request.args.get("download", "").lower() in ("true", "1", "yes")
        if should_download:
            file_id = job_id[:8] if job_id else "export"
            return Response(
                json.dumps(bundle, indent=2, ensure_ascii=False),
                mimetype="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="threattrace_stix21_{file_id}.json"'
                }
            )

        return jsonify({
            "status": "success",
            "format": "stix-2.1",
            "job_id": job_id,
            "bundle": bundle
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"STIX 2.1 export failed: {str(e)}"
        }), 500


@app.route("/api/export/navigator/<job_id>", methods=["GET", "POST"])
@app.route("/api/export/navigator", methods=["POST"])
def api_export_navigator(job_id: str | None = None):
    """
    Export completed analysis job as a MITRE ATT&CK Navigator Layer v4.5 JSON.
    Can be loaded directly into https://mitre-attack.github.io/attack-navigator/.
    """
    report_data, err_msg = _resolve_report_for_export(job_id)
    if err_msg:
        return jsonify({"status": "error", "message": err_msg}), 404 if "not found" in err_msg else 400

    try:
        layer = export_report_to_navigator_layer(report_data)
        validate_navigator_layer(layer)

        should_download = request.args.get("download", "").lower() in ("true", "1", "yes")
        if should_download:
            file_id = job_id[:8] if job_id else "export"
            return Response(
                json.dumps(layer, indent=2, ensure_ascii=False),
                mimetype="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="threattrace_navigator_{file_id}.json"'
                }
            )

        return jsonify({
            "status": "success",
            "format": "attack-navigator-v4.5",
            "job_id": job_id,
            "layer": layer
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"ATT&CK Navigator export failed: {str(e)}"
        }), 500


@app.route("/api/export/sigma/<job_id>", methods=["GET", "POST"])
@app.route("/api/export/sigma", methods=["POST"])
def api_export_sigma(job_id: str | None = None):
    """
    Generate Sigma detection rule templates (YAML) for all mapped techniques in the analysis job.
    Supports ?download=true or ?format=yaml for raw YAML download.
    """
    report_data, err_msg = _resolve_report_for_export(job_id)
    if err_msg:
        return jsonify({"status": "error", "message": err_msg}), 404 if "not found" in err_msg else 400

    try:
        sigma_result = generate_sigma_rules_for_report(report_data)
        validate_sigma_yaml(sigma_result["combined_yaml"])

        should_download = request.args.get("download", "").lower() in ("true", "1", "yes")
        format_req = request.args.get("format", "").lower()

        if should_download or format_req == "yaml":
            file_id = job_id[:8] if job_id else "export"
            return Response(
                sigma_result["combined_yaml"],
                mimetype="application/x-yaml",
                headers={
                    "Content-Disposition": f'attachment; filename="threattrace_sigma_rules_{file_id}.yml"'
                }
            )

        return jsonify({
            "status": "success",
            "format": "sigma-yaml",
            "job_id": job_id,
            "count": sigma_result["count"],
            "rules": sigma_result["rules"],
            "combined_yaml": sigma_result["combined_yaml"]
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Sigma rule export failed: {str(e)}"
        }), 500


# =============================================================================
# KNOWLEDGE GRAPH API ENDPOINTS
# =============================================================================

@app.route("/api/graph/stats", methods=["GET"])
def api_graph_stats():
    """Return summary statistics of the in-memory Threat Intelligence Knowledge Graph."""
    try:
        stats = get_graph_store().get_graph_stats()
        return jsonify({"status": "success", **stats}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/graph/query", methods=["GET", "POST"])
def api_graph_query():
    """
    Execute named knowledge graph queries without exposing raw Cypher syntax.
    
    Supported query types:
      - actor_techniques: params { actor: string }
      - technique_reports: params { technique: string }
      - report_neighborhood: params { report_id: string, depth: int }
      - stats / overview: returns summary statistics
    """
    kg = get_graph_store()
    
    # Extract query type and parameters from GET query string or POST json body
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        q_type = payload.get("type", "").lower()
        params = payload
    else:
        q_type = request.args.get("type", "overview").lower()
        params = request.args.to_dict()

    try:
        if q_type in ("stats", "overview"):
            stats = kg.get_graph_stats()
            return jsonify({"status": "success", "type": "overview", **stats}), 200

        elif q_type == "actor_techniques":
            actor = params.get("actor") or params.get("actor_id") or params.get("name")
            if not actor:
                return jsonify({"status": "error", "message": "Missing required parameter 'actor'."}), 400
            result = kg.query_actor_techniques(actor)
            return jsonify(result), 200

        elif q_type == "technique_reports":
            technique = params.get("technique") or params.get("technique_id")
            if not technique:
                return jsonify({"status": "error", "message": "Missing required parameter 'technique'."}), 400
            result = kg.query_technique_reports(technique)
            return jsonify(result), 200

        elif q_type in ("report_neighborhood", "report"):
            report_id = params.get("report_id") or params.get("job_id")
            if not report_id:
                return jsonify({"status": "error", "message": "Missing required parameter 'report_id'."}), 400
            depth = int(params.get("depth", 2))
            result = kg.query_report_neighborhood(report_id, depth=depth)
            return jsonify(result), 200

        else:
            return jsonify({
                "status": "error",
                "message": f"Unsupported query type '{q_type}'. Valid types: 'actor_techniques', 'technique_reports', 'report_neighborhood', 'overview'."
            }), 400

    except Exception as e:
        return jsonify({"status": "error", "message": f"Graph query error: {str(e)}"}), 500


@app.route("/api/graph/report/<job_id>", methods=["GET"])
def api_graph_report(job_id: str):
    """Convenience endpoint to query the complete graph neighborhood for a given job."""
    safe_job_id = secure_filename(job_id)
    job_data = load_job_state(safe_job_id)

    # If job is completed, make sure it's ingested in graph
    if job_data and job_data.get("report"):
        try:
            get_graph_store().ingest_cti_report(job_data["report"], job_id=safe_job_id)
        except Exception:
            pass

    depth = int(request.args.get("depth", 2))
    result = get_graph_store().query_report_neighborhood(safe_job_id, depth=depth)
    return jsonify(result), 200


# =============================================================================
# THREAT ACTOR ATTRIBUTION API ENDPOINTS
# =============================================================================

@app.route("/api/attribution/match", methods=["POST"])
def api_attribution_match():
    """
    Compute probabilistic threat actor attribution for an arbitrary list of techniques or report object.
    Payload format: { "techniques": [{ "technique_id": "T1059.001", "confidence": 0.9 }], "top_k": 3, "threshold": 0.18 }
    """
    if not request.is_json:
        return jsonify({"status": "error", "message": "Expected JSON payload."}), 400

    payload = request.get_json(silent=True) or {}
    techniques = payload.get("techniques")

    # If full report object passed
    if not techniques and "report" in payload:
        techniques = payload["report"].get("attack_techniques", [])
    elif not techniques and "attack_techniques" in payload:
        techniques = payload["attack_techniques"]

    if not isinstance(techniques, list):
        return jsonify({"status": "error", "message": "'techniques' must be a list."}), 400

    top_k = int(payload.get("top_k", 3))
    threshold = float(payload.get("threshold", 0.18))

    try:
        result = compute_attribution(techniques, top_k=top_k, threshold=threshold)
        return jsonify({"status": "success", "attribution": result}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": f"Attribution error: {str(e)}"}), 500


@app.route("/api/attribution/report/<job_id>", methods=["GET"])
def api_attribution_report(job_id: str):
    """Retrieve or compute attribution analysis for a completed job."""
    safe_job_id = secure_filename(job_id)
    job_data = load_job_state(safe_job_id)

    if not job_data:
        return jsonify({"status": "error", "message": f"Job '{job_id}' not found."}), 404

    report = job_data.get("report") or {}
    attribution = report.get("attribution") or job_data.get("attribution")

    if not attribution:
        techniques = report.get("attack_techniques", [])
        threshold = float(request.args.get("threshold", 0.18))
        top_k = int(request.args.get("top_k", 3))
        attribution = compute_attribution(techniques, top_k=top_k, threshold=threshold)

    return jsonify({"status": "success", "job_id": safe_job_id, "attribution": attribution}), 200


@app.route("/api/attribution/rarity", methods=["GET"])
def api_attribution_rarity():
    """Return the global technique rarity (IDF) weights table."""
    try:
        engine = get_fingerprint_engine()
        return jsonify({
            "status": "success",
            "total_actors": engine.total_actors,
            "weights": engine.technique_rarity_weights,
            "names": engine.technique_names
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# =============================================================================
# CROSS-REPORT CORRELATION & HIDDEN CAMPAIGN LINK API ENDPOINTS
# =============================================================================

@app.route("/api/correlate/<job_id>", methods=["GET"])
def api_correlate_job(job_id: str):
    """
    Given a processed report job_id, find and rank correlated reports across the system corpus.
    Supports query params: ?top_k=5&threshold=0.22
    """
    safe_job_id = secure_filename(job_id)
    job_data = load_job_state(safe_job_id)

    top_k = int(request.args.get("top_k", 5))
    threshold = float(request.args.get("threshold", DEFAULT_CORRELATION_THRESHOLD))

    if not job_data:
        # Check if job_id matches a benchmark corpus ID
        try:
            result = correlate_reports_for_job(job_id, top_k=top_k, threshold=threshold)
            return jsonify({"status": "success", "job_id": job_id, "correlation": result}), 200
        except Exception:
            return jsonify({"status": "error", "message": f"Job '{job_id}' not found."}), 404

    report = job_data.get("report") or {}
    try:
        engine = get_correlation_engine()
        result = engine.find_correlated_reports(report, top_k=top_k, min_threshold=threshold)
        return jsonify({"status": "success", "job_id": safe_job_id, "correlation": result}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": f"Correlation analysis failed: {str(e)}"}), 500


@app.route("/api/correlate/match", methods=["POST"])
def api_correlate_match():
    """
    Correlate an arbitrary report JSON against the system corpus.
    Payload: { "report": {...}, "top_k": 5, "threshold": 0.22 }
    """
    if not request.is_json:
        return jsonify({"status": "error", "message": "Expected JSON payload."}), 400

    payload = request.get_json(silent=True) or {}
    report = payload.get("report") or payload

    if not isinstance(report, dict):
        return jsonify({"status": "error", "message": "'report' must be a valid JSON object."}), 400

    top_k = int(payload.get("top_k", 5))
    threshold = float(payload.get("threshold", DEFAULT_CORRELATION_THRESHOLD))

    try:
        engine = get_correlation_engine()
        result = engine.find_correlated_reports(report, top_k=top_k, min_threshold=threshold)
        return jsonify({"status": "success", "correlation": result}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": f"Correlation match error: {str(e)}"}), 500


@app.route("/api/correlate/compare_pair", methods=["POST"])
def api_correlate_compare_pair():
    """
    Directly compute the pairwise correlation between two specific report objects.
    Payload: { "report_a": {...}, "report_b": {...} }
    """
    if not request.is_json:
        return jsonify({"status": "error", "message": "Expected JSON payload."}), 400

    payload = request.get_json(silent=True) or {}
    report_a = payload.get("report_a")
    report_b = payload.get("report_b")

    if not isinstance(report_a, dict) or not isinstance(report_b, dict):
        return jsonify({"status": "error", "message": "Both 'report_a' and 'report_b' objects are required."}), 400

    try:
        engine = get_correlation_engine()
        pair_analysis = engine.compare_report_pair(report_a, report_b)
        return jsonify({"status": "success", "pair_correlation": pair_analysis}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": f"Pairwise correlation error: {str(e)}"}), 500


@app.route("/api/correlate/corpus", methods=["GET"])
def api_correlate_corpus():
    """Return all cataloged reports in the system available for cross-correlation."""
    try:
        engine = get_correlation_engine()
        corpus = engine.load_system_corpus()
        summaries = [
            {
                "report_id": r.get("report_id"),
                "report_title": r.get("report_title") or r.get("source_name") or "Report",
                "source_organization": r.get("source_organization") or r.get("source_name") or "CTI Source",
                "publication_date": r.get("publication_date"),
                "techniques_count": len(r.get("attack_techniques", [])),
                "threat_actors": [a.get("name") if isinstance(a, dict) else a for a in r.get("threat_actors", [])],
                "malware_count": len(r.get("malware_software", [])),
                "cves": list(engine.extract_cves(r))
            }
            for r in corpus
        ]
        return jsonify({
            "status": "success",
            "total_reports": len(corpus),
            "reports": summaries
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# =============================================================================
# CONFIDENCE CALIBRATION & MODEL RELIABILITY API ENDPOINTS
# =============================================================================

@app.route("/api/calibration/metrics", methods=["GET"])
def api_calibration_metrics():
    """
    Return comprehensive empirical confidence calibration metrics,
    including pre/post Platt-scaling calibration curves, ECE, Brier score, and bin data.
    """
    calib_json = PROJECT_ROOT / "data" / "eval" / "calibration_results.json"
    data = None
    if calib_json.exists():
        try:
            with open(calib_json, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = None

    if data is None:
        try:
            from scripts.eval.evaluate_calibration import evaluate_mapping_confidence_calibration
            data = evaluate_mapping_confidence_calibration()
        except Exception as e:
            return jsonify({"status": "error", "success": False, "message": f"Calibration evaluation failed: {e}"}), 500

    resp = {
        "status": "success",
        "success": True,
        "calibration": data,
        "evaluation_summary": data.get("evaluation_summary", {}),
        "platt_scaling": data.get("platt_scaling_parameters", {}),
        "attribution_reliability": data.get("attribution_reliability", {}),
        "pre_calibration": data.get("pre_calibration", {}),
        "post_calibration": data.get("post_calibration", {})
    }
    return jsonify(resp), 200


@app.route("/api/calibration/curve", methods=["GET"])
def api_calibration_curve():
    """
    Return chart-formatted calibration curve series comparing predicted confidence vs actual precision.
    """
    calib_json = PROJECT_ROOT / "data" / "eval" / "calibration_results.json"
    if not calib_json.exists():
        from scripts.eval.evaluate_calibration import evaluate_mapping_confidence_calibration
        evaluate_mapping_confidence_calibration()

    try:
        with open(calib_json, "r", encoding="utf-8") as f:
            data = json.load(f)

        pre_bins = data.get("pre_calibration", {}).get("bins", [])
        post_bins = data.get("post_calibration", {}).get("bins", [])

        curve_points = []
        for pre_b, post_b in zip(pre_bins, post_bins):
            curve_points.append({
                "bin": pre_b.get("range_label"),
                "bin_range": pre_b.get("range_label"),
                "ideal": round(pre_b.get("mean_predicted_confidence", 0) * 100, 1),
                "raw_predicted": round(pre_b.get("mean_predicted_confidence", 0) * 100, 1),
                "mean_predicted_conf": pre_b.get("mean_predicted_confidence", 0),
                "actual_empirical_precision": round(pre_b.get("empirical_precision", 0) * 100, 1),
                "empirical_precision": pre_b.get("empirical_precision", 0),
                "calibrated_confidence": round(post_b.get("mean_predicted_confidence", 0) * 100, 1),
                "count": pre_b.get("count", 0),
                "sample_pct": pre_b.get("sample_percentage", 0)
            })

        return jsonify({
            "status": "success",
            "success": True,
            "curve": curve_points,
            "ece_pre": data.get("pre_calibration", {}).get("ece_percentage"),
            "ece_post": data.get("post_calibration", {}).get("ece_percentage"),
            "brier_pre": data.get("pre_calibration", {}).get("brier_score"),
            "brier_post": data.get("post_calibration", {}).get("brier_score"),
            "formula": data.get("platt_scaling_parameters", {}).get("formula")
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "success": False, "message": str(e)}), 500


@app.route("/api/calibration/calibrate", methods=["POST"])
def api_calibrate_score():
    """
    Calibrate an arbitrary confidence score or list of mapped technique objects.
    Payload: { "confidence": 0.95 } or { "raw_confidence": 0.95 } or { "techniques": [...] }
    """
    if not request.is_json:
        return jsonify({"status": "error", "success": False, "message": "Expected JSON payload."}), 400

    payload = request.get_json(silent=True) or {}
    calibrator = get_calibrator()

    target_conf = payload.get("confidence")
    if target_conf is None:
        target_conf = payload.get("raw_confidence")

    if target_conf is not None:
        raw = float(target_conf)
        calibrated = calibrator.calibrate(raw)
        meta = calibrator.determine_epistemic_tier(
            match_source=payload.get("match_source"),
            confidence=calibrated
        )
        return jsonify({
            "status": "success",
            "success": True,
            "raw_confidence": raw,
            "calibrated_confidence": calibrated,
            "epistemic_tier": meta["tier"],
            "epistemic_meta": meta
        }), 200

    if "techniques" in payload and isinstance(payload["techniques"], list):
        calibrated_list = calibrator.calibrate_technique_list(payload["techniques"])
        return jsonify({
            "status": "success",
            "success": True,
            "count": len(calibrated_list),
            "techniques": calibrated_list
        }), 200

    return jsonify({"status": "error", "success": False, "message": "Provide 'confidence' (float) or 'techniques' (list)."}), 400


# =============================================================================
# ATTACK PATH RECONSTRUCTION & NEXT-STEP PREDICTION API ENDPOINTS
# =============================================================================

@app.route("/api/path/reconstruct/<job_id>", methods=["GET", "POST"])
@app.route("/api/path/reconstruct", methods=["POST"])
def api_reconstruct_attack_path(job_id: Optional[str] = None):
    """
    Reconstruct ordered attack path DAG from report techniques with epistemic edge labeling.
    """
    report_data, err_msg = _resolve_report_for_export(job_id)
    if err_msg:
        # Fallback to JSON payload if passed directly
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            techs = payload.get("techniques") or payload.get("attack_techniques") or []
            text = payload.get("text") or payload.get("report_text") or ""
            path_result = get_path_reconstructor().reconstruct_path(techs, text)
            return jsonify({"status": "success", "success": True, "path": path_result}), 200
        return jsonify({"status": "error", "success": False, "message": err_msg}), 404 if "not found" in err_msg else 400

    report = report_data.get("report", {}) if isinstance(report_data, dict) else {}
    techs = report.get("attack_techniques") or []
    text = report.get("report_text") or ""
    path_result = get_path_reconstructor().reconstruct_path(techs, text)
    return jsonify({
        "status": "success",
        "success": True,
        "job_id": job_id,
        "path": path_result
    }), 200


@app.route("/api/path/predict/<job_id>", methods=["GET", "POST"])
@app.route("/api/path/predict", methods=["POST"])
def api_predict_next_techniques(job_id: Optional[str] = None):
    """
    Predict top-k next attack techniques using the production Markov baseline model.
    """
    top_k = int(request.args.get("top_k", 4))
    report_data, err_msg = _resolve_report_for_export(job_id)
    
    if err_msg:
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            techs = payload.get("techniques") or payload.get("observed_techniques") or []
            if techs and isinstance(techs[0], dict):
                tids = [t.get("technique_id") for t in techs if t.get("technique_id")]
            else:
                tids = [str(t) for t in techs if t]
            preds = get_markov_predictor().predict_next(tids, top_k=top_k)
            return jsonify({"status": "success", "success": True, "predictions": preds}), 200
        return jsonify({"status": "error", "success": False, "message": err_msg}), 404 if "not found" in err_msg else 400

    report = report_data.get("report", {}) if isinstance(report_data, dict) else {}
    techs = report.get("attack_techniques") or []
    tids = [t.get("technique_id") for t in techs if t.get("technique_id")]
    preds = get_markov_predictor().predict_next(tids, top_k=top_k)
    return jsonify({
        "status": "success",
        "success": True,
        "job_id": job_id,
        "count": len(preds),
        "predictions": preds
    }), 200


@app.route("/api/path/benchmark", methods=["GET"])
def api_prediction_benchmark():
    """
    Return benchmark comparison metrics between Markov baseline and Experimental GNN.
    """
    bench_file = PROJECT_ROOT / "data" / "eval" / "path_prediction_benchmark.json"
    if not bench_file.exists():
        from scripts.path_prediction.evaluate_prediction import evaluate_predictors
        data = evaluate_predictors()
        return jsonify({"status": "success", "success": True, "benchmark": data}), 200

    try:
        with open(bench_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return jsonify({"status": "success", "success": True, "benchmark": data}), 200
    except Exception as e:
        return jsonify({"status": "error", "success": False, "message": str(e)}), 500


# =============================================================================
# VULNERABILITY RISK (CISA KEV + EPSS) & TAXII 2.1 API ENDPOINTS
# =============================================================================

@app.route("/api/risk/<job_id>", methods=["GET"])
@app.route("/api/risk/assess", methods=["POST"])
def api_assess_vulnerability_risk(job_id: Optional[str] = None):
    """
    Compute decoupled risk assessment (Likelihood vs Impact vs Confidence).
    Supports ?criticality=CRITICAL|HIGH|MEDIUM|LOW
    """
    criticality = request.args.get("criticality")
    
    if job_id:
        report_data, err_msg = _resolve_report_for_export(job_id)
        if err_msg:
            return jsonify({"status": "error", "success": False, "message": err_msg}), 404
        
        target = report_data.get("report", report_data)
        crit_to_use = criticality or target.get("risk_assessment", {}).get("asset_criticality") or "HIGH"
        risk_result = get_risk_engine().assess_report_risk(target, asset_criticality=crit_to_use)
        return jsonify({
            "status": "success",
            "success": True,
            "job_id": job_id,
            "risk_assessment": risk_result
        }), 200

    if request.is_json:
        payload = request.get_json(silent=True) or {}
        crit_to_use = criticality or payload.get("asset_criticality") or "HIGH"
        risk_result = get_risk_engine().assess_report_risk(payload, asset_criticality=crit_to_use)
        return jsonify({
            "status": "success",
            "success": True,
            "risk_assessment": risk_result
        }), 200

    return jsonify({"status": "error", "success": False, "message": "Provide valid job_id or JSON payload."}), 400


@app.route("/api/risk/cve/<cve_id>", methods=["GET"])
def api_lookup_cve(cve_id: str):
    """Direct lookup of CISA KEV and FIRST EPSS intelligence for a specific CVE."""
    try:
        ctx = get_vuln_connector().get_cve_context(cve_id)
        return jsonify({"status": "success", "success": True, "vulnerability": ctx}), 200
    except Exception as e:
        return jsonify({"status": "error", "success": False, "message": str(e)}), 500


@app.route("/api/risk/cisa-kev", methods=["GET", "POST"])
def api_cisa_kev_status():
    """Return CISA KEV catalog cache status or trigger background refresh."""
    conn = get_vuln_connector()
    if request.method == "POST":
        refreshed = conn.refresh_cisa_kev(force=True)
        return jsonify({
            "status": "success",
            "success": True,
            "refreshed": refreshed,
            "total_kev_entries": len(conn.kev_catalog),
            "last_refresh": conn.last_kev_refresh
        }), 200

    return jsonify({
        "status": "success",
        "success": True,
        "total_kev_entries": len(conn.kev_catalog),
        "last_refresh": conn.last_kev_refresh
    }), 200


@app.route("/api/taxii/discover", methods=["GET", "POST"])
def api_taxii_discover():
    """Execute TAXII 2.1 Server Discovery request."""
    custom_url = request.args.get("url") or (request.get_json(silent=True) or {}).get("url")
    result = get_taxii_client().discover_server(custom_url=custom_url)
    return jsonify(result), 200


@app.route("/api/taxii/poll", methods=["GET", "POST"])
def api_taxii_poll():
    """Poll STIX 2.1 objects from a TAXII collection."""
    collection_id = request.args.get("collection_id", "enterprise-attack-collection")
    limit = int(request.args.get("limit", 10))
    result = get_taxii_client().poll_collection_objects(collection_id=collection_id, limit=limit)
    return jsonify(result), 200


_RAG_ASSISTANT_SINGLETON = None


def get_rag_assistant() -> ThreatTraceAssistant:
    global _RAG_ASSISTANT_SINGLETON
    if _RAG_ASSISTANT_SINGLETON is None:
        _RAG_ASSISTANT_SINGLETON = ThreatTraceAssistant()
    return _RAG_ASSISTANT_SINGLETON


@app.route("/api/rag/query", methods=["POST"])
def api_rag_query():
    """Citation-mandatory RAG Q&A query over CTI reports and MITRE ATT&CK."""
    payload = request.get_json(silent=True) or {}
    query = payload.get("query", "").strip()
    top_k = int(payload.get("top_k", 5))

    if not query:
        return jsonify({
            "error": "Missing 'query' string in request payload.",
            "status": "INSUFFICIENT_INFORMATION",
            "is_refusal": True
        }), 400

    assistant = get_rag_assistant()
    result = assistant.answer_query(query=query, top_k=top_k)
    return jsonify(result), 200


@app.route("/api/rag/stats", methods=["GET"])
def api_rag_stats():
    """Get vector store and chunk index status."""
    vstore = get_vector_store()
    stats = vstore.get_stats()
    return jsonify({
        "success": True,
        "stats": stats
    }), 200


@app.route("/api/rag/reindex", methods=["POST"])
def api_rag_reindex():
    """Force reindexing of reports and MITRE ATT&CK techniques."""
    vstore = get_vector_store()
    mitre_count = vstore.index_mitre_techniques()
    rpt_count = vstore.index_processed_reports()
    return jsonify({
        "success": True,
        "indexed_mitre_chunks": mitre_count,
        "indexed_report_chunks": rpt_count,
        "total_chunks": vstore.get_stats()["total_chunks"]
    }), 200


# =============================================================================
# NOVEL / UNKNOWN BEHAVIOUR DETECTION & INVESTIGATION API ENDPOINTS (PHASE 13)
# =============================================================================

@app.route("/api/novelty/report/<job_id>", methods=["GET"])
def api_novelty_report(job_id: str):
    """
    Retrieve all detected novel / unmapped attack behaviours for a specific analysis job.
    Dynamically computes findings if report is loaded but novelty was not pre-calculated.
    """
    safe_job_id = secure_filename(job_id)
    job_data = load_job_state(safe_job_id)

    if not job_data:
        return jsonify({"status": "error", "success": False, "message": f"Job '{job_id}' not found."}), 404

    report = job_data.get("report") or {}
    findings = report.get("novel_behaviours") or job_data.get("novel_behaviours")

    if findings is None:
        try:
            findings = get_novelty_engine().detect_novel_behaviours(
                report_text=report.get("report_text", ""),
                mapped_techniques=report.get("attack_techniques", []),
                source_report=report.get("report_title") or report.get("source_name") or safe_job_id,
                report_id=report.get("report_id") or safe_job_id
            )
            report["novel_behaviours"] = findings
            job_data["novel_behaviours"] = findings
            job_dir = JOBS_DIR / safe_job_id
            save_job_state(safe_job_id, job_dir, job_data)
        except Exception as e:
            return jsonify({"status": "error", "success": False, "message": f"Novelty detection failed: {e}"}), 500

    return jsonify({
        "status": "success",
        "success": True,
        "job_id": safe_job_id,
        "count": len(findings),
        "novel_behaviours": findings,
        "findings": findings
    }), 200


@app.route("/api/novelty/<finding_id>", methods=["GET"])
def api_get_novelty_finding(finding_id: str):
    """Retrieve details and similar intelligence for a single novel behaviour finding ID."""
    clean_fid = secure_filename(finding_id).upper()
    
    # Search across active jobs in memory/disk
    with _job_lock:
        for jid, jdata in _active_jobs.items():
            findings = (jdata.get("report") or {}).get("novel_behaviours") or jdata.get("novel_behaviours") or []
            for f in findings:
                if f.get("finding_id", "").upper() == clean_fid or clean_fid in f.get("finding_id", "").upper():
                    return jsonify({"status": "success", "success": True, "finding": f, "job_id": jid}), 200

    # Search on disk
    if JOBS_DIR.exists():
        for jdir in JOBS_DIR.iterdir():
            if jdir.is_dir():
                jdata = load_job_state(jdir.name)
                if jdata:
                    findings = (jdata.get("report") or {}).get("novel_behaviours") or jdata.get("novel_behaviours") or []
                    for f in findings:
                        if f.get("finding_id", "").upper() == clean_fid or clean_fid in f.get("finding_id", "").upper():
                            return jsonify({"status": "success", "success": True, "finding": f, "job_id": jdir.name}), 200

    return jsonify({"status": "error", "success": False, "message": f"Finding '{finding_id}' not found."}), 404


@app.route("/api/novelty/<finding_id>/investigation", methods=["POST"])
def api_update_novelty_investigation(finding_id: str):
    """
    Update human analyst investigation status and triage notes for a novel finding.
    Permitted statuses:
      - UNDER_INVESTIGATION
      - RELATED_TO_KNOWN_TECHNIQUE
      - POTENTIALLY_NEW_TECHNIQUE
      - INSUFFICIENT_EVIDENCE
      - VALIDATED_AS_KNOWN_BEHAVIOUR
    """
    if not request.is_json:
        return jsonify({"status": "error", "success": False, "message": "Expected JSON payload."}), 400

    payload = request.get_json(silent=True) or {}
    new_status = payload.get("analyst_status") or payload.get("status")
    analyst_notes = payload.get("analyst_notes")
    job_id = payload.get("job_id")

    valid_statuses = [s.value for s in AnalystInvestigationStatus]
    if new_status and new_status not in valid_statuses:
        return jsonify({
            "status": "error",
            "success": False,
            "message": f"Invalid analyst status '{new_status}'. Allowed: {valid_statuses}"
        }), 400

    clean_fid = secure_filename(finding_id).upper()
    updated = False
    target_finding = None

    # Helper updater function
    def update_in_job(jdata, jdir_path, target_jid):
        nonlocal updated, target_finding
        rep = jdata.get("report") or {}
        findings = rep.get("novel_behaviours") or jdata.get("novel_behaviours") or []
        for f in findings:
            if f.get("finding_id", "").upper() == clean_fid or clean_fid in f.get("finding_id", "").upper():
                if new_status:
                    f["analyst_status"] = new_status
                if analyst_notes is not None:
                    f["analyst_notes"] = analyst_notes
                f["updated_at"] = datetime.now(timezone.utc).isoformat()
                target_finding = f
                updated = True
                save_job_state(target_jid, jdir_path, jdata)
                
                # Also update in graph node if present
                try:
                    kg = get_graph_store()
                    node_id = f"novel:{f['finding_id']}"
                    if node_id in kg.graph:
                        if new_status:
                            kg.graph.nodes[node_id]["analyst_status"] = new_status
                        if analyst_notes:
                            kg.graph.nodes[node_id]["analyst_notes"] = analyst_notes
                except Exception:
                    pass
                return True
        return False

    if job_id:
        safe_job_id = secure_filename(job_id)
        jdata = load_job_state(safe_job_id)
        if jdata:
            update_in_job(jdata, JOBS_DIR / safe_job_id, safe_job_id)

    if not updated:
        with _job_lock:
            for jid, jdata in list(_active_jobs.items()):
                if update_in_job(jdata, JOBS_DIR / jid, jid):
                    break

    if not updated and JOBS_DIR.exists():
        for jdir in JOBS_DIR.iterdir():
            if jdir.is_dir():
                jdata = load_job_state(jdir.name)
                if jdata and update_in_job(jdata, jdir, jdir.name):
                    break

    if not updated:
        return jsonify({"status": "error", "success": False, "message": f"Finding '{finding_id}' not found."}), 404

    return jsonify({
        "status": "success",
        "success": True,
        "finding_id": clean_fid,
        "finding": target_finding,
        "updated_status": new_status,
        "updated_notes": analyst_notes
    }), 200


@app.route("/api/novelty/<finding_id>/similar", methods=["GET"])
def api_get_novelty_similar(finding_id: str):
    """Retrieve similar techniques, reports, actors, malware, and CVEs for a finding."""
    clean_fid = secure_filename(finding_id).upper()
    
    # Search finding
    target_finding = None
    if JOBS_DIR.exists():
        for jdir in JOBS_DIR.iterdir():
            if jdir.is_dir():
                jdata = load_job_state(jdir.name)
                if jdata:
                    findings = (jdata.get("report") or {}).get("novel_behaviours") or jdata.get("novel_behaviours") or []
                    for f in findings:
                        if f.get("finding_id", "").upper() == clean_fid or clean_fid in f.get("finding_id", "").upper():
                            target_finding = f
                            break
            if target_finding:
                break

    if not target_finding:
        return jsonify({"status": "error", "success": False, "message": f"Finding '{finding_id}' not found."}), 404

    similar_list = target_finding.get("similar_intelligence", [])
    grouped = {
        "techniques": [s for s in similar_list if s.get("type") == "technique"],
        "reports": [s for s in similar_list if s.get("type") == "report"],
        "actors": [s for s in similar_list if s.get("type") == "actor"],
        "malware": [s for s in similar_list if s.get("type") in ("malware", "tool")],
        "vulnerabilities": [s for s in similar_list if s.get("type") == "vulnerability"]
    }

    return jsonify({
        "status": "success",
        "success": True,
        "finding_id": clean_fid,
        "similar_intelligence": similar_list,
        "grouped": grouped
    }), 200


@app.route("/api/novelty/detect", methods=["POST"])
def api_novelty_detect():
    """
    Direct endpoint to detect unmapped / novel behaviours in arbitrary CTI text.
    Payload: { "text": "...", "report_title": "Optional Title" }
    """
    if not request.is_json:
        return jsonify({"status": "error", "success": False, "message": "Expected JSON payload."}), 400

    payload = request.get_json(silent=True) or {}
    text = payload.get("text") or payload.get("report_text") or ""
    title = payload.get("report_title") or payload.get("source_name") or "Ad-hoc CTI Analysis"
    mapped_techs = payload.get("attack_techniques") or payload.get("mapped_techniques") or []

    if not text.strip():
        return jsonify({"status": "error", "success": False, "message": "Missing 'text' in payload."}), 400

    try:
        engine = get_novelty_engine()
        findings = engine.detect_novel_behaviours(
            report_text=text,
            mapped_techniques=mapped_techs,
            source_report=title
        )
        return jsonify({
            "status": "success",
            "success": True,
            "count": len(findings),
            "novel_behaviours": findings,
            "findings": findings
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "success": False, "message": f"Detection failed: {str(e)}"}), 500


@app.route("/api/graph/novelty/<finding_id>", methods=["GET"])
def api_graph_novelty(finding_id: str):
    """Return subgraph neighborhood centered on a detected Novel Behaviour finding."""
    depth = int(request.args.get("depth", 2))
    result = get_graph_store().query_novel_behaviour_neighborhood(finding_id, depth=depth)
    return jsonify(result), 200


def main():
    port = int(os.environ.get("PORT", 8501))
    print(f"Starting ThreatTrace AI Backend API Server on http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)


if __name__ == "__main__":
    main()
