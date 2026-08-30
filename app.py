"""
ThreatTrace AI — Streamlit Prototype (Temporary Prototype)
NOTE: The primary frontend is migrated to HTML5/CSS3/Vanilla JS served by `server.py`.
This file is retained only for prototype reference.
"""

import streamlit as st
import json
import shutil
from pathlib import Path
import sys

# Project root and paths
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.cti.run_pipeline import (
    run_pipeline,
    RAW_CTI_DIR,
    MAPPED_REPORTS_FILE
)

st.set_page_config(
    page_title="ThreatTrace AI — CTI Analyst Copilot",
    page_icon="🛡️",
    layout="centered"
)

st.title("🛡️ ThreatTrace AI")
st.subheader("Cyber Threat Intelligence (CTI) Ingestion & ATT&CK Mapping")
st.markdown(
    "Upload an unstructured Cyber Threat Intelligence (CTI) report PDF to extract, "
    "preprocess, normalize, and map adversarial tradecraft to canonical **MITRE ATT&CK Enterprise Techniques**."
)

st.divider()

# PDF Upload Form
uploaded_file = st.file_uploader(
    "Select a CTI Report (PDF format)",
    type=["pdf"],
    help="Upload an authentic threat intelligence report or advisory (e.g. APT campaign report, CISA advisory)."
)

analyze_button = st.button("🚀 Analyze CTI Report", type="primary", use_container_width=True)

if analyze_button:
    if uploaded_file is None:
        st.warning("⚠️ Please select a valid PDF file before analyzing.")
    else:
        # Sanitize filename to prevent directory traversal
        clean_filename = Path(uploaded_file.name).name
        if not clean_filename or not clean_filename.lower().endswith(".pdf"):
            st.error("❌ Invalid file format. Please upload a valid `.pdf` file.")
        else:
            RAW_CTI_DIR.mkdir(parents=True, exist_ok=True)
            target_pdf_path = RAW_CTI_DIR / clean_filename

            try:
                # Clean prior stale PDFs from raw directory to ensure deterministic single-report analysis
                for existing_pdf in RAW_CTI_DIR.glob("*.pdf"):
                    try:
                        existing_pdf.unlink()
                    except Exception:
                        pass

                # Save current uploaded file into data/raw/cti
                with open(target_pdf_path, "wb") as f:
                    f.write(uploaded_file.getbuffer())

                with st.spinner(f"Running ThreatTrace AI Pipeline on '{clean_filename}'..."):
                    summary = run_pipeline()

                # Load final mapped reports
                if not MAPPED_REPORTS_FILE.exists():
                    st.error("❌ Pipeline output file `mapped_reports.json` was not found.")
                else:
                    with MAPPED_REPORTS_FILE.open("r", encoding="utf-8") as f:
                        mapped_data = json.load(f)

                    reports_list = mapped_data if isinstance(mapped_data, list) else mapped_data.get("reports", [])

                    # Locate the report matching the uploaded PDF
                    target_record = None
                    for report in reports_list:
                        source_url = report.get("source_url", "")
                        source_name = report.get("source_name", "")
                        report_title = report.get("report_title", "")
                        notes = report.get("notes", "") or ""

                        # Match by filename in URL, name, title, or notes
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
                        st.error("❌ Could not locate the processed report record in the pipeline output.")
                    elif not target_record.get("report_text"):
                        st.warning("⚠️ The PDF was ingested, but no text content could be extracted.")
                    else:
                        st.success(f"✅ Pipeline analysis completed successfully for **{clean_filename}**!")

                        st.markdown("### 📋 Report Metadata")
                        col1, col2 = st.columns(2)
                        with col1:
                            st.markdown(f"**Report ID:** `{target_record.get('report_id', 'N/A')}`")
                            st.markdown(f"**Title:** {target_record.get('report_title', 'N/A')}")
                            st.markdown(f"**Organization:** {target_record.get('source_organization') or 'Unspecified'}")
                        with col2:
                            st.markdown(f"**Text Status:** `{target_record.get('text_status', 'N/A')}`")
                            st.markdown(f"**Publication Date:** {target_record.get('publication_date') or 'Unspecified'}")
                            st.markdown(f"**Source Reference:** [{target_record.get('source_url', '#')}]({target_record.get('source_url', '#')})")

                        # Threat Actors
                        actors = target_record.get("threat_actors", [])
                        if actors:
                            actor_names = [a.get("name") for a in actors if a.get("name")]
                            st.markdown(f"**Associated Threat Actors:** {', '.join(actor_names)}")

                        st.divider()

                        # MITRE ATT&CK Techniques Display
                        techniques = target_record.get("attack_techniques", [])
                        st.markdown(f"### 🎯 MITRE ATT&CK Techniques ({len(techniques)} Detected)")

                        if not techniques:
                            st.info("ℹ️ No distinctive MITRE ATT&CK technique IDs or signatures were identified in this report.")
                        else:
                            for idx, tech in enumerate(techniques, 1):
                                tech_id = tech.get("technique_id", "Unknown")
                                tech_name = tech.get("technique_name", "Unknown")
                                evidence = tech.get("evidence", "No evidence extracted.")

                                with st.container():
                                    st.markdown(f"#### `{tech_id}` — {tech_name}")
                                    st.markdown(f"**Evidence:**\n> {evidence}")
                                    st.caption(f"[View technique on MITRE ATT&CK](https://attack.mitre.org/techniques/{tech_id.replace('.', '/')})")
                                    if idx < len(techniques):
                                        st.write("")

            except Exception as e:
                st.error(f"❌ An error occurred during pipeline execution: {e}")

st.divider()
st.caption("ThreatTrace AI — Advanced Agentic Threat Intelligence Platform | Autonomous Pipeline Demo")
