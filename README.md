# ThreatTrace AI — Connected Cyber Threat Intelligence & Attribution Platform

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB.svg)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-5.4-646CFF.svg)](https://vitejs.dev/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14.1%20Enterprise-red.svg)](https://attack.mitre.org/)
[![License](https://img.shields.io/badge/License-Academic%20%2F%20Research-green.svg)]()

> **ThreatTrace AI** is an explainable, evidence-grounded Cyber Threat Intelligence (CTI) analysis platform. It automatically ingests unstructured threat reports, extracts adversarial tradecraft, maps techniques to canonical MITRE ATT&CK concepts, constructs a unified Knowledge Graph, performs rarity-weighted actor attribution, detects hidden cross-report campaigns, reconstructs kill-chain attack paths, evaluates objective vulnerability risks (CISA KEV + EPSS), detects potentially novel attacker behavior, and provides a citation-mandatory Analyst RAG Copilot.

---

## 1. System Architecture & End-to-End Pipeline

```
                              UNSTRUCTURED CTI PDF
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. Ingestion & Preprocessing (pypdf, OCR, de-hyphenation, schema norm)       │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. MITRE ATT&CK Semantic Mapping (`all-mpnet-base-v2` dense embeddings)      │
│    - Platt-Scaling Calibration with 4-Tier Epistemic Badging                │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. In-Memory Knowledge Graph (NetworkX MultiDiGraph)                        │
│    - 1,698+ nodes (Actors, Techniques, Malware, Reports, Novel Behaviours)  │
│    - 17,600+ relationships (`USES`, `SIMILAR_TO`, `OBSERVED_IN`, etc.)       │
└──────────────┬───────────────────────┼─────────────────────────┬────────────┘
               │                       │                         │
               ▼                       ▼                         ▼
┌───────────────────────────┐ ┌───────────────────┐ ┌─────────────────────────┐
│ 4. Actor Attribution      │ │ 5. Campaign       │ │ 6. Attack Path &        │
│    - Rarity-weighted IDF  │ │    Correlation    │ │    Forward Prediction   │
│    - Cosine attribution   │ │ - Multi-entity    │ │ - Reconstructed DAG     │
│    - 176 MITRE profiles   │ │ - Hidden link     │ │ - 1st-order Markov      │
└──────────────┬────────────┘ └────────┬──────────┘ └────────────┬────────────┘
               │                       │                         │
               └───────────────────────┼─────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 7. Objective Vulnerability Risk Assessment (CISA KEV + EPSS v3)             │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 8. Novel / Unknown Behaviour Detection (Phase 13)                           │
│    - Weak match isolation (s ≤ 0.76) + explainable novelty formula          │
│    - Multi-entity retrieval (Techniques, Reports, Actors, Malware, CVEs)   │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 9. Grounded Analyst Copilot & Standardized Exporters (STIX 2.1, Sigma)      │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Core Capabilities & Methodological Framework

### A. 4-Tier Epistemic Taxonomy
To eliminate ambiguity between direct observations and model inferences, ThreatTrace enforces a strict 4-tier epistemic visual language:
- `OBSERVED` (Emerald): Techniques and entities explicitly stated in primary CTI evidence.
- `RECONSTRUCTED` (Amber / Slate): Relationships, attribution scores, and attack sequences logically reconstructed from observed tradecraft.
- `PREDICTED` (Violet): Statistical forward projections (e.g. Markov next-step predictions).
- `INSUFFICIENT_EVIDENCE` (Orange): Ambiguous or uncorroborated intelligence.

### B. Probabilistic Threat Actor Attribution
Traditional attribution naively counts raw technique overlaps, getting skewed by commodity utilities (e.g. PowerShell, cmd.exe). ThreatTrace computes **Inverse Document Frequency (IDF) rarity weights** across all 176 MITRE threat group profiles:
$$\text{weight}(T) = \ln\left(\frac{N_{\text{total\_actors}}}{N_{\text{actors\_using}(T)}}\right)$$
Actor similarity is then derived via cosine similarity over rarity-weighted TF-IDF vectors, isolating signature driver techniques.

### C. Multi-Report Correlation & Hidden Campaign Links
Automatically correlates disparate CTI reports across vendors and naming schemes (e.g. Mandiant *UNC2452* vs CISA *SVR / APT29*), identifying shared infrastructure, malware, and signature tradecraft even when actor names differ.

### D. Novel Behaviour Detection & Human-in-the-Loop Investigation
> **Scientific Guardrail:** ThreatTrace AI does **NOT** automatically claim zero-day discovery. It identifies unmapped attacker tradecraft, calculates an explainable novelty score:
$$\text{Score} = (1.0 - s_{\text{mitre\_top}}) \times \left(0.75 + 0.25 \times \min\left(1.0, \frac{q_{\text{action}}}{5.0}\right)\right)$$
and surfaces multi-entity similar intelligence to jumpstart analyst investigation.

### E. Citation-Mandatory Analyst RAG Copilot
Indexed over CTI reports and ATT&CK descriptions with refusal guardrails for out-of-domain queries and automatic draft Sigma rule generation.

---

## 3. Technology Stack

- **Backend Web API**: Python 3.11+, Flask 3.0, Werkzeug, Flask-CORS
- **NLP & Embeddings**: Sentence-Transformers (`sentence-transformers/all-mpnet-base-v2`), PyTorch, scikit-learn
- **Graph Modeling**: NetworkX MultiDiGraph (in-memory, queryable via REST)
- **Frontend SPA**: React 18.3, Vite 5.4, Tailwind CSS, Lucide React, Framer Motion
- **Visualization**: React Flow (`@xyflow/react`), Cytoscape.js, 3D Force Graph (Three.js)
- **Threat Intel Standards**: STIX 2.1, MITRE ATT&CK Navigator Layer v4.5, Sigma YAML, CISA KEV, EPSS

---

## 4. Setup & Installation

### Prerequisites
- Python 3.11+
- Node.js 18+ and npm

### 1. Clone & Backend Setup
```bash
git clone https://github.com/Tehseen4212/ThreatTrace-AI.git
cd ThreatTrace-AI

# Create and activate virtual environment
python -m venv venv
source venv/bin/activate   # Windows: .\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Frontend Setup
```bash
cd frontend-v2
npm install
npm run build
cd ..
```

### 3. Run the Full Stack
To run the Flask backend server (which also serves the compiled React frontend):
```bash
python server.py
```
- **Backend API**: `http://localhost:8501/api/...`
- **Application Web UI**: `http://localhost:8501/`

For active frontend development with Hot Module Replacement (HMR):
```bash
cd frontend-v2
npm run dev
```
- **Vite Dev UI**: `http://localhost:5173/`

---

## 5. API Reference Summary

| Endpoint | Method | Description |
|---|---|---|
| `/api/analyze` | `POST` | Upload CTI PDF, isolate UUID session, execute complete pipeline. |
| `/api/status/<job_id>` | `GET` | Poll real-time progress across all pipeline stages. |
| `/api/attribution/actor/<actor_id>` | `GET` | Retrieve rarity-weighted profile for any MITRE threat actor. |
| `/api/correlation/correlate` | `POST` | Cross-correlate report against benchmark multi-vendor corpus. |
| `/api/graph/neighborhood` | `GET` | Query N-hop subgraph neighborhood around an entity. |
| `/api/path/reconstruct` | `POST` | Reconstruct kill-chain attack path DAG with epistemic edges. |
| `/api/path/predict` | `POST` | Forecast next attack techniques using 1st-order Markov chain. |
| `/api/risk/assess` | `POST` | Query objective risk context using CISA KEV + EPSS. |
| `/api/novelty/report/<job_id>` | `GET` | Retrieve unmapped / potentially novel tradecraft findings. |
| `/api/novelty/<finding_id>/similar` | `GET` | Retrieve similar techniques, reports, actors, malware, and CVEs. |
| `/api/novelty/<finding_id>/investigation` | `POST` | Update human analyst triage status and notes. |
| `/api/rag/query` | `POST` | Citation-grounded threat assistant with anti-hallucination guardrails. |
| `/api/export/stix/<job_id>` | `GET` | Export complete report intelligence as a valid STIX 2.1 Bundle. |
| `/api/export/navigator/<job_id>` | `GET` | Export ATT&CK Navigator Layer JSON. |
| `/api/export/sigma/<job_id>` | `GET` | Generate validated Sigma YAML detection rules. |

---

## 6. Running Tests & Evaluation

Run the complete test suite:
```bash
python -m pytest tests/ -v
```

Execute specific module benchmarks:
```bash
# Novel Behaviour Detection (Phase 13)
python -m pytest tests/test_novel_behaviour_detection.py -v

# Cross-Report Correlation & Hidden Links (Phase 6)
python -m pytest tests/test_report_correlation.py -v

# Rarity-Weighted Actor Fingerprinting (Phase 5)
python -m pytest tests/test_actor_fingerprinting.py -v

# RAG Anti-Hallucination & Citation Guardrails (Phase 10)
python -m pytest tests/test_rag_adversarial.py -v
```

---

## 7. Project Structure

```
ThreatTrace-AI/
├── data/
│   ├── eval/                      # Empirical evaluation datasets & markdown reports
│   ├── processed/                 # MITRE parsed catalogs & precomputed embeddings
│   ├── raw/                       # Ground truth CTI reports & active job isolation
│   └── schemas/                   # Canonical JSON schemas
├── frontend-v2/                   # Production React / Vite UI
│   ├── src/
│   │   ├── components/
│   │   │   ├── attribution/       # Rarity-weighted fingerprint cards
│   │   │   ├── chat/              # Citation-mandatory RAG assistant
│   │   │   ├── correlation/       # Cross-report comparison & animated beam
│   │   │   ├── graph/             # 2D React Flow, Cytoscape & 3D Force Graph
│   │   │   ├── layout/            # Navbar, Sidebar, CommandPalette
│   │   │   ├── novelty/           # Phase 13 Novel Behaviour investigation panel
│   │   │   ├── path/              # Reconstructed attack paths & Markov forecasts
│   │   │   ├── risk/              # CISA KEV + EPSS risk indicators
│   │   │   ├── screens/           # Upload, Processing, Analysis, Reliability
│   │   │   └── ui/                # Epistemic badges, cards, buttons, tabs
├── scripts/                       # Modular backend intelligence engines
│   ├── attribution/               # Actor rarity weighting & fingerprinting
│   ├── calibration/               # Platt scaling & epistemic tiers
│   ├── correlation/               # Cross-report correlation engine
│   ├── cti/                       # PDF parsing, preprocessing, ATT&CK mapping
│   ├── eval/                      # Evaluation harnesses
│   ├── export/                    # STIX 2.1, ATT&CK Navigator, Sigma exporters
│   ├── knowledge_graph/           # NetworkX graph store & schema
│   ├── novelty/                   # Novel behaviour detection & similarity retrieval
│   ├── path_prediction/           # Attack path reconstructor & Markov predictor
│   ├── rag/                       # Vector store, hallucination guard, assistant
│   └── risk/                      # CISA KEV & EPSS connectors
├── server.py                      # Unified Flask API server
├── tests/                         # Comprehensive pytest test suite (Phases 1–14)
└── requirements.txt               # Backend Python dependencies
```

---

## 8. License & Academic Disclaimer

This project is developed for educational, academic, and research purposes. Threat intelligence data and MITRE ATT&CK® matrices are intellectual property of The MITRE Corporation.