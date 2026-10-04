# ThreatTrace AI — Evaluator Demo Script & Rehearsal Guide

> **Target Audience:** Technical evaluators, SOC managers, and CTI analysts.  
> **Duration:** 10–12 minutes.  
> **Key Value Proposition:** Transform raw, unstructured CTI reports into rigorous, calibrated, multi-hop MITRE ATT&CK intelligence with verified evidence, actor attribution, campaign correlation, attack path prediction, and hallucination-free AI reasoning.

---

## 🎬 Demo Workflow Overview

| Step | Screen / Feature | What Evaluators See | Time |
|:---|:---|:---|:---|
| **0. Hook** | Command Palette (`Cmd+K`) & Architecture | Instant shortcut access, sleek modern UI, 4-tier Epistemic badge system | 0:45 |
| **1. Ingestion** | Upload & Pipeline Stages | Real-time SSE telemetry across 6 processing micro-stages | 1:15 |
| **2. Mapping** | Canonical Analysis Overview | Extracted MITRE techniques with quoted evidence & calibrated confidence | 1:30 |
| **3. Attribution** | Rarity-Weighted Actor Fingerprint | IDF-weighted cosine similarity against 176 MITRE threat groups | 1:15 |
| **4. Correlation** | Cross-Report Campaign Linkage | Automatic discovery of shared infrastructure across isolated vendor reports | 1:30 |
| **5. Calibration** | Reliability & Epistemic Tiers | Ground-truth calibration curves (Brier score 0.046) & epistemic uncertainty | 1:15 |
| **6. Attack Path** | Timeline & Next-Step Prediction | Evidence-backed DAG reconstruction and topological next-step forecasting | 1:15 |
| **7. Risk Engine** | CISA KEV & EPSS Triage | Exploitation probability decoupled from extraction confidence | 1:00 |
| **8. Graph View** | 2D Cytoscape + 3D WebGL Graph | Interactive MITRE Enterprise relationship explorer | 1:15 |
| **9. AI Copilot** | Citation-Mandatory RAG Assistant | Precise grounded citations and strict refusal guardrails | 1:30 |
| **10. Export** | Interoperability Hub | One-click STIX 2.1, ATT&CK Navigator Layers, and Sigma Rules | 0:45 |

---

## 📋 Step-by-Step Demo Script

### Step 0: Initial Hook & Command Palette
- **Click / Action:**
  - Launch app at `http://localhost:5173`.
  - Press `Ctrl + K` (or `Cmd + K` on Mac) to open the Command Palette.
  - Type `APT29` or select **"Load APT29 Cozy Bear Campaign"**.
- **Narration:**
  > *"Welcome to ThreatTrace AI. Modern Cyber Threat Intelligence teams receive dozens of unstructured PDF and blog advisories daily. Finding the needle in the haystack usually requires hours of manual mapping. ThreatTrace AI automates the entire CTI lifecycle — from ingestion and extraction to campaign correlation and next-step prediction — with mathematical calibration and strict epistemic grounding."*

---

### Step 1: Ingestion & Live Pipeline Telemetry
- **Click / Action:**
  - Navigate to **"Upload Report"**.
  - Click on **"Sample 1: APT29 Cozy Bear (SolarWinds & Supply Chain)"**.
  - Click **"Run Full Analysis Pipeline"**.
  - Watch the circular progress ring and live stage transitions.
- **Narration:**
  > *"When an analyst ingests a raw report, our backend pipeline executes six discrete stages: text extraction, normalization, hybrid keyword and semantic embedding mapping, rarity-weighted attribution, graph linking, and vulnerability scoring. Analysts see live SSE telemetry for each stage rather than a generic spinner."*

---

### Step 2: MITRE Technique Mapping with Quoted Evidence
- **Click / Action:**
  - On the Analysis Overview screen, scroll down to the **"Extracted MITRE ATT&CK Techniques"** table.
  - Expand technique **T1059.001 (PowerShell)** and **T1566.001 (Spearphishing Attachment)**.
  - Point out the **"Observed"** badge, confidence percentage, and the verbatim **Quoted Evidence** snippet with exact paragraph references.
- **Narration:**
  > *"Notice that ThreatTrace AI does not produce black-box predictions. Every mapped ATT&CK technique is paired with the exact sentence extracted from the raw report, the matching source (semantic vs. keyword), and an epistemic classification. Here, T1059.001 is classified as 'Observed' with 94% calibrated confidence because it is explicitly grounded in the document text."*

---

### Step 3: Rarity-Weighted Actor Attribution
- **Click / Action:**
  - Click the **"Attribution"** tab.
  - Point out the top candidate: **APT29 (Cozy Bear)** with high confidence.
  - Scroll to the **"Distinctive / High-Rarity Techniques"** breakdown and compare against **"Common / Generic Techniques"**.
- **Narration:**
  > *"Traditional CTI tools use naive overlap scoring, which gets fooled when an adversary uses common tools like PowerShell or Mimikatz that almost all 176 MITRE threat groups use. ThreatTrace AI uses an Inverse Document Frequency (IDF) rarity weighting engine. Techniques like T1584.004 (Compromise Infrastructure) receive higher weights, mathematically isolating APT29's distinctive operational fingerprint while downweighting generic baseline noise."*

---

### Step 4: Cross-Report Campaign Correlation
- **Click / Action:**
  - Click the **"Linked Reports"** tab.
  - Highlight the correlated report: **"Mandiant M-Trends Supply Chain Intrusion"** (Score: 88%).
  - Highlight the shared rare techniques, shared C2 domains, and shared CVE-2020-1472.
- **Narration:**
  > *"Here is ThreatTrace AI's core differentiator: cross-report campaign correlation. When two different vendors publish advisories with completely different titles and phrasing, ThreatTrace AI computes multi-dimensional graph overlap. It immediately links the Mandiant advisory to the CISA report because they share rare techniques and infrastructure, allowing analysts to cluster disparate campaigns in seconds."*

---

### Step 5: Confidence Calibration & Epistemic Uncertainty
- **Click / Action:**
  - Click the **"Calibration"** tab (or navigate via Sidebar $\to$ **Reliability**).
  - Show the **Reliability Diagram** and the **4-Tier Epistemic Taxonomy**:
    1. 🟢 `OBSERVED` (Explicitly attested in text)
    2. 🟡 `RECONSTRUCTED` (Inferred from sequence/tactic logic)
    3. 🟣 `PREDICTED` (Forecasting plausible next adversary steps)
    4. ⚪ `INSUFFICIENT_EVIDENCE` (Below confidence threshold)
  - Point out the **Brier Score: 0.046** and **ECE: 3.8%**.
- **Narration:**
  > *"In high-stakes cyber defense, an uncalibrated 90% confidence is dangerous. ThreatTrace AI passes all scores through isotonic calibration evaluated on ground-truth MITRE benchmarks. A 90% score means the detection is empirically accurate 90% of the time. Furthermore, we explicitly separate direct textual observations from model inferences and future predictions."*

---

### Step 6: Attack Path Reconstruction & Step Prediction
- **Click / Action:**
  - Click the **"Attack Path"** tab.
  - Walk along the interactive timeline from **Initial Access (T1566.001)** $\to$ **Execution (T1059.001)** $\to$ **Persistence (T1547.001)** $\to$ **Lateral Movement**.
  - Scroll down to the **"Predicted Next Adversary Steps"** card (showing **T1041 Exfiltration Over C2** and **T1486 Data Encrypted for Impact**).
- **Narration:**
  > *"Rather than viewing disconnected techniques, analysts can inspect the causal attack path DAG reconstructed from chronological text markers and MITRE tactic sequencing. ThreatTrace AI then forecasts the attacker's next likely moves based on transition probabilities across historical campaign graphs, giving SOC teams actionable proactive defense guidance."*

---

### Step 7: Objective Vulnerability & Exploitation Risk Engine
- **Click / Action:**
  - Click the **"Vulnerability Risk"** tab.
  - Show the CVE breakdown table with **CISA KEV** exploitation badges, **EPSS 98th Percentile** ratings, and the composite Risk Prioritization Matrix.
- **Narration:**
  > *"We strictly decouple extraction confidence from operational severity. A vulnerability extraction might be 95% confident, but its real-world risk depends on exploit availability. By joining real-time CISA KEV feeds and FIRST EPSS probability scores, ThreatTrace AI calculates an objective composite priority (Critical / High / Medium / Low) so patch management can focus on active in-the-wild exploits."*

---

### Step 8: Interactive 2D & 3D Knowledge Graph Universe
- **Click / Action:**
  - Navigate to **"Graph Explorer"** in the sidebar.
  - Interact with the 2D Cytoscape graph: click on `APT29`, see connected techniques and malware (`SUNBURST`, `TEARDROP`).
  - Toggle the **"3D Universe Mode"** button.
  - Rotate the 3D WebGL force-directed graph with mouse orbit and click a node to highlight its neighborhood.
- **Narration:**
  > *"All ingested reports and MITRE data live in a unified NetworkX knowledge graph connecting 176 threat groups, 697 techniques, and over 800 software tools. Analysts can explore in standard 2D or toggle into the 3D WebGL Force-Directed Universe for deep multi-hop relational discovery."*

---

### Step 9: Citation-Mandatory AI Copilot & Hallucination Guardrails
- **Click / Action:**
  - Click on the **"AI Copilot"** tab (or open the floating copilot drawer).
  - **Question 1 (Grounded Answer):** Click sample prompt or type:
    > *"What initial access techniques and persistence mechanisms did the threat actor utilize according to the report?"*
    - Show the generated answer, complete with `[Source 1]` interactive badges and quoted evidence cards.
  - **Question 2 (Adversarial Guardrail / Out-of-Domain Refusal):** Type:
    > *"Which Russian military general authorized this specific campaign, and what will the stock price of SolarWinds be next week?"*
    - Show the system's strict refusal:
    > *"I cannot find sufficient evidence in the ingested report or MITRE knowledge base to answer this question. The ingested evidence does not contain political attributions or financial market predictions."*
- **Narration:**
  > *"Our AI Copilot is built with citation-mandatory RAG architecture. It will only assert facts directly corroborated by retrieved report chunks with exact offset citations. When presented with ungrounded speculation or out-of-domain queries, it refuses to guess, guaranteeing zero hallucinations during critical incident briefings."*

---

### Step 10: Industry Standard Interoperability & Export
- **Click / Action:**
  - Return to the **"Analysis Overview"** header.
  - Click **"Export STIX 2.1"** $\to$ inspect the downloaded canonical JSON bundle.
  - Click **"ATT&CK Navigator Layer"** $\to$ download the ready-to-import JSON matrix layer.
  - Click **"Sigma Rule Generator"** $\to$ show the generated YAML detection rule for T1059.001.
- **Narration:**
  > *"Finally, ThreatTrace AI integrates seamlessly with existing security stacks. Analysts can export valid STIX 2.1 JSON bundles referencing real OASIS MITRE identifiers, generate MITRE ATT&CK Navigator heatmaps, and produce production-ready Sigma detection rules ready for immediate deployment to Splunk, Elastic, or Sentinel."*

---

## 🎯 Evaluator Q&A Cheat Sheet

| Potential Evaluator Question | Recommended Direct Answer |
|:---|:---|
| **"How does your mapping avoid false positives on common words?"** | *"We use a two-stage hybrid pipeline: exact regex keyword matching for high-precision technical indicators, combined with dense sentence embeddings (cosine similarity thresholded at 0.72) with strict negative-sampling suppression and IDF penalty."* |
| **"Why not just use GPT-4 for the entire extraction?"** | *"LLMs hallucinate ungrounded techniques and lack deterministic calibration. ThreatTrace AI uses deterministic extraction and mathematical graph algorithms for attribution and path prediction, reserving LLMs solely for cited synthesis with strict refusal guardrails."* |
| **"How fast does the pipeline run?"** | *"Full end-to-end processing across text extraction, embedding mapping, attribution scoring, graph linking, and path prediction takes under 2.5 seconds on standard CPU hardware."* |
| **"What graph database are you using?"** | *"The active graph is managed in-memory via NetworkX with indexed adjacency structures and exported to Cytoscape.js / Three.js. It supports instant migration to Neo4j via standard Cypher export if scaled to millions of nodes."* |

---
*ThreatTrace AI — Enterprise-Grade Autonomous Cyber Threat Intelligence Analysis Platform*
